//! In-process transport checks over a loopback HTTP peer.
const std = @import("std");
const transport = @import("http.zig");
const route = @import("../model/route.zig");

test "provider transport streams an owned response and closes authenticated redirects" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Peer = struct {
        redirect: ?u16 = null,
        failed_stage: ?transport.HttpTransport.Stage = null,
        failure: ?route.RuntimeError = null,
        const Reply = enum { success, redirect, stalled_body, stalled_head };

        fn refused(context: ?*anyopaque, status: u16) void {
            const peer: *@This() = @ptrCast(@alignCast(context orelse return));
            peer.redirect = status;
        }

        fn failed(context: ?*anyopaque, stage: transport.HttpTransport.Stage, err: route.RuntimeError) void {
            const peer: *@This() = @ptrCast(@alignCast(context orelse return));
            peer.failed_stage = stage;
            peer.failure = err;
        }

        fn answer(listener: *std.Io.net.Server, io: std.Io, reply: Reply) !void {
            const client = try listener.accept(io);
            defer client.close(io);
            var in_buffer: [4096]u8 = undefined;
            var out_buffer: [4096]u8 = undefined;
            var input = client.reader(io, &in_buffer);
            var output = client.writer(io, &out_buffer);
            var server = std.http.Server.init(&input.interface, &output.interface);
            var request = try server.receiveHead();
            try std.testing.expectEqual(.POST, request.head.method);
            try std.testing.expectEqualStrings("/v1/fixture", request.head.target);
            var found = false;
            var headers = request.iterateHeaders();
            while (headers.next()) |header| {
                if (std.ascii.eqlIgnoreCase(header.name, "X-Api-Key")) {
                    try std.testing.expectEqualStrings("synthetic-provider-key", header.value);
                    found = true;
                }
            }
            if (!found) return error.MissingSignedHeader;
            var body: [4]u8 = undefined;
            const body_reader = try request.readerExpectContinue(&.{});
            try body_reader.readSliceAll(&body);
            try std.testing.expectEqualStrings("null", &body);

            switch (reply) {
                .redirect => try request.respond("", .{ .status = .found, .keep_alive = false, .extra_headers = &.{.{ .name = "location", .value = "http://127.0.0.1:1/unavailable" }} }),
                .success => try request.respond("data: message\n\n", .{ .keep_alive = false, .extra_headers = &.{
                    .{ .name = "retry-after-ms", .value = "19" },
                    .{ .name = "X-RateLimit-Remaining-Requests", .value = "0" },
                    .{ .name = "X-RateLimit-Reset-Requests", .value = "1s" },
                    .{ .name = "x-request-id", .value = "public-provider-id" },
                    .{ .name = "x-codex-turn-state", .value = "synthetic-affinity" },
                    .{ .name = "set-cookie", .value = "synthetic-sensitive-response" },
                } }),
                .stalled_head => try io.sleep(.fromSeconds(30), .awake),
                .stalled_body => {
                    try output.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 120\r\nConnection: close\r\n\r\n");
                    try output.interface.flush();
                    try io.sleep(.fromSeconds(30), .awake);
                },
            }
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/v1/fixture", .{listener.socket.address.getPort()});
    defer allocator.free(url);
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    var peer: Peer = .{};
    var http: transport.HttpTransport = .{
        .allocator = allocator,
        .client = &client,
        .allow_loopback_http = true,
        .observer = .{ .context = &peer, .redirect_refused = Peer.refused, .failed = Peer.failed },
    };
    const service = http.service();
    const prepared: route.PreparedRequest = .{
        .arena = undefined,
        .request = undefined,
        .routeId = "fixture",
        .protocolId = "fixture",
        .modelId = "fixture",
        .url = url,
        .body = "null",
        .publicHeaders = &.{.{ .name = "content-type", .value = "application/json" }},
    };
    const request: route.Request = .{
        .public = prepared.wire(),
        .signed = &.{.{ .name = "X-Api-Key", .value = "synthetic-provider-key" }},
        .affinity_header = "x-codex-turn-state",
    };
    const deadline: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };
    http.allow_loopback_http = false;
    try std.testing.expectError(error.Transport, service.send(service.context, io, request, deadline));
    http.allow_loopback_http = true;
    {
        var answering = try io.concurrent(Peer.answer, .{ &listener, io, Peer.Reply.success });
        defer answering.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("loopback provider fixture failed: {t}", .{err}),
        };
        const response = try service.send(service.context, io, request, deadline);
        defer response.close(response.context, io);
        try std.testing.expectEqual(@as(u16, 200), response.status);
        try std.testing.expectEqual(@as(usize, 5), response.headers.len);
        try std.testing.expectEqualStrings("19", response.headers[0].value);
        try std.testing.expectEqualStrings("0", response.headers[1].value);
        try std.testing.expectEqualStrings("1s", response.headers[2].value);
        try std.testing.expectEqualStrings("public-provider-id", response.headers[3].value);
        try std.testing.expectEqualStrings("synthetic-affinity", response.headers[4].value);
        var buffer: [32]u8 = undefined;
        var length: usize = 0;
        while (length < buffer.len) {
            const count = try response.read(response.context, io, buffer[length..], deadline);
            if (count == 0) break;
            length += count;
        }
        try std.testing.expectEqualStrings("data: message\n\n", buffer[0..length]);
        try answering.await(io);
    }
    {
        var redirecting = try io.concurrent(Peer.answer, .{ &listener, io, Peer.Reply.redirect });
        defer redirecting.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("loopback redirect fixture failed: {t}", .{err}),
        };
        try std.testing.expectError(error.Transport, service.send(service.context, io, request, deadline));
        try redirecting.await(io);
        try std.testing.expectEqual(@as(?u16, 302), peer.redirect);
    }
    const short: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(80), .clock = .awake } };
    {
        var stalled = try io.concurrent(Peer.answer, .{ &listener, io, Peer.Reply.stalled_head });
        defer stalled.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("loopback slow header fixture failed: {t}", .{err}),
        };
        try std.testing.expectError(error.CallTimeout, service.send(service.context, io, request, short));
        try std.testing.expectEqual(@as(?route.RuntimeError, error.CallTimeout), peer.failure);
    }
    {
        var stalled = try io.concurrent(Peer.answer, .{ &listener, io, Peer.Reply.stalled_body });
        defer stalled.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("loopback slow body fixture failed: {t}", .{err}),
        };
        const response = try service.send(service.context, io, request, deadline);
        defer response.close(response.context, io);
        var bytes: [16]u8 = undefined;
        try std.testing.expectError(error.CallTimeout, response.read(response.context, io, &bytes, short));
        try std.testing.expectEqual(@as(?transport.HttpTransport.Stage, .read), peer.failed_stage);
    }
}

test "native HTTP replacement follows three disconnected attempts and leaves a live response readable" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Peer = struct {
        fn respond(io: std.Io, listener: *std.Io.net.Server, answer: bool) !void {
            const client = try listener.accept(io);
            defer client.close(io);
            var in_buffer: [2048]u8 = undefined;
            var out_buffer: [2048]u8 = undefined;
            var input = client.reader(io, &in_buffer);
            var output = client.writer(io, &out_buffer);
            var server = std.http.Server.init(&input.interface, &output.interface);
            var request = try server.receiveHead();
            try std.testing.expectEqualStrings("/fixture", request.head.target);
            const body = try request.readerExpectContinue(&.{});
            var bytes: [2]u8 = undefined;
            try body.readSliceAll(&bytes);
            try std.testing.expectEqualStrings("{}", &bytes);
            if (answer) try request.respond("held", .{ .keep_alive = false });
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/fixture", .{listener.socket.address.getPort()});
    defer allocator.free(url);
    var options: transport.PoolOptions = .{ .allow_loopback_http = true };
    var pool = try options.initPool(allocator, io);
    defer pool.deinit();
    const service = pool.service();
    const request: route.Request = .{ .public = .{
        .routeId = "fixture",
        .protocolId = "fixture",
        .modelId = "fixture",
        .url = url,
        .body = "{}",
        .publicHeaders = &.{},
    }, .signed = &.{} };
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };
    var first = try io.concurrent(Peer.respond, .{ io, &listener, true });
    defer first.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("loopback held response fixture failed: {t}", .{err}),
    };
    const held = try service.send(service.context, io, request, timeout);
    defer held.close(held.context, io);
    try first.await(io);
    for (0..3) |_| {
        var dropped = try io.concurrent(Peer.respond, .{ io, &listener, false });
        defer dropped.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("loopback drop fixture failed: {t}", .{err}),
        };
        try std.testing.expectError(error.Transport, service.send(service.context, io, request, timeout));
        try dropped.await(io);
    }
    try std.testing.expectEqual(0, pool.snapshot().generation);
    var success = try io.concurrent(Peer.respond, .{ io, &listener, true });
    defer success.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("loopback replacement fixture failed: {t}", .{err}),
    };
    const fresh = try service.send(service.context, io, request, timeout);
    defer fresh.close(fresh.context, io);
    try success.await(io);
    try std.testing.expectEqual(1, pool.snapshot().generation);
    try std.testing.expectEqual(200, fresh.status);
    var bytes: [4]u8 = undefined;
    var length: usize = 0;
    while (length < bytes.len) {
        const count = try held.read(held.context, io, bytes[length..], timeout);
        if (count == 0) break;
        length += count;
    }
    try std.testing.expectEqualStrings("held", bytes[0..length]);
}
