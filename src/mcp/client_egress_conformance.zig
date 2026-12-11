const std = @import("std");
const egress = @import("client_egress.zig");
const rpc = @import("client_rpc.zig");
const http = @import("client_http.zig");
const Redacted = @import("../secrets/binding.zig").Redacted;

const Io = std.Io;

test "guarded MCP egress refuses invalid authority before dialing" {
    const Canary = struct {
        dialed: usize = 0,

        fn open(context: ?*anyopaque, _: Io, _: Io.net.IpAddress, _: Io.Clock.Timestamp) rpc.Error!Io.net.Stream {
            const canary: *@This() = @ptrCast(@alignCast(context.?));
            canary.dialed += 1;
            return error.ConnectionClosed;
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var canary: Canary = .{};
    var grant: egress.Grant = .{
        .endpoint = Redacted.init("http://localhost:4455/fixture?x=one"),
        .address = .{ .ip4 = .loopback(4455) },
        .allow_delete = false,
    };
    const adapter: egress.Egress = .{
        .authority = grant.authority(),
        .connector = .{ .context = &canary, .open = Canary.open },
    };
    const transport = adapter.transport();
    var request: http.Request = .{
        .endpoint = Redacted.init("http://localhost:4455/fixture?x=two"),
        .method = .post,
        .body = "{}",
        .headers = .{ .session = null, .protocol = null },
        .bearer = Redacted.init("fixture-token"),
        .deadline = after(io, 2000),
    };
    try std.testing.expectError(error.ConnectionClosed, transport.send(transport.context, allocator, io, request));
    request.endpoint = grant.endpoint;
    request.headers.session = Redacted.init("bad\r\nheader");
    try std.testing.expectError(error.ProtocolError, transport.send(transport.context, allocator, io, request));
    request.headers.session = null;
    const allowed = grant.address;
    grant.address = .{ .ip4 = .{ .port = 4455, .bytes = .{ 192, 0, 2, 10 } } };
    try std.testing.expectError(error.ConnectionClosed, transport.send(transport.context, allocator, io, request));
    grant.address = allowed;
    request.method = .delete;
    request.body = "";
    try std.testing.expectError(error.ConnectionClosed, transport.send(transport.context, allocator, io, request));
    request.endpoint = Redacted.init("https://fixture.invalid/approved");
    grant.endpoint = request.endpoint;
    grant.address = .{ .ip4 = .loopback(443) };
    try std.testing.expectError(error.ConnectionClosed, transport.send(transport.context, allocator, io, request));
    try std.testing.expectEqual(@as(usize, 0), canary.dialed);
}

test "guarded MCP loopback egress streams one body, rejects redirects and shortens reads" {
    const Server = struct {
        fn run(listener: *Io.net.Server, io: Io) !void {
            for (0..4) |index| {
                const peer = try listener.accept(io);
                defer peer.close(io);
                var in: [4096]u8 = undefined;
                var out: [4096]u8 = undefined;
                var reader = peer.reader(io, &in);
                var writer = peer.writer(io, &out);
                var server: std.http.Server = .init(&reader.interface, &writer.interface);
                var request = try server.receiveHead();
                try std.testing.expectEqual(.POST, request.head.method);
                try std.testing.expectEqualStrings("/mcp?tenant=fixture", request.head.target);
                try std.testing.expectEqual(@as(?u64, 2), request.head.content_length);
                var checked_auth = false;
                var checked_host = false;
                var checked_session = false;
                var headers = request.iterateHeaders();
                while (headers.next()) |header| {
                    if (std.ascii.eqlIgnoreCase(header.name, "authorization")) {
                        try std.testing.expectEqualStrings("Bearer fixture-token", header.value);
                        checked_auth = true;
                    } else if (std.ascii.eqlIgnoreCase(header.name, "host")) {
                        try std.testing.expect(std.mem.startsWith(u8, header.value, "localhost:"));
                        checked_host = true;
                    } else if (std.ascii.eqlIgnoreCase(header.name, "mcp-session-id")) {
                        try std.testing.expectEqualStrings("fixture-session", header.value);
                        checked_session = true;
                    }
                }
                try std.testing.expect(checked_auth and checked_host and checked_session);
                const body = request.readerExpectNone(&.{});
                var sent: [2]u8 = undefined;
                try body.readSliceAll(&sent);
                try std.testing.expectEqualStrings("{}", &sent);
                switch (index) {
                    0 => try writer.interface.writeAll("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMCP-Session-Id: fixture-response\r\nTransfer-Encoding: chunked\r\n\r\nC\r\ndata: done\n\n\r\n"),
                    1 => try writer.interface.writeAll("HTTP/1.1 302 Found\r\nLocation: https://other.invalid/new\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\n"),
                    2 => try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n"),
                    3 => try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Fixture: complete\r\n\r\n"),
                    else => unreachable,
                }
                try writer.interface.flush();
                var trailing: [8]u8 = undefined;
                var blocks = [_][]u8{&trailing};
                const count = try peer.read(io, &blocks);
                try std.testing.expectEqual(@as(usize, 0), count);
            }
        }
    };
    const allocator = std.testing.allocator;
    var runtime: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(4) });
    defer runtime.deinit();
    const io = runtime.io();
    const local: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try local.listen(io, .{});
    defer listener.deinit(io);
    const endpoint = try std.fmt.allocPrint(allocator, "http://localhost:{d}/mcp?tenant=fixture", .{listener.socket.address.getPort()});
    defer allocator.free(endpoint);
    const grant: egress.Grant = .{ .endpoint = Redacted.init(endpoint), .address = listener.socket.address };
    const adapter: egress.Egress = .{ .authority = grant.authority() };
    const transport = adapter.transport();
    var worker = try io.concurrent(Server.run, .{ &listener, io });
    defer _ = worker.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("MCP loopback fixture failed: {t}", .{err}),
    };
    var request: http.Request = .{
        .endpoint = grant.endpoint,
        .method = .post,
        .headers = .{ .session = Redacted.init("fixture-session"), .protocol = "2025-06-18" },
        .bearer = Redacted.init("fixture-token"),
        .body = "{}",
        .deadline = after(io, 2000),
    };
    var bytes: [64]u8 = undefined;
    {
        const response = try transport.send(transport.context, allocator, io, request);
        const body = response.body orelse return error.ExpectedBody;
        defer body.finish(body.context, io, false);
        try std.testing.expectEqual(@as(u16, 200), response.status);
        try std.testing.expectEqualStrings("text/event-stream", response.content_type.?);
        try std.testing.expectEqualStrings("fixture-response", response.session.?.reveal());
        const count = try body.read(body.context, io, &bytes, request.deadline);
        try std.testing.expectEqualStrings("data: done\n\n", bytes[0..count]);
    }
    request.deadline = after(io, 2000);
    const redirect = try transport.send(transport.context, allocator, io, request);
    try std.testing.expectEqual(@as(u16, 302), redirect.status);
    try std.testing.expect(redirect.body == null and redirect.session == null);
    {
        request.deadline = after(io, 2000);
        const response = try transport.send(transport.context, allocator, io, request);
        const body = response.body orelse return error.ExpectedBody;
        defer body.finish(body.context, io, false);
        try std.testing.expectError(error.Timeout, body.read(body.context, io, &bytes, after(io, 20)));
    }
    {
        request.deadline = after(io, 2000);
        const response = try transport.send(transport.context, allocator, io, request);
        const body = response.body orelse return error.ExpectedBody;
        defer body.finish(body.context, io, true);
        const count = try body.read(body.context, io, &bytes, request.deadline);
        try std.testing.expectEqualStrings("{}", bytes[0..count]);
        try std.testing.expectEqual(@as(usize, 0), try body.read(body.context, io, &bytes, request.deadline));
    }
    try worker.await(io);
}

fn after(io: Io, milliseconds: i64) Io.Timeout {
    return .{ .deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(milliseconds) }) };
}
