const builtin = @import("builtin");
const std = @import("std");
const gateway = @import("../gateway.zig");
const http = @import("http.zig");

test "native HTTP gateway closes rejected uploads before reading and streams complete chunks" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Fixture = struct {
        fn authorize(_: ?*anyopaque, _: std.Io, request: gateway.Request, _: gateway.Route, _: gateway.route.Scope) error{Canceled}!bool {
            return std.mem.eql(u8, request.authorization orelse "", "Bearer synthetic-http-test");
        }

        fn dispatch(_: ?*anyopaque, _: std.mem.Allocator, io: std.Io, routed: gateway.Routed, listener: gateway.Listener) !void {
            try std.testing.expectEqual(.@"/projections", routed.route);
            try std.testing.expectEqualStrings("{\"_tag\":\"Ping\"}\n", routed.body);
            try listener.stream.?(listener.context, io, .{ .status = .ok, .content_type = "application/ndjson" }, .{
                .context = null,
                .produce = produce,
            });
        }

        fn produce(_: ?*anyopaque, io: std.Io, sink: gateway.ChunkSink) !void {
            try sink.write(sink.context, io, "first\n");
            try sink.write(sink.context, io, "second\n");
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const composition = (try gateway.Gateway.init(.{
        .port = 0,
        .authorizer = .{ .context = null, .accept = Fixture.authorize },
    }, .{ .workspace_hash = "fixture", .gateway_id = "local", .protocol_version = "1", .version = "1.0.0" }, .{
        .context = null,
        .dispatch = Fixture.dispatch,
    })).ready;
    var server = (try http.Server.listen(io, composition, .{ .request_timeout = .fromSeconds(5) })).ready;
    defer server.close(io);

    const cases = [_]struct { request: []const u8, status: []const u8, chunk: ?[]const u8 = null }{
        .{ .request = "POST /projections HTTP/1.1\r\nHost: localhost\r\nContent-Length: 32\r\nExpect: 100-continue\r\n\r\n", .status = "HTTP/1.1 401" },
        .{ .request = "POST /projections HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\nTransfer-Encoding: chunked\r\n\r\n", .status = "HTTP/1.1 400" },
        .{ .request = "GET /health HTTP/1.1\r\nHost: localhost\r\nHost: invalid.test\r\n\r\n", .status = "HTTP/1.1 400" },
        .{ .request = "POST /projections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer synthetic-http-test\r\nContent-Length: 17\r\n\r\n{\"_tag\":\"Ping\"}\n", .status = "HTTP/1.1 400" },
        .{ .request = "HEAD /health HTTP/1.1\r\nHost: localhost\r\n\r\n", .status = "HTTP/1.1 200", .chunk = "" },
        .{
            .request = "POST /projections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer synthetic-http-test\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"_tag\":\"Ping\"}\n\r\n0\r\n\r\n",
            .status = "HTTP/1.1 200",
            .chunk = "00000006\r\nfirst\n\r\n00000007\r\nsecond\n\r\n0\r\n\r\n",
        },
    };
    for (cases) |fixture| {
        var serving = try io.concurrent(http.Server.serveOne, .{ &server, allocator, io });
        defer _ = serving.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.debug.panic("native HTTP fixture ended with {s}", .{@errorName(err)}),
        };
        const address = server.address();
        const client = try address.connect(io, .{ .mode = .stream });
        defer client.close(io);
        var write_buffer: [512]u8 = undefined;
        var output = client.writer(io, &write_buffer);
        try output.interface.writeAll(fixture.request);
        try output.interface.flush();
        try client.shutdown(io, .send);
        var read_buffer: [512]u8 = undefined;
        var input = client.reader(io, &read_buffer);
        const reply = try input.interface.allocRemaining(allocator, .limited(2048));
        defer allocator.free(reply);
        try serving.await(io);
        try std.testing.expect(std.mem.startsWith(u8, reply, fixture.status));
        if (fixture.chunk) |expected| {
            const body = std.mem.indexOf(u8, reply, "\r\n\r\n") orelse return error.NoHeader;
            try std.testing.expectEqualStrings(expected, reply[body + 4 ..]);
        }
    }
}

test "native gateway stops an incomplete head at the scoped request deadline" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Fixture = struct {
        stage: ?http.Stage = null,

        fn dispatch(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: gateway.Routed, _: gateway.Listener) !void {
            return error.UnexpectedDispatch;
        }
        fn failed(ctx: ?*anyopaque, stage: http.Stage, _: anyerror) void {
            const fixture: *@This() = @ptrCast(@alignCast(ctx orelse return));
            fixture.stage = stage;
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    const composition = (try gateway.Gateway.init(.{ .port = 0 }, .{
        .workspace_hash = "fixture",
        .gateway_id = "local",
        .protocol_version = "1",
        .version = "1.0.0",
    }, .{ .context = null, .dispatch = Fixture.dispatch })).ready;
    var server = (try http.Server.listen(io, composition, .{
        .request_timeout = .fromMilliseconds(100),
        .observer = .{ .context = &fixture, .failed = Fixture.failed },
    })).ready;
    defer server.close(io);
    const address = server.address();
    const client = try address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    try std.testing.expectError(error.RequestTimeout, server.serveOne(allocator, io));
    try std.testing.expectEqual(@as(?http.Stage, .deadline), fixture.stage);
}
