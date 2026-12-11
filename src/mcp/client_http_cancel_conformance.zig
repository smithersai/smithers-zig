const std = @import("std");
const http = @import("client_http.zig");
const queue = @import("client_http_cancel.zig");
const rpc = @import("client_rpc.zig");
const Redacted = @import("../secrets/binding.zig").Redacted;

const Io = std.Io;
const Allocator = std.mem.Allocator;
const test_endpoint = "https://fixture.invalid/mcp";
const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } };

const Fixture = struct {
    mode: enum { accept, close_foreground, redirect } = .accept,
    authorization_reads: std.atomic.Value(usize) = .init(0),
    notices: std.atomic.Value(usize) = .init(0),
    deletes: std.atomic.Value(usize) = .init(0),
    ordinary: std.atomic.Value(usize) = .init(0),
    checked_cancel: std.atomic.Value(bool) = .init(false),
    valid_delete: std.atomic.Value(bool) = .init(false),
    foreground_canceled: std.atomic.Value(bool) = .init(false),
    foreground_finished: std.atomic.Value(bool) = .init(false),
    ready: Io.Event = .unset,
    canceled_body: Io.Event = .unset,
    hold: Io.Event = .unset,
    read_started: Io.Event = .unset,
    handshake_offset: usize = 0,

    fn token(context: ?*anyopaque, allocator: Allocator, _: Io, _: Io.Timeout) rpc.Error!Redacted {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        const reads = fixture.authorization_reads.fetchAdd(1, .monotonic) + 1;
        return Redacted.init(try std.fmt.allocPrint(allocator, "fixture-token-{d}", .{reads}));
    }

    fn send(context: ?*anyopaque, _: Allocator, io: Io, request: http.Request) rpc.Error!http.Response {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        if (!std.mem.eql(u8, request.endpoint.reveal(), test_endpoint) or request.deadline != .deadline) return error.ProtocolError;
        if (request.method == .delete) {
            _ = fixture.deletes.fetchAdd(1, .monotonic);
            fixture.valid_delete.store(
                (request.headers.session != null and std.mem.eql(u8, request.headers.session.?.reveal(), "fixture-session")) and
                    (fixture.mode != .close_foreground or (fixture.foreground_canceled.load(.monotonic) and fixture.foreground_finished.load(.monotonic))),
                .monotonic,
            );
            return .{ .status = 204 };
        }
        if (std.mem.find(u8, request.body, "\"method\":\"initialize\"") != null) {
            fixture.handshake_offset = 0;
            return .{
                .status = 200,
                .session = Redacted.init("fixture-session"),
                .content_type = "application/json",
                .body = .{ .context = fixture, .read = handshake, .finish = finishHandshake },
            };
        }
        if (std.mem.find(u8, request.body, "\"method\":\"notifications/cancelled\"") != null) {
            _ = fixture.notices.fetchAdd(1, .monotonic);
            if (request.bearer == null or request.headers.session == null) return error.ProtocolError;
            fixture.checked_cancel.store(
                std.mem.eql(u8, request.bearer.?.reveal(), "fixture-token-3") and
                    std.mem.eql(u8, request.headers.session.?.reveal(), "fixture-session") and
                    std.mem.eql(u8, request.headers.protocol orelse "", "2025-06-18") and
                    std.mem.find(u8, request.body, "\"requestId\":2") != null and
                    std.mem.find(u8, request.body, "request no longer awaited") != null,
                .monotonic,
            );
            fixture.ready.set(io);
            if (fixture.mode == .redirect) return .{ .status = 302, .body = .{ .context = fixture, .read = rejectRead, .finish = finishNotice } };
            return .{ .status = 202, .body = .{ .context = fixture, .read = acceptEmpty, .finish = finishNotice } };
        }
        _ = fixture.ordinary.fetchAdd(1, .monotonic);
        if (fixture.mode == .close_foreground) {
            return .{ .status = 200, .content_type = "application/json", .body = .{
                .context = fixture,
                .read = stallForeground,
                .finish = finishForeground,
            } };
        }
        return error.Timeout;
    }

    fn stallForeground(context: ?*anyopaque, io: Io, _: []u8, _: Io.Timeout) rpc.Error!usize {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        fixture.read_started.set(io);
        fixture.hold.wait(io) catch |err| {
            fixture.foreground_canceled.store(true, .monotonic);
            return err;
        };
        return 0;
    }

    fn finishForeground(context: ?*anyopaque, _: Io, complete: bool) void {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        fixture.foreground_finished.store(!complete, .monotonic);
    }

    fn handshake(context: ?*anyopaque, _: Io, bytes: []u8, _: Io.Timeout) rpc.Error!usize {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        const message = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\"}}";
        const count = @min(bytes.len, message.len - fixture.handshake_offset);
        @memcpy(bytes[0..count], message[fixture.handshake_offset..][0..count]);
        fixture.handshake_offset += count;
        return count;
    }

    fn acceptEmpty(_: ?*anyopaque, _: Io, _: []u8, _: Io.Timeout) rpc.Error!usize {
        return 0;
    }

    fn rejectRead(_: ?*anyopaque, _: Io, _: []u8, _: Io.Timeout) rpc.Error!usize {
        return error.ProtocolError;
    }

    fn finishHandshake(_: ?*anyopaque, _: Io, _: bool) void {}

    fn finishNotice(context: ?*anyopaque, io: Io, _: bool) void {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        fixture.canceled_body.set(io);
    }

    fn session(fixture: *Fixture, allocator: Allocator, io: Io) !http.Session {
        return http.Session.init(allocator, io, .{ .context = fixture, .send = send }, .{
            .endpoint = test_endpoint,
            .authorization = .{ .context = fixture, .get = token },
        });
    }
};

const initialize: rpc.Request = .{ .id = 1, .method = "initialize", .bytes = "{\"method\":\"initialize\"}", .timeout_ms = 3000 };
const ask: rpc.Request = .{ .id = 2, .method = "tools/call", .bytes = "{\"method\":\"tools/call\"}", .timeout_ms = 3000 };

test "MCP HTTP native cancellation refreshes auth and closes its empty acknowledgement" {
    const allocator = std.testing.allocator;
    var runtime: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(5) });
    defer runtime.deinit();
    const io = runtime.io();
    var fixture: Fixture = .{};
    var session = try fixture.session(allocator, io);
    defer session.deinit();
    const transport = session.transport();
    const initialized = try transport.exchange(transport.context, allocator, io, initialize);
    allocator.free(initialized);
    try std.testing.expectError(error.Timeout, transport.exchange(transport.context, allocator, io, ask));
    try fixture.ready.waitTimeout(io, timeout);
    try fixture.canceled_body.waitTimeout(io, timeout);
    try std.testing.expect(fixture.checked_cancel.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), fixture.notices.load(.monotonic));
    transport.close(transport.context, io);
    try std.testing.expect(fixture.valid_delete.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), fixture.deletes.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 4), fixture.authorization_reads.load(.monotonic));
}

test "MCP HTTP close aborts pending transport I/O before DELETE and starts no cancellation" {
    const Caller = struct {
        fn call(transport: rpc.Transport, allocator: Allocator, io: Io) !void {
            try std.testing.expectError(error.ConnectionClosed, transport.exchange(transport.context, allocator, io, ask));
        }
    };
    const allocator = std.testing.allocator;
    var runtime: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(5) });
    defer runtime.deinit();
    const io = runtime.io();
    var fixture: Fixture = .{ .mode = .close_foreground };
    var session = try fixture.session(allocator, io);
    defer session.deinit();
    const transport = session.transport();
    const initialized = try transport.exchange(transport.context, allocator, io, initialize);
    allocator.free(initialized);
    var caller = try io.concurrent(Caller.call, .{ transport, allocator, io });
    errdefer caller.cancel(io) catch |err| std.log.err("MCP test sender failed: {t}", .{err});
    try fixture.read_started.waitTimeout(io, timeout);
    transport.close(transport.context, io);
    try caller.await(io);
    try std.testing.expect(fixture.foreground_canceled.load(.monotonic));
    try std.testing.expect(fixture.valid_delete.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), fixture.notices.load(.monotonic));
    try std.testing.expectError(error.ConnectionClosed, transport.exchange(transport.context, allocator, io, ask));
}

test "MCP HTTP redirect from cancellation invalidates the session without forwarding DELETE" {
    const allocator = std.testing.allocator;
    var runtime: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(5) });
    defer runtime.deinit();
    const io = runtime.io();
    var fixture: Fixture = .{ .mode = .redirect };
    var session = try fixture.session(allocator, io);
    defer session.deinit();
    const transport = session.transport();
    const initialized = try transport.exchange(transport.context, allocator, io, initialize);
    allocator.free(initialized);
    try std.testing.expectError(error.Timeout, transport.exchange(transport.context, allocator, io, ask));
    try fixture.canceled_body.waitTimeout(io, timeout);
    transport.close(transport.context, io);
    try std.testing.expectEqual(@as(usize, 1), fixture.notices.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), fixture.deletes.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 3), fixture.authorization_reads.load(.monotonic));
}

test "MCP HTTP cancellation drops overflow and interrupts a stalled advisory without dispatching queued work" {
    const FixtureQueue = struct {
        started: Io.Event = .unset,
        stalled: Io.Event = .unset,
        calls: std.atomic.Value(usize) = .init(0),
        aborted: std.atomic.Value(bool) = .init(false),

        fn send(context: ?*anyopaque, _: Allocator, io: Io, _: http.Request) rpc.Error!http.Response {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            _ = fixture.calls.fetchAdd(1, .monotonic);
            fixture.started.set(io);
            fixture.stalled.wait(io) catch |err| {
                fixture.aborted.store(true, .monotonic);
                return err;
            };
            return .{ .status = 202 };
        }
    };
    const allocator = std.testing.allocator;
    var runtime: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(5) });
    defer runtime.deinit();
    const io = runtime.io();
    var fixture: FixtureQueue = .{};
    const endpoint = Redacted.init(test_endpoint);
    const worker = try queue.Queue.init(allocator, io, .{ .context = &fixture, .send = FixtureQueue.send }, endpoint, null, 1);
    defer worker.destroy();
    const request: http.Cancellation = .{ .endpoint = endpoint, .headers = .{ .session = null, .protocol = null }, .authorization = null, .body = "{}", .deadline = timeout.toDeadline(io) };
    try std.testing.expect(worker.offer(request));
    try fixture.started.waitTimeout(io, timeout);
    try std.testing.expect(worker.offer(request));
    try std.testing.expect(!worker.offer(request));
    worker.stop();
    try std.testing.expect(!worker.offer(request));
    try std.testing.expect(fixture.aborted.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), fixture.calls.load(.monotonic));
}

test "MCP HTTP sends no advisory for failed initialize or a timed-out credential read before dispatch" {
    const Harness = struct {
        calls: std.atomic.Value(usize) = .init(0),
        holding: Io.Event = .unset,
        revoked: std.atomic.Value(bool) = .init(false),

        fn send(context: ?*anyopaque, _: Allocator, _: Io, _: http.Request) rpc.Error!http.Response {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            _ = harness.calls.fetchAdd(1, .monotonic);
            return error.Timeout;
        }

        fn token(context: ?*anyopaque, _: Allocator, io: Io, _: Io.Timeout) rpc.Error!Redacted {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            harness.holding.wait(io) catch |err| {
                harness.revoked.store(true, .monotonic);
                return err;
            };
            return Redacted.init("fixture");
        }
    };
    const allocator = std.testing.allocator;
    var runtime: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(5) });
    defer runtime.deinit();
    const io = runtime.io();
    var harness: Harness = .{};
    const egress: http.Transport = .{ .context = &harness, .send = Harness.send };
    {
        var session = try http.Session.init(allocator, io, egress, .{ .endpoint = test_endpoint });
        defer session.deinit();
        const transport = session.transport();
        try std.testing.expectError(error.Timeout, transport.exchange(transport.context, allocator, io, initialize));
        transport.close(transport.context, io);
        try std.testing.expectEqual(@as(usize, 1), harness.calls.load(.monotonic));
    }
    {
        var session = try http.Session.init(allocator, io, egress, .{
            .endpoint = test_endpoint,
            .authorization = .{ .context = &harness, .get = Harness.token },
        });
        defer session.deinit();
        const transport = session.transport();
        var request = ask;
        request.timeout_ms = 50;
        try std.testing.expectError(error.Timeout, transport.exchange(transport.context, allocator, io, request));
        try std.testing.expect(harness.revoked.load(.monotonic));
        transport.close(transport.context, io);
        try std.testing.expectEqual(@as(usize, 1), harness.calls.load(.monotonic));
    }
}
