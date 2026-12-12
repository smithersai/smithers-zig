//! Synthetic Electric peers and durable cursor admission through the native transport.
const builtin = @import("builtin");
const std = @import("std");
const electric = @import("../effect_electric.zig");
const redacted = @import("../secrets/binding.zig").Redacted;

const http = electric.http;
const native = electric.native_http;
const driver = electric.client;
const Io = std.Io;
const io = std.testing.io;
const gpa = std.testing.allocator;
const is_native = builtin.os.tag == .linux or builtin.os.tag == .macos;
const shape = "/v1/shape";
const target = shape ++ "?offset=-1&secret=synthetic+query";
const correlation = "fixture-request";
const credential = "Bearer synthetic-header";

const Pin = struct {
    endpoint: []const u8,
    address: Io.net.IpAddress,
    calls: usize = 0,
    allowed: bool = true,

    fn authority(pin: *Pin) native.Authority {
        return .{ .context = pin, .pin = select };
    }

    fn select(context: ?*anyopaque, _: Io, endpoint: redacted, deadline: Io.Clock.Timestamp) native.ConnectionError!?Io.net.IpAddress {
        const pin: *Pin = @ptrCast(@alignCast(context orelse return error.ProtocolError));
        pin.calls += 1;
        if (deadline.clock != .awake or !http.equal(pin.endpoint, endpoint.reveal())) return error.ProtocolError;
        return if (pin.allowed) pin.address else null;
    }
};

test "native Electric HTTP refuses escaped authority or route and guards the numeric pin before dial" {
    const endpoint = "http://localhost:7879";
    const UnexpectedSocket = struct {
        fn open(_: ?*anyopaque, _: Io, _: Io.net.IpAddress, _: Io.Clock.Timestamp) native.ConnectionError!Io.net.Stream {
            return error.OutOfMemory; // Distinguish invoking the connector from a request refusal.
        }
    };
    var pin: Pin = .{ .endpoint = endpoint ++ shape, .address = .{ .ip4 = .loopback(7879) }, .allowed = false };
    var transport = try native.Client.init(gpa, endpoint ++ "/ignored?config=ignored", .{
        .authority = pin.authority(),
        .connector = .{ .context = null, .open = UnexpectedSocket.open },
    }, .{});
    defer transport.deinit();
    const service = transport.transport();
    for ([_][]const u8{
        "http://localhost:78790" ++ target,
        "http://localhost:7879.evil.invalid" ++ target,
        "http://LOCALHOST:7879" ++ target,
        "http://localhost:7879@other.fixture.invalid" ++ target,
        endpoint ++ shape ++ "/extra",
        endpoint ++ shape ++ "?bad=%1",
        endpoint ++ shape ++ "?offset=-1#fragment",
        endpoint ++ shape ++ "?offset=\r\nX-Forged:+hello",
    }) |url| {
        try std.testing.expectError(error.RequestFailed, service.send(service.context, gpa, io, .{
            .url = .{ .bytes = url },
            .request_id = correlation,
        }));
    }
    const admitted: http.Request = .{
        .url = .{ .bytes = endpoint ++ target },
        .authorization = .{ .bytes = credential },
        .request_id = correlation,
    };
    var malicious = admitted;
    malicious.authorization = .{ .bytes = "Bearer synthetic\r\nX-Forged: header" };
    try std.testing.expectError(error.RequestFailed, service.send(service.context, gpa, io, malicious));
    malicious = admitted;
    malicious.request_id = "unsafe\ncorrelation";
    try std.testing.expectError(error.RequestFailed, service.send(service.context, gpa, io, malicious));
    try std.testing.expectEqual(@as(usize, 0), pin.calls);
    if (is_native) {
        try std.testing.expectError(error.RequestFailed, service.send(service.context, gpa, io, admitted));
        pin.allowed = true;
        pin.address.setPort(7880);
        try std.testing.expectError(error.RequestFailed, service.send(service.context, gpa, io, admitted));
        pin.address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 7879 } };
        try std.testing.expectError(error.RequestFailed, service.send(service.context, gpa, io, admitted));
        pin.address = .{ .ip4 = .loopback(7879) };
        try std.testing.expectError(error.OutOfMemory, service.send(service.context, gpa, io, admitted));
        try std.testing.expectEqual(@as(usize, 4), pin.calls);
    }
    for ([_][]const u8{
        "http://outside.fixture.invalid",
        "http://someone@localhost",
        "http://localhost:0",
        "http://local%68ost",
        "https://other.fixture.invalid",
    }) |url| try std.testing.expectError(error.InvalidConfiguration, native.Client.init(gpa, url, .{ .authority = pin.authority() }, .{}));
}

test "native Electric HTTP streams bounded socket replies and closes bodyless or redirected responses at the header" {
    if (!is_native) return error.SkipZigTest;
    var listener = try listen();
    defer listener.deinit(io);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const alloc = arena.allocator();
    const origin, const endpoint = try addresses(alloc, &listener);
    const url = try std.mem.concat(alloc, u8, &.{ origin, target });
    var pin: Pin = .{ .endpoint = endpoint, .address = listener.socket.address };
    var native_client = try native.Client.init(gpa, origin, .{ .authority = pin.authority() }, .{ .body_bytes = 4 });
    defer native_client.deinit();
    const service = native_client.transport();
    for ([_]struct { wire: []const u8, status: u16 = 200, body: ?[]const u8 = "test", await_close: bool = false }{
        .{ .wire = "HTTP/1.1 200 OK\r\nElectric-Handle: test-id\r\nContent-Length: 4\r\n\r\ntest" },
        .{ .wire = "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2;x=z\r\nte\r\n2\r\nst\r\n0\r\nX-Trailer: ok\r\n\r\n", .await_close = true },
        .{ .wire = "HTTP/1.0 200 OK\r\n\r\ntest" },
        .{ .wire = "HTTP/1.1 204 No Content\r\nElectric-Handle: test-id\r\n\r\n", .status = 204, .body = null, .await_close = true },
        .{ .wire = "HTTP/1.1 304 Not Modified\r\nElectric-Handle: test-id\r\n\r\n", .status = 304, .body = null, .await_close = true },
        .{ .wire = "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://elsewhere.fixture.invalid/\r\nContent-Length: 9999999\r\n\r\n", .status = 307, .body = null, .await_close = true },
        .{ .wire = "HTTP/1.1 409 Conflict\r\nContent-Length: 4\r\n\r\ntest", .status = 409, .await_close = true },
    }) |fixture| {
        var peer = try io.concurrent(serve, .{ &listener, .{ .wire = fixture.wire, .wait_for_close = fixture.await_close } });
        defer stop(&peer);
        const response = try service.send(service.context, alloc, io, request(url));
        try std.testing.expectEqual(fixture.status, response.status);
        if (fixture.body) |expected| {
            const stream = response.body orelse return error.TestUnexpectedResult;
            if (http.header(response.headers, "electric-handle")) |value| try std.testing.expectEqualStrings("test-id", value);
            const bytes = try http.collect(alloc, io, stream, 4);
            try std.testing.expectEqualStrings(expected, bytes);
        } else {
            try std.testing.expect(response.body == null);
            if (fixture.status != 307)
                try std.testing.expectEqualStrings("test-id", http.header(response.headers, "electric-handle") orelse return error.TestUnexpectedResult);
        }
        try peer.await(io);
    }
    try std.testing.expectEqual(@as(usize, 7), pin.calls);
}

test "native Electric HTTP promptly passes live chunks and closes canceled, stalled and invalid bodies" {
    if (!is_native) return error.SkipZigTest;
    var listener = try listen();
    defer listener.deinit(io);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const alloc = arena.allocator();
    const origin, const endpoint = try addresses(alloc, &listener);
    const url = try std.mem.concat(alloc, u8, &.{ origin, target });
    var pin: Pin = .{ .endpoint = endpoint, .address = listener.socket.address };
    var native_client = try native.Client.init(gpa, origin, .{ .authority = pin.authority() }, .{
        .body_bytes = 4,
        .body_idle_ms = 150,
    });
    defer native_client.deinit();
    const service = native_client.transport();
    for ([_]struct { wire: []const u8, head: bool = false, failure: http.Error = error.BodyFailed, await_close: bool = false }{
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", .failure = error.BodyTooLarge, .await_close = true },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc" },
        .{ .wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n", .failure = error.BodyTooLarge, .await_close = true },
        .{ .wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n" },
        .{ .wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 2\r\n\r\n" },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n", .head = true },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc" },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n", .await_close = true },
        .{ .wire = "HTTP/1.0 200 OK\r\n\r\n12345", .failure = error.BodyTooLarge },
    }) |fixture| {
        var peer = try io.concurrent(serve, .{ &listener, .{ .wire = fixture.wire, .wait_for_close = fixture.await_close } });
        defer stop(&peer);
        if (fixture.head) {
            try std.testing.expectError(error.RequestFailed, service.send(service.context, alloc, io, request(url)));
        } else {
            const response = try service.send(service.context, alloc, io, request(url));
            try std.testing.expectError(fixture.failure, http.collect(alloc, io, response.body, 4));
        }
        try peer.await(io);
    }
    native_client.limits.body_idle_ms = 2_000;
    {
        var peer = try io.concurrent(serve, .{ &listener, .{
            .wire = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nx\n\r\n",
            .wait_for_close = true,
        } });
        defer stop(&peer);
        const response = try service.send(service.context, alloc, io, request(url));
        const stream = response.body orelse return error.TestUnexpectedResult;
        defer http.finish(stream, io, .canceled);
        var buffer: [128]u8 = undefined;
        const count = try stream.read(stream.context, io, &buffer);
        try std.testing.expectEqualStrings("x\n", buffer[0..count]);
        try std.testing.expectEqualStrings("text/event-stream", http.header(response.headers, "content-type") orelse return error.TestUnexpectedResult);

        var started: Io.Event = .unset;
        var consumer = try io.concurrent(readPending, .{ stream, &started });
        try started.wait(io);
        try std.testing.expectError(error.Canceled, consumer.cancel(io));
        // Cancellation closes the socket before the caller settles the lease.
        try peer.await(io);
    }
}

test "native Electric HTTP commits a complete shape batch and cursor together after a truncated retry" {
    if (!is_native) return error.SkipZigTest;
    var listener = try listen();
    defer listener.deinit(io);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const alloc = arena.allocator();
    const origin, const endpoint = try addresses(alloc, &listener);
    const url = try std.mem.concat(alloc, u8, &.{ origin, target });
    var pin: Pin = .{ .endpoint = endpoint, .address = listener.socket.address };
    var native_client = try native.Client.init(gpa, origin, .{ .authority = pin.authority() }, .{});
    defer native_client.deinit();
    var state: ShapeTurn = .{ .transport = native_client.transport(), .url = url };
    const sync: driver.Driver = .{
        .io = io,
        .transport = .{ .context = &state, .request = ShapeTurn.send },
        .store = .{ .context = &state, .load = ShapeTurn.load, .commit = ShapeTurn.commit },
        .policy = .{ .max_retries = 0 },
    };
    const headers = "HTTP/1.1 200 OK\r\nElectric-Handle: fixture-shape\r\nElectric-Offset: 12_2\r\nElectric-Schema: {}\r\n";
    const batch = "[{\"key\":\"one\",\"value\":{\"id\":\"one\"},\"headers\":{\"operation\":\"insert\"}},{\"headers\":{\"control\":\"up-to-date\"}}]";
    {
        var peer = try io.concurrent(serve, .{ &listener, .{
            .wire = headers ++ "Content-Length: 1000\r\n\r\n" ++ batch,
        } });
        defer stop(&peer);
        const result = try sync.turn(gpa, false);
        try std.testing.expect(result == .stopped and result.stopped.reason == .request_failed);
        try std.testing.expectEqual(@as(u64, 0), state.revision);
        try peer.await(io);
    }
    {
        const wire = try std.fmt.allocPrint(alloc, "{s}Content-Length: {d}\r\n\r\n{s}", .{ headers, batch.len, batch });
        var peer = try io.concurrent(serve, .{ &listener, .{ .wire = wire, .wait_for_close = true } });
        defer stop(&peer);
        const result = try sync.turn(gpa, false);
        try std.testing.expect(result == .applied and result.applied.changes == 1 and result.applied.up_to_date);
        try std.testing.expectEqual(@as(u64, 1), state.revision);
        try peer.await(io);
    }
}

const ShapeTurn = struct {
    transport: http.Transport,
    url: []const u8,
    revision: u64 = 0,

    fn send(context: ?*anyopaque, allocator: std.mem.Allocator, runtime: Io, poll: driver.Poll) http.Error!http.Response {
        const turn: *ShapeTurn = @ptrCast(@alignCast(context orelse return error.RequestFailed));
        if (poll.phase != .first or !http.equal(poll.offset, "-1")) return error.RequestFailed;
        return turn.transport.send(turn.transport.context, allocator, runtime, request(turn.url));
    }

    fn load(context: ?*anyopaque, _: std.mem.Allocator, _: Io) driver.Error!driver.Snapshot {
        const turn: *ShapeTurn = @ptrCast(@alignCast(context orelse return error.SyncFailed));
        return .{ .revision = turn.revision };
    }

    fn commit(context: ?*anyopaque, _: Io, expected: u64, update: driver.Update) driver.Error!bool {
        const turn: *ShapeTurn = @ptrCast(@alignCast(context orelse return error.SyncFailed));
        if (turn.revision != expected) return false;
        if (update != .apply or update.apply.messages.len != 2 or
            !http.equal(update.apply.position.handle, "fixture-shape") or !http.equal(update.apply.position.offset, "12_2"))
            return error.SyncFailed;
        turn.revision += 1;
        return true;
    }
};

const Reply = struct { wire: []const u8, wait_for_close: bool = false };

fn listen() !Io.net.Server {
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    return address.listen(io, .{});
}

fn addresses(allocator: std.mem.Allocator, listener: *const Io.net.Server) !struct { []const u8, []const u8 } {
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    return .{ origin, try std.mem.concat(allocator, u8, &.{ origin, shape }) };
}

fn serve(listener: *Io.net.Server, reply: Reply) !void {
    const socket = try listener.accept(io);
    defer socket.close(io);
    var read_buffer: [4096]u8 = undefined;
    var write_buffer: [512]u8 = undefined;
    var input = socket.reader(io, &read_buffer);
    var output = socket.writer(io, &write_buffer);
    var server: std.http.Server = .init(&input.interface, &output.interface);
    const received = try server.receiveHead();
    try std.testing.expectEqual(std.http.Method.GET, received.head.method);
    try std.testing.expectEqualStrings(target, received.head.target);
    var headers = received.iterateHeaders();
    var count: usize = 0;
    while (headers.next()) |entry| {
        count += 1;
        if (std.ascii.eqlIgnoreCase(entry.name, "x-request-id")) try std.testing.expectEqualStrings(correlation, entry.value);
        if (std.ascii.eqlIgnoreCase(entry.name, "authorization")) try std.testing.expectEqualStrings(credential, entry.value);
    }
    try std.testing.expectEqual(@as(usize, 5), count);
    try output.interface.writeAll(reply.wire);
    try output.interface.flush();
    if (reply.wait_for_close) try std.testing.expectError(error.EndOfStream, input.interface.peekGreedy(1));
}

fn request(url: []const u8) http.Request {
    return .{ .url = .{ .bytes = url }, .authorization = .{ .bytes = credential }, .request_id = correlation };
}

fn readPending(stream: http.Stream, started: *Io.Event) http.Error!usize {
    started.set(io);
    var buffer: [16]u8 = undefined;
    return stream.read(stream.context, io, &buffer);
}

fn stop(future: anytype) void {
    if (future.any_future == null) return;
    future.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("Electric fixture peer stopped with {t}", .{err}),
    };
}
