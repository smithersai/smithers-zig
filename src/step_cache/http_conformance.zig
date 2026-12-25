//! The native transport's wire bytes and refusals over a loopback socket.
const std = @import("std");
const cache = @import("../step_cache.zig");
const Observed = @import("failure_conformance.zig").Observed;

const Io = std.Io;
const RemoteCacheStore = cache.RemoteCacheStore;

/// Answers one connection with fixed bytes and keeps the request it read.
const Peer = struct {
    listener: Io.net.Server,
    port: u16,
    reply: []const u8,
    stall: bool = false,
    head: [2048]u8 = undefined,
    head_len: usize = 0,

    fn listen(io: Io, reply: []const u8) !Peer {
        const address = try Io.net.IpAddress.parse("127.0.0.1", 0);
        const listener = try address.listen(io, .{});
        return .{ .listener = listener, .port = listener.socket.address.getPort(), .reply = reply };
    }

    fn run(peer: *Peer, io: Io) !void {
        const stream = try peer.listener.accept(io);
        defer stream.close(io);
        var reader_buffer: [2048]u8 = undefined;
        var writer_buffer: [2048]u8 = undefined;
        var reader = stream.reader(io, &reader_buffer);
        var writer = stream.writer(io, &writer_buffer);
        var server: std.http.Server = .init(&reader.interface, &writer.interface);
        const request = try server.receiveHead();
        peer.head_len = request.head_buffer.len;
        @memcpy(peer.head[0..peer.head_len], request.head_buffer);
        // Leaving the body unread would reset the connection under the reply.
        try reader.interface.discardAll(@intCast(request.head.content_length orelse 0));
        try writer.interface.writeAll(peer.reply);
        try writer.interface.flush();
        if (peer.stall) try io.sleep(.fromSeconds(30), .awake);
    }

    /// Checks that a header line appears once, or that its name never does.
    fn expectHeader(peer: *const Peer, name: []const u8, value: ?[]const u8) !void {
        var lines = std.mem.splitSequence(u8, peer.head[0..peer.head_len], "\r\n");
        var count: usize = 0;
        while (lines.next()) |line| {
            const found = std.mem.cutScalar(u8, line, ':') orelse continue;
            if (!std.ascii.eqlIgnoreCase(found[0], name)) continue;
            count += 1;
            try std.testing.expectEqualStrings(value orelse "", std.mem.trim(u8, found[1], " "));
        }
        try std.testing.expectEqual(@as(usize, @intFromBool(value != null)), count);
    }
};

const Exchange = struct {
    options: RemoteCacheStore.Options = .{ .endpoint = "" },
    reply: []const u8 = ok_reply,
    stall: bool = false,
    publish: bool = false,
};

const entry_json = "{\"keyDigest\":\"k\",\"result\":1,\"meta\":null,\"createdAtMs\":0,\"recordedRunId\":\"r\",\"recordedEventSeq\":0}";
const ok_reply = "HTTP/1.1 200 OK\r\ncontent-length: " ++ std.fmt.comptimePrint("{d}", .{entry_json.len}) ++ "\r\n\r\n" ++ entry_json;

const chunked = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n" ++ std.fmt.comptimePrint("{x}", .{entry_json.len}) ++ "\r\n";

/// Runs one lookup or publication and reports whether the entry came back.
fn exchange(peer: *Peer, seen: *Observed, spec: Exchange) !bool {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    peer.* = try .listen(io, spec.reply);
    defer peer.listener.deinit(io);
    peer.stall = spec.stall;
    var worker = try io.concurrent(Peer.run, .{ peer, io });
    defer worker.cancel(io) catch {};
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    const endpoint = try std.fmt.allocPrint(allocator, "http://127.1:{d}/r", .{peer.port});
    defer allocator.free(endpoint);
    var options = spec.options;
    options.endpoint = endpoint;
    options.failures = seen.reporter();
    var remote = try RemoteCacheStore.init(allocator, options, cache.http.fromClient(&client), .{});
    defer remote.deinit();
    if (spec.publish) {
        const by: cache.RecordedBy = .{ .run_id = "r", .event_seq = 0 };
        return try remote.service().put(allocator, io, .{
            .key_digest = "k",
            .result = .{ .integer = 1 },
            .meta = .null,
            .created_at_ms = 0,
            .recorded_by = by,
        }) == .inserted;
    }
    var found = (try remote.service().get(allocator, io, "k", .{})) orelse return false;
    found.deinit();
    return true;
}

// Expected headers and messages were observed from RemoteCacheStore over
// Node 22's fetch at 22e35152356d4d1a9f46e8e93a26be620af7a1a6. This transport
// asks for identity bytes, where fetch asks for gzip and deflate.
test "configured headers reach the wire once, under the transport's own framing" {
    var peer: Peer = undefined;
    var seen: Observed = .{};
    try std.testing.expect(try exchange(&peer, &seen, .{}));
    try std.testing.expectStringStartsWith(&peer.head, "GET /r/ac/k HTTP/1.1\r\n");
    try peer.expectHeader("content-type", null);
    try peer.expectHeader("accept-encoding", "identity");

    const headers: []const std.http.Header = &.{
        .{ .name = "Authorization", .value = "Bearer t" },
        .{ .name = "User-Agent", .value = "cache-client" },
        .{ .name = "Content-Type", .value = "text/plain" },
        .{ .name = "Accept-Encoding", .value = "gzip" },
        .{ .name = "Content-Length", .value = "3" },
        .{ .name = "Host", .value = "other.example" },
        .{ .name = "Connection", .value = "keep-alive" },
        .{ .name = "X-Name", .value = "\xc3\xa9" },
    };
    for ([_]bool{ false, true }) |publish| {
        const reply = if (publish) "HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n" else ok_reply;
        try std.testing.expect(try exchange(&peer, &seen, .{ .options = .{ .endpoint = "", .headers = headers }, .publish = publish, .reply = reply }));
        try peer.expectHeader("authorization", "Bearer t");
        try peer.expectHeader("user-agent", "cache-client");
        try peer.expectHeader("content-type", "text/plain");
        try peer.expectHeader("accept-encoding", "identity");
        try peer.expectHeader("content-length", if (publish) "97" else null);
        try peer.expectHeader("connection", "close");
        try peer.expectHeader("x-name", "\xe9");
        var host: [32]u8 = undefined;
        try peer.expectHeader("host", try std.fmt.bufPrint(&host, "127.0.0.1:{d}", .{peer.port}));
    }

    try std.testing.expect(try exchange(&peer, &seen, .{ .reply = chunked ++ entry_json ++ "\r\n0\r\n\r\n" }));
    try std.testing.expect(try exchange(&peer, &seen, .{ .publish = true, .reply = "HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n" }));
    try peer.expectHeader("content-type", "application/json");
    try std.testing.expectEqual(@as(usize, 0), seen.count);
}

test "a header the transport cannot carry refuses before connecting" {
    var peer: Peer = undefined;
    var seen: Observed = .{};
    for ([_]std.http.Header{
        .{ .name = "x-name", .value = "\xe2\x9c\x93" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
        .{ .name = "keep-alive", .value = "timeout=5" },
        .{ .name = "upgrade", .value = "websocket" },
        .{ .name = "expect", .value = "100-continue" },
    }) |header| {
        const made = exchange(&peer, &seen, .{ .options = .{ .endpoint = "", .headers = &.{header} } });
        try std.testing.expectError(error.PersistenceFailed, made);
        try seen.expect(.persistence_failed, "the remote cache tier refused a lookup (TransportError)");
        try std.testing.expectEqual(@as(usize, 0), peer.head_len);
    }
}

test "transport refusals explain a status, a body and a deadline" {
    var peer: Peer = undefined;
    var seen: Observed = .{};
    const small: RemoteCacheStore.Options = .{ .endpoint = "", .max_response_bytes = 50 };
    const cases = [_]struct { Exchange, []const u8 }{
        .{ .{ .reply = "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\n\r\n" }, "the remote cache tier answered a lookup with HTTP 302" },
        .{ .{ .reply = "HTTP/1.1 503 Busy\r\ncontent-length: 0\r\n\r\n", .publish = true }, "the remote cache tier answered a publication with HTTP 503" },
        .{ .{ .reply = "HTTP/1.1 204 No Content\r\n\r\n" }, "the remote cache tier refused a lookup body (EmptyBodyError)" },
        .{ .{ .reply = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n" }, "the remote cache tier refused a lookup body" },
        .{ .{ .reply = "HTTP/1.1 200 OK\r\ncontent-length: 5000\r\n\r\n", .options = small }, "the remote cache tier returned 5000 bytes, past the 50-byte bound" },
        .{ .{ .reply = "HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n" ++ entry_json }, "the remote cache tier refused a lookup body (DecodeError)" },
        .{ .{ .reply = chunked ++ entry_json ++ "\r\n" }, "the remote cache tier refused a lookup body (DecodeError)" },
        .{ .{ .reply = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n" }, "the remote cache tier refused a lookup body (DecodeError)" },
        .{ .{ .reply = "HTTP/1.1 200 OK\r\ncontent-length: abc\r\n\r\n" }, "the remote cache tier refused a lookup (TransportError)" },
        .{ .{ .reply = "" }, "the remote cache tier refused a lookup (TransportError)" },
        .{ .{ .reply = "", .stall = true, .options = .{ .endpoint = "", .request_timeout_ms = 50 } }, "the remote cache tier did not finish within its configured deadline" },
        // Headers that arrive in time do not renew the one budget.
        .{ .{ .reply = "HTTP/1.1 200 OK\r\ncontent-length: 97\r\n\r\n{", .stall = true, .options = .{ .endpoint = "", .request_timeout_ms = 50 } }, "the remote cache tier did not finish within its configured deadline" },
    };
    for (cases) |case| {
        try std.testing.expectError(error.PersistenceFailed, exchange(&peer, &seen, case[0]));
        try seen.expect(.persistence_failed, case[1]);
    }
    // Without a declared length the transfer stops at the first excess byte.
    try std.testing.expectError(error.PersistenceFailed, exchange(&peer, &seen, .{ .reply = "HTTP/1.1 200 OK\r\n\r\n" ++ entry_json, .options = small }));
    try seen.expect(.persistence_failed, "the remote cache tier returned 51 bytes, past the 50-byte bound");
}

test "a refused connection reports its system code" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var peer: Peer = try .listen(io, "");
    peer.listener.deinit(io);
    const endpoint = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{peer.port});
    defer allocator.free(endpoint);
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    var seen: Observed = .{};
    var remote = try RemoteCacheStore.init(allocator, .{ .endpoint = endpoint, .failures = seen.reporter() }, cache.http.fromClient(&client), .{});
    defer remote.deinit();
    try std.testing.expectError(error.PersistenceFailed, remote.service().evict(allocator, io, "k", .{}));
    try seen.expect(.persistence_failed, "the remote cache tier refused an eviction (TransportError ECONNREFUSED)");
}
