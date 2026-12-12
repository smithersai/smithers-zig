//! Local socket fixtures for the result-only hosted cache listener.
const std = @import("std");
const builtin = @import("builtin");
const artifacts = @import("../artifacts.zig");
const crypto = @import("../crypto.zig");
const hosted = @import("hosted_listener.zig");

const Io = std.Io;
const io = std.testing.io;
const gpa = std.testing.allocator;
const Runtime = artifacts.Runtime;
const Error = artifacts.ArtifactStoreError;
const rt = artifacts.runtime(io, .standard);
const realm = "fixtures/cache";
const native_network = builtin.os.tag == .linux or builtin.os.tag == .macos;
const reader_token = "Bearer fixture-Read-002";
const writer_token = "Bearer fixture-Write-005";

test "hosted listener admits only authorized uploads before emitting Continue" {
    if (!native_network) return error.SkipZigTest;
    var socket = try loopback();
    defer socket.deinit(io);
    var auth = try syntheticAuthority();
    defer auth.deinit();
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var rows = artifacts.action_cache.Memory.init(gpa, .{});
    defer rows.deinit();
    var cache = try artifacts.http_server.Server.init(realm, .{ .memory = &blobs }, auth.service(), null, .{});
    cache.actions = rows.service();
    var listener = try hosted.Listener.init(&socket, &cache, null, .{ .request_timeout = .fromSeconds(5) });

    const request_line = "PUT /ac/team%2Fbuild HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n";
    const expect_head = "Content-Length: 4\r\nExpect: 100-Continue\r\n";
    const unauthorized = try exchange(&listener, request_line ++ expect_head ++ "\r\n", false);
    defer gpa.free(unauthorized);
    try expectReply(unauthorized, 401, "");
    try std.testing.expect(std.mem.find(u8, unauthorized, "www-authenticate: Bearer realm=\"smithers-build-cache\"") != null);
    try std.testing.expect(std.mem.find(u8, unauthorized, "100 Continue") == null);
    const denied = try exchange(&listener, request_line ++ expect_head ++ "Authorization: " ++ reader_token ++ "\r\n\r\n", false);
    defer gpa.free(denied);
    try expectReply(denied, 403, "{\"error\":\"this credential may read the cache but not publish to it\"}");
    try std.testing.expect(std.mem.find(u8, denied, "100 Continue") == null);

    {
        var task = try io.concurrent(hosted.Listener.serveOne, .{ &listener, rt, gpa });
        defer cancel(&task);
        const peer = try listener.address().connect(io, .{ .mode = .stream });
        defer peer.close(io);
        var out_buffer: [256]u8 = undefined;
        var out = peer.writer(io, &out_buffer);
        try out.interface.writeAll(request_line ++ expect_head ++ "Authorization: " ++ writer_token ++ "\r\n\r\n");
        try out.interface.flush();
        var in_buffer: [512]u8 = undefined;
        var input = peer.reader(io, &in_buffer);
        const continuation = "HTTP/1.1 100 Continue\r\n\r\n";
        try std.testing.expectEqualStrings(continuation, try input.interface.take(continuation.len));
        try out.interface.writeAll("true");
        try out.interface.flush();
        const accepted = try input.interface.allocRemaining(gpa, .limited(4096));
        defer gpa.free(accepted);
        try task.await(io);
        try expectReply(accepted, 201, "{\"keyDigest\":\"team/build\"}");
    }
    const lookup = try exchange(&listener, "GET /cas/%2e%2E/ac/team%2Fbuild?ignored=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: " ++ reader_token ++ "\r\n\r\n", false);
    defer gpa.free(lookup);
    try expectReply(lookup, 200, "true");

    const cas = "bytes";
    const digest = try rt.hash.hash(cas);
    const cas_head = try std.fmt.allocPrint(gpa, "PUT /cas/{s} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {s}\r\n" ++
        "Content-Type: application/octet-stream\r\nContent-Encoding: Identity\r\nTransfer-Encoding: ChUnKeD\r\n\r\n5\r\n{s}\r\n0\r\n\r\n", .{ &digest.text(), writer_token, cas });
    defer gpa.free(cas_head);
    const published = try exchange(&listener, cas_head, true);
    defer gpa.free(published);
    try expectReply(published, 201, "");
    const cas_get = try std.fmt.allocPrint(gpa, "GET /cas/{s} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {s}\r\n\r\n", .{ &digest.text(), reader_token });
    defer gpa.free(cas_get);
    const body = try exchange(&listener, cas_get, false);
    defer gpa.free(body);
    try expectReply(body, 200, cas);
}

test "hosted listener projects public healthz, coalesces checks, and answers readiness failures" {
    if (!native_network) return error.SkipZigTest;
    const Probe = struct {
        calls: std.atomic.Value(usize) = .init(0),
        fail: std.atomic.Value(bool) = .init(false),
        started: Io.Event = .unset,
        release: Io.Event = .unset,

        fn check(context: ?*anyopaque, active_io: Io, timeout: Io.Timeout) Error!void {
            const probe: *@This() = @ptrCast(@alignCast(context.?));
            if (timeout != .deadline) return error.InvalidConfiguration;
            _ = probe.calls.fetchAdd(1, .monotonic);
            probe.started.set(active_io);
            try probe.release.wait(active_io);
            if (probe.fail.load(.monotonic)) return error.TransportFailed;
        }
    };
    var socket = try loopback();
    defer socket.deinit(io);
    var auth = try syntheticAuthority();
    defer auth.deinit();
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var cache = try artifacts.http_server.Server.init(realm, .{ .memory = &blobs }, auth.service(), null, .{});
    var probe: Probe = .{};
    var listener = try hosted.Listener.init(&socket, &cache, .{ .context = &probe, .check = Probe.check }, .{ .request_timeout = .fromSeconds(5) });

    const first_request = "GET /healthz?check=1 HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const next_request = "HEAD /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var first = try io.concurrent(exchange, .{ &listener, first_request, false });
    defer cancel(&first);
    try probe.started.wait(io);
    var second = try io.concurrent(exchange, .{ &listener, next_request, false });
    defer cancel(&second);
    try awaitReadinessWaiter(&listener);
    try std.testing.expectEqual(@as(usize, 1), probe.calls.load(.monotonic));
    probe.release.set(io);

    const first_reply = try first.await(io);
    defer gpa.free(first_reply);
    try expectReply(first_reply, 200, "{\"ok\":true}");
    const second_reply = try second.await(io);
    defer gpa.free(second_reply);
    try expectReply(second_reply, 200, "");

    const cached = try exchange(&listener, first_request, false);
    defer gpa.free(cached);
    try expectReply(cached, 200, "{\"ok\":true}");
    try std.testing.expectEqual(@as(usize, 1), probe.calls.load(.monotonic));

    const refused = try exchange(&listener, "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\nExpect: 100-continue\r\n\r\n", false);
    defer gpa.free(refused);
    try expectReply(refused, 405, "");
    try std.testing.expect(std.mem.find(u8, refused, "allow: GET, HEAD") != null);

    const outside = try exchange(&listener, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", false);
    defer gpa.free(outside);
    try expectReply(outside, 401, "");

    try listener.health.gate.lock(io);
    listener.health.last_healthy.?.nanoseconds -= Io.Duration.fromSeconds(2).nanoseconds;
    listener.health.gate.unlock(io);
    probe.fail.store(true, .monotonic);
    const failed = try exchange(&listener, first_request, false);
    defer gpa.free(failed);
    try expectReply(failed, 503, "{\"error\":\"the cache tier failed to answer\"}");
    try std.testing.expectEqual(@as(usize, 2), probe.calls.load(.monotonic));
    probe.fail.store(false, .monotonic);
    const recovered = try exchange(&listener, first_request, false);
    defer gpa.free(recovered);
    try expectReply(recovered, 200, "{\"ok\":true}");
    try std.testing.expectEqual(@as(usize, 3), probe.calls.load(.monotonic));
}

test "hosted listener bounds header, body and socket progress and refuses ambiguous framing" {
    if (!native_network) return error.SkipZigTest;
    var socket = try loopback();
    defer socket.deinit(io);
    var auth = try syntheticAuthority();
    defer auth.deinit();
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var rows = artifacts.action_cache.Memory.init(gpa, .{});
    defer rows.deinit();
    var cache = try artifacts.http_server.Server.init(realm, .{ .memory = &blobs }, auth.service(), null, .{
        .body_idle_ms = 75,
    });
    cache.actions = rows.service();
    var listener = try hosted.Listener.init(&socket, &cache, null, .{ .request_timeout = .fromSeconds(5) });

    const base = "PUT /ac/entry HTTP/1.1\r\nHost: localhost\r\nAuthorization: " ++ writer_token ++ "\r\nContent-Type: application/json\r\n";
    for ([_]struct { raw: []const u8, status: u16, body: []const u8 }{
        .{ .raw = base ++ "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n", .status = 400, .body = "{\"error\":\"request framing is invalid\"}" },
        .{ .raw = base ++ "Content-Length: 4\r\nHost: other.fixture.invalid\r\n\r\n", .status = 400, .body = "{\"error\":\"request framing is invalid\"}" },
        .{ .raw = base ++ "Content-Length: 4\r\nExpect: cache-continue\r\n\r\n", .status = 417, .body = "{\"error\":\"request expectation is unsupported\"}" },
        .{ .raw = base ++ "Content-Length: 4\r\n\r\ntr", .status = 400, .body = "{\"error\":\"content-length does not match the request body\"}" },
        .{ .raw = base ++ "Transfer-Encoding: chunked\r\n\r\n4\r\ntrue\r\n", .status = 400, .body = "{\"error\":\"request body framing is invalid\"}" },
    }) |fixture| {
        const reply = try exchange(&listener, fixture.raw, true);
        defer gpa.free(reply);
        try expectReply(reply, fixture.status, fixture.body);
    }
    const stalled = try exchange(&listener, base ++ "Content-Length: 4\r\n\r\n", false);
    defer gpa.free(stalled);
    try expectReply(stalled, 503, "{\"error\":\"the cache tier failed to answer\"}");
    const missing = try exchange(&listener, "GET /ac/entry HTTP/1.1\r\nHost: localhost\r\nAuthorization: " ++ reader_token ++ "\r\n\r\n", false);
    defer gpa.free(missing);
    try expectReply(missing, 404, "");

    listener.options.request_timeout = .fromMilliseconds(75);
    const peer = try listener.address().connect(io, .{ .mode = .stream });
    defer peer.close(io);
    try std.testing.expectError(error.RequestTimeout, listener.serveOne(rt, gpa));
}

test "hosted listener joins blocked peers on cancellation and keeps the caller socket open" {
    if (!native_network) return error.SkipZigTest;
    var socket = try loopback();
    defer socket.deinit(io);
    var auth = try syntheticAuthority();
    defer auth.deinit();
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var cache = try artifacts.http_server.Server.init(realm, .{ .memory = &blobs }, auth.service(), null, .{});
    var listener = try hosted.Listener.init(&socket, &cache, null, .{ .request_timeout = .fromSeconds(5) });
    try std.testing.expectError(error.InvalidConcurrency, listener.run(rt, gpa, 0));

    var running = try io.concurrent(hosted.Listener.run, .{ &listener, rt, gpa, 2 });
    defer cancel(&running);
    const blocked = try listener.address().connect(io, .{ .mode = .stream });
    defer blocked.close(io);
    var send_buffer: [32]u8 = undefined;
    var sending = blocked.writer(io, &send_buffer);
    try sending.interface.writeAll("GET /");
    try sending.interface.flush();

    const health = "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const served = try wireExchange(listener.address(), health, false);
    defer gpa.free(served);
    try expectReply(served, 200, "{\"ok\":true}");
    try std.testing.expectError(error.Canceled, running.cancel(io));
    var read_buffer: [32]u8 = undefined;
    var receiving = blocked.reader(io, &read_buffer);
    // Cancellation can close before the kernel consumes the partial request.
    // The peer may see a reset in that case instead of a clean EOF.
    if (receiving.interface.peekGreedy(1)) |_| {
        return error.TestUnexpectedResult;
    } else |err| switch (err) {
        error.EndOfStream => {},
        error.ReadFailed => try std.testing.expectEqual(error.ConnectionResetByPeer, receiving.err orelse return err),
    }
    const still_open = try exchange(&listener, health, false);
    defer gpa.free(still_open);
    try expectReply(still_open, 200, "{\"ok\":true}");
}

fn awaitReadinessWaiter(listener: *hosted.Listener) !void {
    const start = Io.Clock.awake.now(io);
    while (start.durationTo(Io.Clock.awake.now(io)).nanoseconds < Io.Duration.fromSeconds(1).nanoseconds) {
        try listener.health.gate.lock(io);
        const joined = listener.health.waiters > 0;
        listener.health.gate.unlock(io);
        if (joined) return;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestMissingReadinessWaiter;
}

fn loopback() !Io.net.Server {
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    return address.listen(io, .{});
}

fn syntheticAuthority() !artifacts.hosted_authority.Authority {
    const read = try crypto.Digest.standard.digest(reader_token["Bearer ".len..]);
    const write = try crypto.Digest.standard.digest(writer_token["Bearer ".len..]);
    return artifacts.hosted_authority.Authority.init(gpa, .standard, .{
        .namespace = realm,
        .read_token_hash = &read,
        .write_token_hash = &write,
    });
}

fn exchange(listener: *hosted.Listener, request: []const u8, finish_upload: bool) ![]u8 {
    var serving = try io.concurrent(hosted.Listener.serveOne, .{ listener, rt, gpa });
    defer cancel(&serving);
    const reply = try wireExchange(listener.address(), request, finish_upload);
    errdefer gpa.free(reply);
    try serving.await(io);
    return reply;
}

fn wireExchange(address: Io.net.IpAddress, request: []const u8, finish_upload: bool) ![]u8 {
    const peer = try address.connect(io, .{ .mode = .stream });
    defer peer.close(io);
    var wire_buffer: [512]u8 = undefined;
    var wire = peer.writer(io, &wire_buffer);
    try wire.interface.writeAll(request);
    try wire.interface.flush();
    if (finish_upload) try peer.shutdown(io, .send);
    var input_buffer: [512]u8 = undefined;
    var input = peer.reader(io, &input_buffer);
    return input.interface.allocRemaining(gpa, .limited(4096));
}

fn cancel(task: anytype) void {
    if (task.any_future == null) return;
    const output = task.cancel(io) catch |err| switch (err) {
        error.Canceled => return,
        else => {
            std.log.err("loopback fixture connection ended with {t}", .{err});
            return;
        },
    };
    if (comptime @TypeOf(output) == []u8) gpa.free(output);
}

fn expectReply(wire: []const u8, status: u16, body: []const u8) !void {
    const delimiter = std.mem.find(u8, wire, "\r\n\r\n") orelse return error.TestMissingResponseHead;
    const head = wire[0..delimiter];
    const start = try std.fmt.allocPrint(gpa, "HTTP/1.1 {d} ", .{status});
    defer gpa.free(start);
    try std.testing.expect(std.mem.startsWith(u8, head, start));
    try std.testing.expect(std.mem.find(u8, head, "Smithers-Cache-Contract: result-only-v1") != null);
    try std.testing.expectEqualStrings(body, wire[delimiter + 4 ..]);
}
