//! Bounded HTTP CAS exchanges against locally scoped synthetic peers.
const builtin = @import("builtin");
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const credential = @import("../secrets/binding.zig").Redacted;
const crypto = @import("../crypto.zig");
const http = @import("remote_http.zig");
const remote = @import("remote.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const io = std.testing.io;
const gpa = std.testing.allocator;
const rt = artifacts.runtime(io, .standard);
const io_native = builtin.os.tag == .linux or builtin.os.tag == .macos;
const example_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const route = "/cas/" ++ example_digest;

const Pin = struct {
    endpoint: []const u8,
    numeric: Io.net.IpAddress,
    requests: usize = 0,
    accept: bool = true,
    method: ?http.Method = null,

    fn service(pin: *Pin) http.Authority {
        return .{ .context = pin, .pin = authorize };
    }

    fn authorize(context: ?*anyopaque, _: Io, target: credential, method: http.Method, deadline: Io.Clock.Timestamp) http.ConnectionError!?Io.net.IpAddress {
        const pin: *Pin = @ptrCast(@alignCast(context orelse return error.ProtocolError));
        pin.requests += 1;
        if (!pin.accept or deadline.clock != .awake or !std.mem.startsWith(u8, target.reveal(), pin.endpoint)) return null;
        if (pin.method) |required| if (required != method) return null;
        return pin.numeric;
    }
};

test "native artifact HTTP pins one local authority and refuses unscoped requests before connecting" {
    const Network = struct {
        calls: usize = 0,
        fn open(context: ?*anyopaque, _: Io, _: Io.net.IpAddress, _: Io.Clock.Timestamp) http.ConnectionError!Io.net.Stream {
            const network: *@This() = @ptrCast(@alignCast(context orelse return error.ProtocolError));
            network.calls += 1;
            return error.ConnectionClosed;
        }
    };
    const endpoint = "http://localhost:7879/cache%20root";
    var pin: Pin = .{ .endpoint = endpoint, .numeric = .{ .ip4 = .loopback(7879) }, .accept = false };
    var fake: Network = .{};
    var client = try http.Client.init(gpa, endpoint ++ "/", .{
        .authority = pin.service(),
        .connector = .{ .context = &fake, .open = Network.open },
    }, .{});
    defer client.deinit();
    const transport = client.transport();
    var request: remote.Request = .{
        .url = endpoint ++ route,
        .method = .get,
        .headers = &.{},
        .timeout = rt.bounded(300).timeout,
    };
    for ([_][]const u8{
        "http://localhost:7879/cache%20root-extra" ++ route,
        "http://localhost:7880/cache%20root" ++ route,
        endpoint ++ "/cas/subdirectory/" ++ example_digest,
        endpoint ++ route ++ "?redirect",
        endpoint ++ "/ac/key",
    }) |url| {
        request.url = url;
        try std.testing.expectError(error.InvalidConfiguration, transport.exchange(transport.context, io, gpa, request));
    }
    request.url = endpoint ++ route;
    request.headers = &.{ .{ .name = "authorization", .value = "Bearer fixture" }, .{ .name = "Authorization", .value = "Bearer extra" } };
    try std.testing.expectError(error.InvalidConfiguration, transport.exchange(transport.context, io, gpa, request));
    request.headers = &.{.{ .name = "host", .value = "other.fixture.invalid" }};
    try std.testing.expectError(error.InvalidConfiguration, transport.exchange(transport.context, io, gpa, request));
    try std.testing.expectEqual(@as(usize, 0), pin.requests);
    if (io_native) {
        request.headers = &.{};
        try std.testing.expectError(error.TransportFailed, transport.exchange(transport.context, io, gpa, request));
        try std.testing.expectEqual(@as(usize, 1), pin.requests);

        pin.accept = true;
        pin.numeric.setPort(7880);
        try std.testing.expectError(error.TransportFailed, transport.exchange(transport.context, io, gpa, request));
        try std.testing.expectEqual(@as(usize, 2), pin.requests);
        pin.numeric = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 7879 } };
        try std.testing.expectError(error.TransportFailed, transport.exchange(transport.context, io, gpa, request));
    }
    try std.testing.expectEqual(@as(usize, 0), fake.calls);
    for ([_][]const u8{
        "http://outside.fixture.invalid",
        "http://localhost/user/../cache",
        "http://localhost/%2e%2E/cache",
        "http://localhost/cache%2F../other",
        "http://user@localhost",
        "http://localhost?a",
        "https://localhost",
    }) |base| {
        try std.testing.expectError(error.InvalidConfiguration, http.Client.init(gpa, base, .{ .authority = pin.service() }, .{}));
    }
}

test "native artifact HTTP preserves HEAD and range status while bounding each supported response framing" {
    if (!io_native) return error.SkipZigTest;
    var socket = try listen(io);
    defer socket.deinit(io);
    const endpoint = try std.fmt.allocPrint(gpa, "http://localhost:{d}/tenant", .{socket.socket.address.getPort()});
    defer gpa.free(endpoint);
    const target = try std.fmt.allocPrint(gpa, "{s}{s}", .{ endpoint, route });
    defer gpa.free(target);
    var pin: Pin = .{ .endpoint = endpoint, .numeric = socket.socket.address };
    var client = try http.Client.init(gpa, endpoint, .{ .authority = pin.service() }, .{});
    defer client.deinit();
    const transport = client.transport();

    for ([_]struct {
        status: u16,
        bytes: []const u8,
        method: http.Method = .get,
        bound: usize = 4,
        body: ?[]const u8 = null,
        length: ?u64 = null,
        range: ?[]const u8 = null,
    }{
        .{ .status = 200, .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest", .body = "test", .length = 4 },
        .{ .status = 200, .bytes = "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: ChUnKeD\r\n\r\n2;a=b\r\nte\r\n2\r\nst\r\n0\r\nX-Fixture: ok\r\n\r\n", .body = "test" },
        .{ .status = 200, .bytes = "HTTP/1.0 200 OK\r\n\r\ntest", .body = "test" },
        .{ .status = 200, .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 700000\r\nContent-Encoding: gzip\r\n\r\n", .method = .head, .length = 700000 },
        .{
            .status = 308,
            .bytes = "HTTP/1.1 308 Resume Incomplete\r\nRange: bytes=0-1\r\nLocation: https://elsewhere.fixture.invalid/\r\nContent-Length: 3000\r\n\r\n",
            .method = .put,
            .bound = 0,
            .length = 3000,
            .range = "bytes=0-1",
        },
        .{ .status = 307, .bytes = "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://elsewhere.fixture.invalid/\r\n\r\n" },
        .{ .status = 204, .bytes = "HTTP/1.1 204 No Content\r\n\r\n" },
    }) |fixture| {
        const reply: WireReply = .{
            .head = fixture.bytes,
            .expected_method = fixture.method,
            .expected_path = "/tenant" ++ route,
            .expected_range = if (fixture.method == .put) "bytes */4" else null,
        };
        var peer = try io.concurrent(serveWire, .{ &socket, reply });
        defer stop(&peer);
        const answer = try transport.exchange(transport.context, io, gpa, .{
            .method = fixture.method,
            .url = target,
            .max_response_bytes = fixture.bound,
            .headers = if (fixture.method == .put)
                &.{.{ .name = "Content-Range", .value = "bytes */4" }}
            else
                &.{.{ .name = "X-Fixture", .value = "isolated" }},
            .timeout = rt.bounded(1000).timeout,
        });
        defer answer.deinit(gpa);
        try peer.await(io);
        try std.testing.expectEqual(fixture.status, answer.status);
        try std.testing.expectEqual(fixture.length, answer.content_length);
        try expectText(fixture.range, answer.range);
        try expectText(fixture.body, answer.body);
    }
    try std.testing.expectEqual(@as(usize, 7), pin.requests);
}

test "native artifact HTTP rejects oversize and truncated bodies and closes timed-out or cancelled peers" {
    if (!io_native) return error.SkipZigTest;
    var socket = try listen(io);
    defer socket.deinit(io);
    const endpoint = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}", .{socket.socket.address.getPort()});
    defer gpa.free(endpoint);
    const target = try std.fmt.allocPrint(gpa, "{s}{s}", .{ endpoint, route });
    defer gpa.free(target);
    var pin: Pin = .{ .endpoint = endpoint, .numeric = socket.socket.address };
    var client = try http.Client.init(gpa, endpoint, .{ .authority = pin.service() }, .{ .download_bytes = 4 });
    defer client.deinit();
    const transport = client.transport();
    for ([_][]const u8{
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.0 200 OK\r\n\r\n12345",
    }) |wire| {
        var peer = try io.concurrent(serveWire, .{ &socket, .{ .head = wire, .expected_path = route } });
        defer stop(&peer);
        try std.testing.expectError(error.TransportFailed, transport.exchange(transport.context, io, gpa, .{
            .method = .get,
            .url = target,
            .max_response_bytes = 20,
            .headers = &.{},
            .timeout = rt.bounded(1000).timeout,
        }));
        try peer.await(io);
    }

    const stall = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
    {
        var peer = try io.concurrent(serveWire, .{ &socket, .{ .head = stall, .expected_path = route, .wait_for_close = true } });
        defer stop(&peer);
        try std.testing.expectError(error.TransportFailed, transport.exchange(transport.context, io, gpa, .{
            .method = .get,
            .url = target,
            .max_response_bytes = 4,
            .headers = &.{},
            .timeout = rt.bounded(75).timeout,
        }));
        try peer.await(io);
    }
    {
        var initiated: Io.Event = .unset;
        var peer = try io.concurrent(serveWire, .{ &socket, .{
            .head = stall,
            .expected_path = route,
            .wait_for_close = true,
            .initiated = &initiated,
        } });
        defer stop(&peer);
        var inflight = try io.concurrent(exchangeFixture, .{ transport, .{
            .method = .get,
            .url = target,
            .max_response_bytes = 4,
            .headers = &.{},
            .timeout = rt.bounded(3000).timeout,
        } });
        defer if (inflight.any_future != null) {
            if (inflight.cancel(io)) |answer| answer.deinit(gpa) else |_| {}
        };
        try initiated.wait(io);
        try std.testing.expectError(error.Canceled, inflight.cancel(io));
        try peer.await(io);
    }
}

test "native artifact HTTP joins the hosted CAS with read and write bearer roles" {
    if (!io_native) return error.SkipZigTest;
    const read = "cas-synthetic-Reader-fixture";
    const write = "cas-synthetic-Writer-fixture";
    const namespace = "fixture/cas-client";
    const read_hash = try crypto.Digest.standard.digest(read);
    const write_hash = try crypto.Digest.standard.digest(write);
    var auth = try artifacts.hosted_authority.Authority.init(gpa, .standard, .{
        .namespace = namespace,
        .read_token_hash = &read_hash,
        .write_token_hash = &write_hash,
    });
    defer auth.deinit();
    var blobs = artifacts.memory.MemoryStore.init(gpa);
    defer blobs.deinit();
    var cache = try artifacts.http_server.Server.init(namespace, .{ .memory = &blobs }, auth.service(), auth.budget(), .{});
    var socket = try listen(io);
    defer socket.deinit(io);
    var listener = try artifacts.hosted_listener.Listener.init(&socket, &cache, null, .{ .request_timeout = .fromSeconds(5) });
    var serving = try io.concurrent(artifacts.hosted_listener.Listener.run, .{ &listener, rt, gpa, 2 });
    defer stop(&serving);

    const endpoint = try std.fmt.allocPrint(gpa, "http://{f}", .{socket.socket.address});
    defer gpa.free(endpoint);
    var pin: Pin = .{ .endpoint = endpoint, .numeric = socket.socket.address };
    var client = try http.Client.init(gpa, endpoint, .{ .authority = pin.service() }, .{});
    defer client.deinit();
    var writer = try remote.RemoteStore.init(gpa, client.transport(), .{
        .endpoint = endpoint,
        .headers = &.{.{ .name = "Authorization", .value = "Bearer " ++ write }},
        .chunk_bytes = 3,
    });
    defer writer.deinit();
    var reader = try remote.RemoteStore.init(gpa, client.transport(), .{
        .endpoint = endpoint,
        .headers = &.{.{ .name = "Authorization", .value = "Bearer " ++ read }},
    });
    defer reader.deinit();
    // The native host refuses ranged PUT and the remote store retries the whole blob.
    const contents = "local immutable artifact";
    const digest = try writer.store().put(rt, gpa, contents);
    const obtained = try reader.store().getAddress(rt, gpa, digest);
    defer obtained.deinit(gpa);
    try std.testing.expectEqualStrings(contents, obtained.found);
    try std.testing.expect(try reader.store().has(rt, gpa, &digest.text()));
    try std.testing.expectError(error.TransportFailed, reader.store().put(rt, gpa, "must be refused"));
    const missing = try rt.hash.hash("not uploaded");
    const absent = try reader.store().findMissingAddresses(rt, gpa, &.{ digest, missing });
    defer gpa.free(absent);
    try std.testing.expectEqualSlices(artifacts.Digest, &.{missing}, absent);
    try std.testing.expectError(error.Canceled, serving.cancel(io));
}

const WireReply = struct {
    head: []const u8,
    expected_path: []const u8,
    expected_method: http.Method = .get,
    expected_range: ?[]const u8 = null,
    wait_for_close: bool = false,
    initiated: ?*Io.Event = null,
};

fn listen(runtime_io: Io) !Io.net.Server {
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    return address.listen(runtime_io, .{});
}

fn serveWire(listener: *Io.net.Server, reply: WireReply) !void {
    const stream = try listener.accept(io);
    defer stream.close(io);
    var buffer: [4096]u8 = undefined;
    var writer_buffer: [256]u8 = undefined;
    var input = stream.reader(io, &buffer);
    var output = stream.writer(io, &writer_buffer);
    var parsed: std.http.Server = .init(&input.interface, &output.interface);
    const request = try parsed.receiveHead();
    try std.testing.expectEqual(switch (reply.expected_method) {
        .get => std.http.Method.GET,
        .head => .HEAD,
        .put => .PUT,
        .post => .POST,
    }, request.head.method);
    try std.testing.expectEqualStrings(reply.expected_path, request.head.target);
    if (reply.expected_method == .put) try std.testing.expectEqual(@as(?u64, 0), request.head.content_length);
    var fields = request.iterateHeaders();
    var received_range: ?[]const u8 = null;
    while (fields.next()) |header| if (std.ascii.eqlIgnoreCase(header.name, "content-range")) {
        try std.testing.expectEqual(@as(?[]const u8, null), received_range);
        received_range = header.value;
    };
    try expectText(reply.expected_range, received_range);
    try output.interface.writeAll(reply.head);
    try output.interface.flush();
    if (reply.initiated) |event| event.set(io);
    if (reply.wait_for_close) try expectDisconnect(&input, reply.initiated != null);
}

fn expectDisconnect(input: *Io.net.Stream.Reader, cancellation_case: bool) !void {
    const bytes = input.interface.peekGreedy(1) catch |err| {
        if (err == error.EndOfStream) return;
        // The client may cancel before consuming the response headers.
        // Closing a TCP socket with unread bytes can reset its peer.
        if (err == error.ReadFailed) {
            if (input.err) |cause| if (cause == error.ConnectionResetByPeer) return;
        }
        std.log.warn("artifact HTTP fixture disconnect: cancellation={}, read={t}, socket={?}", .{ cancellation_case, err, input.err });
        return err;
    };
    try std.testing.expectEqual(@as(usize, 0), bytes.len);
}

fn exchangeFixture(transport: remote.Transport, request: remote.Request) artifacts.ArtifactStoreError!remote.Response {
    return transport.exchange(transport.context, io, gpa, request);
}

fn stop(future: anytype) void {
    if (future.any_future == null) return;
    future.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("artifact HTTP fixture stopped with {t}", .{err}),
    };
}

fn expectText(expected: ?[]const u8, actual: ?[]const u8) !void {
    if (expected) |bytes| {
        try std.testing.expectEqualStrings(bytes, actual orelse return error.TestUnexpectedResult);
    } else {
        try std.testing.expectEqual(@as(?[]const u8, null), actual);
    }
}

/// Optional fixture entry for a loopback TLS peer. It serves a fixed body
/// from a cert whose only DNS subject is localhost and accepts three handshakes.
pub fn tlsConformance(allocator: Allocator, runtime_io: Io, numeric: Io.net.IpAddress, ca_path: []const u8) !void {
    const runtime = artifacts.runtime(runtime_io, .standard);
    var roots: std.crypto.Certificate.Bundle = .empty;
    defer roots.deinit(allocator);
    try roots.addCertsFromFilePathAbsolute(allocator, runtime_io, Io.Clock.real.now(runtime_io), ca_path);
    var empty: std.crypto.Certificate.Bundle = .empty;
    defer empty.deinit(allocator);
    var lock: Io.RwLock = .init;

    for ([_]struct { name: []const u8, roots: *std.crypto.Certificate.Bundle, allowed: bool }{
        .{ .name = "localhost", .roots = &roots, .allowed = true },
        .{ .name = "different.fixture.invalid", .roots = &roots, .allowed = false },
        .{ .name = "localhost", .roots = &empty, .allowed = false },
    }) |fixture| {
        const endpoint = try std.fmt.allocPrint(allocator, "https://{s}:{d}", .{ fixture.name, numeric.getPort() });
        defer allocator.free(endpoint);
        const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ endpoint, route });
        defer allocator.free(url);
        var pin: Pin = .{ .endpoint = endpoint, .numeric = numeric, .method = .get };
        var client = try http.Client.init(allocator, endpoint, .{ .authority = pin.service(), .trust = .{ .bundle = fixture.roots, .lock = &lock } }, .{});
        defer client.deinit();
        const service = client.transport();
        const result = service.exchange(service.context, runtime_io, allocator, .{
            .method = .get,
            .url = url,
            .timeout = runtime.bounded(4000).timeout,
            .max_response_bytes = 32,
            .headers = &.{.{ .name = "Authorization", .value = "Bearer isolated-tls-fixture" }},
        });
        if (fixture.allowed) {
            const answer = try result;
            defer answer.deinit(allocator);
            try std.testing.expectEqual(@as(u16, 200), answer.status);
            try std.testing.expectEqualStrings("TLS fixture", answer.body.?);
        } else try std.testing.expectError(error.TransportFailed, result);
        try std.testing.expectEqual(@as(usize, 1), pin.requests);
    }
}
