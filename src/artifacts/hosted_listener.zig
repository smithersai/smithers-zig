//! HTTP/1 transport for a scoped cache on a caller-owned loopback listener.
const std = @import("std");
const local_authority = @import("../gateway/authority.zig");
const http = @import("http_server.zig");
const remote = @import("remote.zig");
const r2 = @import("r2.zig");
const contract = @import("store.zig");

const Io = std.Io;
const Http = std.http;
const Allocator = std.mem.Allocator;
const Runtime = contract.Runtime;
const Error = contract.ArtifactStoreError;
const max_header_bytes = 32 * 1024;
const max_headers = 128;
const max_target_bytes = 8192;
const max_workers = 64;
const health_freshness: Io.Duration = .fromMilliseconds(1000);

pub const Readiness = struct {
    context: ?*anyopaque,
    /// Check the mounted dependencies within the deadline. The callback
    /// borrows this request's cancelable scope.
    check: *const fn (?*anyopaque, Io, Io.Timeout) Error!void,
};

pub const Stage = enum { accept, head, body, readiness, write, deadline };
pub const Observer = struct {
    context: ?*anyopaque,
    failed: *const fn (?*anyopaque, Stage, anyerror) void,
};

pub const Options = struct {
    request_timeout: Io.Duration = .fromSeconds(90),
    observer: ?Observer = null,
};

pub const Listener = struct {
    socket: *Io.net.Server,
    cache: *http.Server,
    options: Options,
    readiness: ?Readiness,
    health: HealthState = .{},

    /// Both the accepted scope and the listening socket borrow caller
    /// ownership. Cancel and join serving tasks before releasing either.
    pub fn init(socket: *Io.net.Server, cache: *http.Server, readiness: ?Readiness, options: Options) Error!Listener {
        if (!loopback(socket.socket.address) or cache.authority.authorize_headers == null or
            cache.authority.authorize != null or options.request_timeout.nanoseconds <= 0)
            return error.InvalidConfiguration;
        return .{ .socket = socket, .cache = cache, .readiness = readiness, .options = options };
    }

    pub fn address(listener: *const Listener) Io.net.IpAddress {
        return listener.socket.socket.address;
    }

    /// Accept one peer. Each accepted connection serves a single request.
    pub fn serveOne(listener: *Listener, runtime: Runtime, allocator: Allocator) !void {
        const stream = try listener.accept(runtime.io);
        try listener.serveAccepted(runtime, allocator, stream);
    }

    /// A peer's framing or I/O failure ends only its own connection scope.
    /// Canceling this loop joins every active request before it returns.
    pub fn run(listener: *Listener, runtime: Runtime, allocator: Allocator, connections: usize) !void {
        if (connections == 0 or connections > max_workers) return error.InvalidConcurrency;
        const Result = union(enum) { worker: anyerror!void };
        var results: [max_workers]Result = undefined;
        var tasks = Io.Select(Result).init(runtime.io, &results);
        defer tasks.cancelDiscard();
        for (0..connections) |_| try tasks.concurrent(.worker, acceptLoop, .{ listener, runtime, allocator });
        return (try tasks.await()).worker;
    }

    fn accept(listener: *Listener, io: Io) !Io.net.Stream {
        return listener.socket.accept(io) catch |err| {
            if (err != error.Canceled) listener.report(.accept, err);
            return err;
        };
    }

    fn acceptLoop(listener: *Listener, runtime: Runtime, allocator: Allocator) !void {
        while (true) {
            const stream = listener.accept(runtime.io) catch |err| switch (err) {
                error.ConnectionAborted => continue,
                else => return err,
            };
            listener.serveAccepted(runtime, allocator, stream) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory, error.ConcurrencyUnavailable => return err,
                else => continue,
            };
        }
    }

    fn serveAccepted(listener: *Listener, parent: Runtime, allocator: Allocator, stream: Io.net.Stream) !void {
        const io = parent.io;
        defer stream.close(io);
        var runtime = parent;
        const local = Io.Timeout{ .duration = .{ .raw = listener.options.request_timeout, .clock = .awake } };
        runtime.timeout = earlier(io, parent.timeout, local);
        const Result = union(enum) { handled: anyerror!void, deadline: Io.Cancelable!void };
        var results: [2]Result = undefined;
        var tasks = Io.Select(Result).init(io, &results);
        defer tasks.cancelDiscard();
        try tasks.concurrent(.deadline, Io.Timeout.sleep, .{ runtime.timeout, io });
        try tasks.concurrent(.handled, handle, .{ listener, runtime, allocator, stream });
        switch (try tasks.await()) {
            .handled => |done| try done,
            .deadline => |timer| {
                try timer;
                listener.report(.deadline, error.RequestTimeout);
                return error.RequestTimeout;
            },
        }
    }

    fn handle(listener: *Listener, runtime: Runtime, allocator: Allocator, stream: Io.net.Stream) !void {
        var read_buffer: [max_header_bytes]u8 = undefined;
        var write_buffer: [4096]u8 = undefined;
        var input = stream.reader(runtime.io, &read_buffer);
        var output = stream.writer(runtime.io, &write_buffer);
        var protocol: Http.Server = .init(&input.interface, &output.interface);
        const raw_head = protocol.reader.receiveHead() catch |err| {
            if (input.err) |cause| if (cause == error.Canceled) return error.Canceled;
            listener.report(.head, @as(?anyerror, input.err) orelse err);
            if (err != error.HttpHeadersOversize) return err;
            return writeEarly(&output.interface, .request_header_fields_too_large);
        };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        // Own the header bytes: initializing the standard body reader can
        // overwrite the socket's input buffer while the cache uses headers.
        const stored_head = try arena.allocator().dupe(u8, raw_head);
        canonicalFraming(stored_head);
        const parsed = Http.Server.Request.Head.parse(stored_head) catch |err| {
            listener.report(.head, err);
            return writeEarly(&output.interface, .bad_request);
        };
        var request: Http.Server.Request = .{ .server = &protocol, .head_buffer = stored_head, .head = parsed };
        var headers_buffer: [max_headers]remote.Header = undefined;
        const head = normalizeHead(arena.allocator(), &request, listener.address().getPort(), &headers_buffer) catch |err| {
            if (err == error.OutOfMemory) return err;
            listener.report(.head, err);
            return send(&request, switch (err) {
                error.TooManyHeaders => problem(431, "request headers exceed the configured bound"),
                error.UnsupportedExpectation => problem(417, "request expectation is unsupported"),
                error.UnsupportedEncoding => problem(415, "request content encoding is unsupported"),
                error.InvalidTarget => problem(400, "request URL is malformed"),
                else => problem(400, "request framing is invalid"),
            });
        };

        if (request.head.expect != null) request.head.expect = "100-continue";
        if (std.mem.eql(u8, head.pathname, "/healthz")) {
            const health = try listener.healthResponse(runtime, request.head.method);
            try listener.sendResponse(&request, &output.err, health);
            return;
        }
        var body: Incoming = .{ .request = &request, .input_error = &input.err, .output_error = &output.err, .listener = listener };
        var response = try listener.cache.handle(runtime, allocator, .{
            .namespace = listener.cache.namespace,
            .method = request.head.method,
            .pathname = head.pathname,
            .query = head.query,
            .headers = head.headers,
            .body = if (head.has_body) body.service() else null,
        });
        defer response.deinit(allocator);
        try listener.sendResponse(
            &request,
            &output.err,
            if (body.invalid_framing) problem(400, "request body framing is invalid") else response,
        );
    }

    fn healthResponse(listener: *Listener, runtime: Runtime, method: Http.Method) Error!http.Response {
        if (method != .GET and method != .HEAD) return .{ .status = 405, .allow = "GET, HEAD" };
        if (listener.readiness) |probe| listener.health.check(runtime.bounded(listener.cache.limits.dependency_ms), probe) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            listener.report(.readiness, err);
            return problem(503, "the cache tier failed to answer");
        };
        if (method == .HEAD) return .{ .status = 200 };
        return .{ .status = 200, .content_type = "application/json", .body = "{\"ok\":true}" };
    }

    fn sendResponse(listener: *Listener, request: *Http.Server.Request, output_error: *const ?Io.net.Stream.Writer.Error, response: http.Response) !void {
        send(request, response) catch |err| {
            const cause = @as(?anyerror, output_error.*) orelse err;
            if (cause != error.Canceled) listener.report(.write, cause);
            return cause;
        };
    }

    fn report(listener: *const Listener, stage: Stage, err: anyerror) void {
        if (listener.options.observer) |observer| observer.failed(observer.context, stage, err);
    }
};

fn loopback(address: Io.net.IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| std.mem.eql(u8, &ip.bytes, &Io.net.Ip4Address.loopback(0).bytes),
        .ip6 => |ip| std.mem.eql(u8, &ip.bytes, &Io.net.Ip6Address.loopback(0).bytes),
    };
}

fn earlier(io: Io, lhs: Io.Timeout, rhs: Io.Timeout) Io.Timeout {
    const left = lhs.toDeadline(io);
    const right = rhs.toDeadline(io);
    const a = left.toDurationFromNow(io) orelse return right;
    const b = right.toDurationFromNow(io) orelse return left;
    return if (a.raw.nanoseconds < b.raw.nanoseconds) left else right;
}

const HealthState = struct {
    gate: Io.Mutex = .init,
    settled: Io.Condition = .init,
    probing: bool = false,
    waiters: usize = 0,
    last_healthy: ?Io.Timestamp = null,
    failure: ?Error = null,

    fn check(health: *HealthState, runtime: Runtime, probe: Readiness) Error!void {
        const io = runtime.io;
        try health.gate.lock(io);
        {
            defer health.gate.unlock(io);
            try checkDeadline(io, runtime.timeout);
            if (health.probing) {
                health.waiters += 1;
                defer health.waiters -= 1;
                while (health.probing) health.settled.waitTimeout(io, &health.gate, runtime.timeout) catch |err| switch (err) {
                    error.Canceled => return error.Canceled,
                    error.Timeout => return error.TransportFailed,
                };
                try checkDeadline(io, runtime.timeout);
                if (health.failure) |err| return err;
                return;
            }
            if (health.last_healthy) |when| {
                const age = when.durationTo(Io.Clock.awake.now(io));
                if (age.nanoseconds >= 0 and age.nanoseconds < health_freshness.nanoseconds) return;
            }
            if (health.waiters != 0) {
                if (health.failure) |err| return err;
                return;
            }
            health.probing = true;
        }

        const result = runProbe(runtime, probe);
        health.gate.lockUncancelable(io);
        defer health.gate.unlock(io);
        health.probing = false;
        if (result) |_| {
            health.last_healthy = Io.Clock.awake.now(io);
            health.failure = null;
        } else |err| {
            health.last_healthy = null;
            health.failure = if (err == error.Canceled) error.TransportFailed else err;
        }
        health.settled.broadcast(io);
        return result;
    }

    fn runProbe(runtime: Runtime, probe: Readiness) Error!void {
        try probe.check(probe.context, runtime.io, runtime.timeout);
        try checkDeadline(runtime.io, runtime.timeout);
    }
};

fn checkDeadline(io: Io, timeout: Io.Timeout) Error!void {
    try io.checkCancel();
    if (timeout.toDurationFromNow(io)) |remaining| {
        if (remaining.raw.nanoseconds <= 0) return error.TransportFailed;
    }
}

const Incoming = struct {
    request: *Http.Server.Request,
    input_error: *const ?Io.net.Stream.Reader.Error,
    output_error: *const ?Io.net.Stream.Writer.Error,
    listener: *Listener,
    reader: ?*Io.Reader = null,
    buffer: [8192]u8 = undefined,
    invalid_framing: bool = false,

    fn service(body: *Incoming) r2.Body {
        return .{ .context = body, .read = read, .close = close };
    }

    fn read(context: ?*anyopaque, io: Io, output: []u8, timeout: Io.Timeout) Error!r2.ReadChunk {
        const body: *Incoming = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        try checkDeadline(io, timeout);
        if (body.reader) |reader| {
            if (reader.bufferedLen() > 0) return body.readFramed(output);
        }
        const Result = union(enum) { read: Error!r2.ReadChunk, deadline: Io.Cancelable!void };
        var results: [2]Result = undefined;
        var tasks = Io.Select(Result).init(io, &results);
        defer tasks.cancelDiscard();
        tasks.concurrent(.deadline, Io.Timeout.sleep, .{ timeout.toDeadline(io), io }) catch return error.TransportFailed;
        tasks.concurrent(.read, readFramed, .{ body, output }) catch return error.TransportFailed;
        return switch (try tasks.await()) {
            .read => |chunk| chunk,
            .deadline => |timer| timed_out: {
                try timer;
                tasks.cancelDiscard();
                body.listener.report(.body, error.BodyTimeout);
                break :timed_out error.TransportFailed;
            },
        };
    }

    fn readFramed(body: *Incoming, output: []u8) Error!r2.ReadChunk {
        const source = body.reader orelse initialized: {
            const reader = body.request.readerExpectContinue(&body.buffer) catch |err| {
                if (body.output_error.*) |cause| if (cause == error.Canceled) return error.Canceled;
                body.listener.report(.body, @as(?anyerror, body.output_error.*) orelse err);
                return error.TransportFailed;
            };
            body.reader = reader;
            break :initialized reader;
        };
        const bytes = source.peekGreedy(1) catch |err| {
            if (body.input_error.*) |cause| if (cause == error.Canceled) return error.Canceled;
            if (err == error.EndOfStream) return .eof;
            if (body.request.server.reader.body_err) |cause| {
                body.invalid_framing = true;
                body.listener.report(.body, cause);
            } else body.listener.report(.body, @as(?anyerror, body.input_error.*) orelse err);
            return error.TransportFailed;
        };
        const amount = @min(bytes.len, output.len);
        @memcpy(output[0..amount], bytes[0..amount]);
        source.toss(amount);
        return .{ .chunk = amount };
    }

    /// Closing the response closes the peer. Refused bodies stay unread.
    fn close(_: ?*anyopaque, _: Io) void {}
};

const Head = struct { pathname: []const u8, query: []const u8, headers: []const remote.Header, has_body: bool };

fn normalizeHead(allocator: Allocator, request: *const Http.Server.Request, port: u16, fields: *[max_headers]remote.Header) !Head {
    if (request.head.transfer_compression != .identity) return error.UnsupportedEncoding;
    const target = request.head.target;
    if (target.len == 0 or target.len > max_target_bytes or target[0] != '/' or !std.unicode.utf8ValidateSlice(target))
        return error.InvalidTarget;
    for (target) |byte| {
        if (byte <= 0x20 or byte == 0x7f or byte == '#' or byte == '\\') return error.InvalidTarget;
    }

    const pathname, const query = std.mem.cutScalar(u8, target, '?') orelse .{ target, "" };
    var lines = std.mem.splitSequence(u8, request.head_buffer, "\r\n");
    _ = lines.next();
    var count: usize = 0;
    var host = false;
    var length = false;
    var chunked = false;
    var expect = false;
    while (lines.next()) |line| {
        if (line.len == 0) break;
        if (count == fields.len) return error.TooManyHeaders;
        const name, const raw = std.mem.cutScalar(u8, line, ':') orelse return error.InvalidHeader;
        const value = std.mem.trim(u8, raw, " \t");
        if (name.len == 0 or name.len > 256 or value.len > 16 * 1024) return error.InvalidHeader;
        for (name) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", byte) == null)
            return error.InvalidHeader;
        for (value) |byte| if ((byte < 0x20 and byte != '\t') or byte == 0x7f) return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(name, "host")) {
            if (host or !localHost(value, port)) return error.InvalidHeader;
            host = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (length or chunked or value.len == 0) return error.InvalidHeader;
            for (value) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidHeader;
            length = true;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (chunked or length or !std.ascii.eqlIgnoreCase(value, "chunked")) return error.InvalidHeader;
            chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "expect")) {
            if (expect or !std.ascii.eqlIgnoreCase(value, "100-continue") or request.head.version == .@"HTTP/1.0")
                return error.UnsupportedExpectation;
            expect = true;
        }
        fields[count] = .{ .name = name, .value = value };
        count += 1;
    }
    if (!host and request.head.version == .@"HTTP/1.1") return error.InvalidHeader;
    if (expect and !length and !chunked) return error.UnsupportedExpectation;
    return .{
        .pathname = try normalizePath(allocator, pathname),
        .query = query,
        .headers = fields[0..count],
        .has_body = length or chunked,
    };
}

fn canonicalFraming(head: []u8) void {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (line.len == 0) return;
        const name, const raw = std.mem.cutScalar(u8, line, ':') orelse continue;
        const value = std.mem.trim(u8, raw, " \t");
        // The standard HTTP head parser currently recognizes these tokens
        // case-sensitively. Other codings remain outside this transport.
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding") and std.ascii.eqlIgnoreCase(value, "chunked")) {
            @memcpy(@constCast(value), "chunked");
        } else if (std.ascii.eqlIgnoreCase(name, "content-encoding") and std.ascii.eqlIgnoreCase(value, "identity")) {
            @memcpy(@constCast(value), "identity");
        }
    }
}

fn localHost(value: []const u8, port: u16) bool {
    const host = local_authority.Authority.parse(value) orelse return false;
    if (host.port) |declared| if (declared != port) return false;
    if (host.ip6) |bytes| return std.mem.eql(u8, &bytes, &Io.net.Ip6Address.loopback(0).bytes);
    return host.isAllowed("127.0.0.1", &.{}, true);
}

/// WHATWG removes literal and percent-encoded dot segments before routing.
fn normalizePath(allocator: Allocator, path: []const u8) Allocator.Error![]const u8 {
    var segments = std.mem.splitScalar(u8, path[1..], '/');
    var normalized: ?[]u8 = null;
    var len: usize = 0;
    var seen: usize = 0;
    while (segments.next()) |segment| {
        const size = dots(segment);
        const out = normalized orelse block: {
            if (size == 0) {
                seen += segment.len + 1;
                continue;
            }
            const buffer = try allocator.alloc(u8, path.len);
            @memcpy(buffer[0..seen], path[0..seen]);
            normalized = buffer;
            len = seen;
            break :block buffer;
        };
        if (size == 2) len = std.mem.lastIndexOfScalar(u8, out[0..len], '/') orelse 0;
        if (size != 0 and segments.index != null) continue;
        out[len] = '/';
        len += 1;
        if (size == 0) {
            @memcpy(out[len..][0..segment.len], segment);
            len += segment.len;
        }
    }
    return if (normalized) |bytes| bytes[0..len] else path;
}

fn dots(segment: []const u8) u2 {
    var rest = segment;
    var count: u2 = 0;
    while (rest.len != 0 and count < 2) {
        if (rest[0] == '.') rest = rest[1..] else if (std.ascii.startsWithIgnoreCase(rest, "%2e"))
            rest = rest[3..]
        else
            return 0;
        count += 1;
    }
    return if (rest.len == 0) count else 0;
}

fn problem(status: u16, comptime message: []const u8) http.Response {
    return .{ .status = status, .content_type = "application/json", .body = "{\"error\":\"" ++ message ++ "\"}" };
}

fn send(request: *Http.Server.Request, response: http.Response) !void {
    var headers: [5]Http.Header = undefined;
    var remaining: usize = 1;
    headers[0] = .{ .name = http.contract_name, .value = http.contract_value };
    inline for (.{ "content_type", "allow", "www_authenticate", "retry_after" }, .{ "content-type", "allow", "www-authenticate", "retry-after" }) |field, name| {
        if (@field(response, field)) |value| {
            headers[remaining] = .{ .name = name, .value = value };
            remaining += 1;
        }
    }
    // A final refusal must neither acknowledge Expect nor drain the upload.
    request.head.expect = null;
    try request.respond(response.body, .{
        .version = request.head.version,
        .status = @fromBackingInt(@intCast(response.status)),
        .extra_headers = headers[0..remaining],
        .keep_alive = false,
    });
}

fn writeEarly(writer: *Io.Writer, status: Http.Status) !void {
    try writer.print("HTTP/1.1 {d} {s}\r\nConnection: close\r\nContent-Length: 0\r\n" ++
        http.contract_name ++ ": " ++ http.contract_value ++ "\r\n\r\n", .{ @backingInt(status), status.phrase() orelse "" });
    try writer.flush();
}

test "hosted listener normalizes only WHATWG dot segments in the origin path" {
    // Node's URL pathname projection applied to the pinned Worker route inputs.
    const items = [_][2][]const u8{
        .{ "/", "/" },
        .{ "/healthz", "/healthz" },
        .{ "/cas/%2e%2E/ac/team%2Fbuild", "/ac/team%2Fbuild" },
        .{ "/a//../b", "/a/b" },
        .{ "/x/.%2E/../x/./", "/x/" },
        .{ "/ac/%2e", "/ac/" },
        .{ "/ac/%2F", "/ac/%2F" },
        .{ "/../..", "/" },
        .{ "//root/a/..", "//root/" },
        .{ "/ac/.%2e/", "/" },
    };
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    for (items) |fixture| {
        const actual = try normalizePath(scratch.allocator(), fixture[0]);
        try std.testing.expectEqualStrings(fixture[1], actual);
    }
}
