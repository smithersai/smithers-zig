//! Scoped OTLP/HTTP over an injected, authorized numeric collector connection.
const std = @import("std");
const common = @import("common.zig");
const endpoint = @import("endpoint.zig");
const metric = @import("metric.zig");
const otlp = @import("otlp.zig");
const resource = @import("resource.zig");
const scoped = @import("otlp_scope.zig");
const trace = @import("trace.zig");
const guarded = @import("../mcp/client_egress.zig");
const guarded_socket = @import("../mcp/client_egress_socket.zig");
const retry = @import("../model/retry.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Http = std.http;
const Tls = std.crypto.tls.Client;
const maximum_head = 32 * 1024;
const maximum_response = 16 * 1024;
const maximum_interim = 4;

pub const Authority = guarded.Authority;
pub const AuthorityMethod = @FieldType(@import("../mcp/client_http.zig").Request, "method");
pub const Connector = guarded.Connector;
pub const Trust = guarded.Trust;

pub const Options = struct {
    exporter: otlp.Options,
    worker: scoped.Options = .{},
};

pub const Services = struct {
    authority: Authority,
    connector: Connector = .native,
    trust: ?Trust = null,
    clock: common.Clock,
    privacy: otlp.Privacy,
    registry: *metric.Registry,
};

pub const Error = otlp.InitError || scoped.ScopedExporter.Error || scoped.ScopedExporter.StartError || error{CollectorTrustUnavailable};

/// Owns a stable transport, exporter and queue. Injected services outlive the
/// runtime and must support its concurrent workers. Join producers before deinit.
pub const Runtime = struct {
    allocator: Allocator,
    io: Io,
    network: Network,
    exporter: otlp.Exporter,
    worker: scoped.ScopedExporter,

    pub fn start(allocator: Allocator, io: Io, options: Options, configured_resource: resource.Resource, services: Services) Error!*Runtime {
        const base = try endpoint.Endpoint.decode(options.exporter.base_url);
        _ = try Target.parse(base);
        if (base.secure and (services.trust == null or std.options.http_disable_tls)) return error.CollectorTrustUnavailable;
        const runtime = try allocator.create(Runtime);
        errdefer allocator.destroy(runtime);
        runtime.allocator = allocator;
        runtime.io = io;
        runtime.exporter = try otlp.Exporter.init(allocator, options.exporter, configured_resource, services.privacy, .{
            .context = &runtime.network,
            .post = Network.post,
        }, services.clock, services.registry);
        errdefer runtime.exporter.deinit();
        const target = try Target.parse(runtime.exporter.endpoint);
        try checkHeaders(runtime.exporter.options.headers);
        runtime.network = .{
            .allocator = allocator,
            .target = target,
            .headers = runtime.exporter.options.headers,
            .authority = services.authority,
            .connector = services.connector,
            .trust = services.trust,
            .clock = services.clock,
        };
        runtime.worker = try .init(io, &runtime.exporter, options.worker);
        errdefer runtime.worker.deinit();
        try runtime.worker.start();
        return runtime;
    }

    pub fn tracer(runtime: *Runtime, clock: trace.Clock, ids: trace.IdSource, options: trace.Options) trace.Tracer {
        return .{
            .allocator = runtime.allocator,
            .io = runtime.io,
            .clock = clock,
            .ids = ids,
            .sink = .otlp(&runtime.worker),
            .options = options,
        };
    }

    pub fn shutdown(runtime: *Runtime) Io.Cancelable!scoped.Shutdown {
        return runtime.worker.shutdown();
    }

    pub fn deinit(runtime: *Runtime) void {
        const allocator = runtime.allocator;
        runtime.worker.deinit();
        runtime.exporter.deinit();
        allocator.destroy(runtime);
    }
};

const Target = struct {
    base: endpoint.Endpoint,
    authority: []const u8,
    host: []const u8,
    port: u16,
    literal: ?Io.net.IpAddress,
    path_index: usize,

    fn parse(base: endpoint.Endpoint) endpoint.InvalidExporterEndpoint!Target {
        const url = base.base_url;
        for (url) |byte| if (byte >= 0x7f) return error.InvalidExporterEndpoint;
        const uri = std.Uri.parse(url) catch return error.InvalidExporterEndpoint;
        const scheme_end = std.mem.indexOf(u8, url, "://") orelse return error.InvalidExporterEndpoint;
        const start = scheme_end + 3;
        const rest = url[start..];
        const path_index = start + (std.mem.indexOfScalar(u8, rest, '/') orelse rest.len);
        const address = url[start..path_index];
        const component = uri.host orelse return error.InvalidExporterEndpoint;
        const wire_host = switch (component) {
            .raw, .percent_encoded => |value| value,
        };
        if (!std.mem.startsWith(u8, address, wire_host) or wire_host.len == 0) return error.InvalidExporterEndpoint;
        const suffix = address[wire_host.len..];
        if (uri.port) |_| {
            if (suffix.len < 2 or suffix[0] != ':' or !digits(suffix[1..])) return error.InvalidExporterEndpoint;
        } else if (suffix.len != 0) return error.InvalidExporterEndpoint;
        const port = uri.port orelse @as(u16, if (base.secure) 443 else 80);
        if (port == 0) return error.InvalidExporterEndpoint;
        const v6 = wire_host[0] == '[';
        const host = if (v6) wire_host[1 .. wire_host.len - 1] else wire_host;
        const literal: ?Io.net.IpAddress = if (v6)
            Io.net.IpAddress.parseIp6(host, port) catch return error.InvalidExporterEndpoint
        else if (Io.net.IpAddress.parseIp4(host, port)) |ip|
            ip
        else |_|
            null;
        if (literal == null) Io.net.HostName.validate(host) catch return error.InvalidExporterEndpoint;
        return .{ .base = base, .authority = address, .host = host, .port = port, .literal = literal, .path_index = path_index };
    }

    fn path(target: Target, url: []const u8) ?[]const u8 {
        const base = target.base.base_url;
        if (!std.mem.startsWith(u8, url, base)) return null;
        const signal = url[base.len..];
        if (!equal(signal, "/v1/logs") and !equal(signal, "/v1/metrics") and !equal(signal, "/v1/traces")) return null;
        return url[target.path_index..];
    }

    fn admits(target: Target, pin: Io.net.IpAddress) bool {
        if (pin.getPort() != target.port) return false;
        if (target.literal) |literal| if (!literal.eql(&pin)) return false;
        return target.base.secure or !target.base.loopback or isLoopback(pin);
    }
};

fn checkHeaders(headers: []const otlp.Header) error{InvalidOtlpOptions}!void {
    if (headers.len > 128) return error.InvalidOtlpOptions;
    const reserved = [_][]const u8{
        "host",              "connection", "accept-encoding", "content-encoding", "content-length",      "expect",
        "transfer-encoding", "trailer",    "te",              "upgrade",          "proxy-authorization", "proxy-connection",
    };
    var total: usize = 0;
    for (headers, 0..) |header, index| {
        total +|= header.name.len +| header.value.len +| 4;
        if (total > maximum_head) return error.InvalidOtlpOptions;
        for (reserved) |name| if (std.ascii.eqlIgnoreCase(header.name, name)) return error.InvalidOtlpOptions;
        for (headers[0..index]) |previous| {
            if (std.ascii.eqlIgnoreCase(previous.name, header.name)) return error.InvalidOtlpOptions;
        }
    }
}

const ExchangeError = @import("../mcp/client_rpc.zig").Error;

const Network = struct {
    allocator: Allocator,
    target: Target,
    headers: []const otlp.Header,
    authority: Authority,
    connector: Connector,
    trust: ?Trust,
    clock: common.Clock,

    fn post(context: *anyopaque, io: Io, request: otlp.Transport.Request) otlp.Transport.SendError!otlp.Transport.Answer {
        const network: *const Network = @ptrCast(@alignCast(context));
        if (request.timeout != .deadline or request.timeout.deadline.clock != .awake or
            request.body.len == 0 or request.body.len > otlp.max_request_bytes) return error.Failed;
        const path = network.target.path(request.url) orelse return error.Failed;
        const deadline = request.timeout.deadline;
        // timed joins the exchange before we inspect reading_json, including
        // on shutdown. Settle the HTTP 200 before honoring cancellation at
        // the next cancellation point (timed checks before each exchange).
        var reading_json = false;
        return guarded_socket.timed(exchange, io, deadline, .{ network, io, request, path, deadline, &reading_json }, keepAnswer) catch |err| switch (err) {
            error.Canceled, error.Timeout => {
                if (!reading_json) return if (err == error.Canceled) error.Canceled else error.TimedOut;
                if (err == error.Canceled) io.recancel();
                return .{ .status = 200, .collector = .unreadable };
            },
            error.ConnectionClosed => error.Temporary,
            else => error.Failed,
        };
    }

    fn exchange(network: *const Network, io: Io, request: otlp.Transport.Request, path: []const u8, deadline: Io.Clock.Timestamp, reading_json: *bool) ExchangeError!otlp.Transport.Answer {
        const pin = (network.authority.pin(network.authority.context, io, .init(request.url), .post, deadline) catch |err| return guardError(err)) orelse
            return error.ProtocolError;
        if (!network.target.admits(pin)) return error.ProtocolError;
        try guarded_socket.check(io, deadline);
        const allocator = network.allocator;
        const buffers = try allocator.create(Buffers);
        defer {
            std.crypto.secureZero(u8, std.mem.asBytes(buffers));
            allocator.destroy(buffers);
        }
        const socket = network.connector.open(network.connector.context, io, pin, deadline) catch |err| return guardError(err);
        defer socket.close(io);
        var input = socket.reader(io, &buffers.input);
        var output = socket.writer(io, &buffers.output);
        var tls: ?Tls = null;
        if (network.target.base.secure) {
            const trust = network.trust orelse return error.ProtocolError;
            var entropy: [Tls.Options.entropy_len]u8 = undefined;
            io.random(&entropy);
            defer std.crypto.secureZero(u8, &entropy);
            tls = Tls.init(&input.interface, &output.interface, .{
                .host = .{ .explicit = network.target.host },
                .ca = .{ .bundle = .{ .gpa = allocator, .io = io, .lock = trust.lock, .bundle = trust.bundle } },
                .realtime_now = Io.Clock.real.now(io),
                .read_buffer = &buffers.tls_input,
                .write_buffer = &buffers.tls_output,
                .entropy = &entropy,
            }) catch |err| {
                try io.checkCancel();
                return switch (err) {
                    error.Canceled => error.Canceled,
                    error.ReadFailed, error.WriteFailed => error.ConnectionClosed,
                    else => error.ProtocolError,
                };
            };
        }
        defer if (tls) |*secrets| std.crypto.secureZero(u8, std.mem.asBytes(secrets));
        const writer = if (tls) |*active| &active.writer else &output.interface;
        writePost(writer, network.target.authority, path, network.headers, request.body) catch {
            try io.checkCancel();
            return error.ConnectionClosed;
        };
        if (tls != null) output.interface.flush() catch {
            try io.checkCancel();
            return error.ConnectionClosed;
        };
        const reader = if (tls) |*active| &active.reader else &input.interface;
        return receiveResponse(io, reader, network.clock, buffers, reading_json);
    }
};

const Buffers = struct {
    input: [maximum_head]u8,
    output: [Tls.min_buffer_len]u8,
    tls_input: [maximum_head + Tls.min_buffer_len]u8,
    tls_output: [Tls.min_buffer_len]u8,
    response: [maximum_response + 1]u8,
    json_scratch: [2 * maximum_response]u8,
};

fn writePost(writer: *Io.Writer, authority: []const u8, path: []const u8, headers: []const otlp.Header, body: []const u8) Io.Writer.Error!void {
    try writer.print("POST {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Length: {d}\r\n", .{ path, authority, body.len });
    for (headers) |header| try writer.print("{s}: {s}\r\n", .{ header.name, header.value });
    try writer.writeAll("\r\n");
    try writer.writeAll(body);
    try writer.flush();
}

fn receiveResponse(io: Io, reader: *Io.Reader, clock: common.Clock, buffers: *Buffers, reading_json: *bool) ExchangeError!otlp.Transport.Answer {
    var wire: Http.Reader = .{ .in = reader, .interface = undefined, .state = .ready, .max_head_len = maximum_head, .side = .response };
    for (0..maximum_interim + 1) |_| {
        const raw = wire.receiveHead() catch |err| {
            try io.checkCancel();
            return switch (err) {
                error.ReadFailed, error.HttpConnectionClosing => error.ConnectionClosed,
                else => error.InvalidResponse,
            };
        };
        var body: ResponseBody = .{};
        var answer = try parseHead(raw, clock.nowMillis(io), &body);
        if (answer.status == 200 and body.json) {
            reading_json.* = true;
            answer.collector = body.read(&wire, buffers);
        }
        if (answer.status >= 200) return answer;
        if (answer.status == 101) return error.InvalidResponse;
        wire.state = .ready;
    }
    return error.InvalidResponse;
}

const ResponseBody = struct {
    json: bool = false,
    has_type: bool = false,
    invalid: bool = false,
    chunked: bool = false,
    length: ?u64 = null,

    fn header(body: *ResponseBody, name: []const u8, value: []const u8) void {
        if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (body.has_type) body.invalid = true;
            body.has_type = true;
            const media = std.mem.trim(u8, value[0 .. std.mem.indexOfScalar(u8, value, ';') orelse value.len], " \t");
            if (std.ascii.eqlIgnoreCase(media, "application/json")) body.json = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (body.length != null or !digits(value)) body.invalid = true;
            body.length = std.fmt.parseInt(u64, value, 10) catch null;
            if (body.length == null or body.length.? > maximum_response) body.invalid = true;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (body.chunked or !std.ascii.eqlIgnoreCase(value, "chunked")) body.invalid = true;
            body.chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
            if (!std.ascii.eqlIgnoreCase(value, "identity")) body.invalid = true;
        }
    }

    fn read(body: ResponseBody, wire: *Http.Reader, buffers: *Buffers) otlp.Transport.Collector {
        if (body.invalid or (body.chunked and body.length != null)) return .unreadable;
        const reader = wire.bodyReader(&.{}, if (body.chunked) .chunked else .none, body.length);
        const size = reader.readSliceShort(&buffers.response) catch return .unreadable;
        if (size > maximum_response or (body.length != null and body.length.? != size)) return .unreadable;
        return parseCollector(buffers.response[0..size], &buffers.json_scratch);
    }
};

fn parseCollector(bytes: []const u8, scratch: []u8) otlp.Transport.Collector {
    // Keep numeric tokens exact. Floating-point conversion could silently
    // round an int64 or accept fractional counts.
    var storage = std.heap.FixedBufferAllocator.init(scratch);
    const value = std.json.parseFromSliceLeaky(std.json.Value, storage.allocator(), bytes, .{ .parse_numbers = false }) catch return .unreadable;
    if (value != .object) return .unreadable;
    const partial = value.object.get("partialSuccess") orelse return .none;
    if (partial != .object) return .unreadable;
    if (partial.object.get("errorMessage")) |message| if (message != .string) return .unreadable;
    var result: otlp.Transport.Collector = .none;
    for ([_]common.Signal{ .traces, .logs, .metrics }, [_][]const u8{ "rejectedSpans", "rejectedLogRecords", "rejectedDataPoints" }) |signal, key| {
        const field = partial.object.get(key) orelse continue;
        if (result != .none) return .unreadable;
        const text = switch (field) {
            .string, .number_string => |raw| raw,
            else => return .unreadable,
        };
        if (!digits(text)) return .unreadable;
        const count = std.fmt.parseInt(i64, text, 10) catch return .unreadable;
        result = .{ .rejected = .{ .signal = signal, .count = @intCast(count) } };
    }
    return result;
}

fn parseHead(raw: []const u8, now: i64, body: *ResponseBody) error{InvalidResponse}!otlp.Transport.Answer {
    var lines = std.mem.splitSequence(u8, raw, "\r\n");
    const first = lines.first();
    if (first.len < 12 or (!std.mem.startsWith(u8, first, "HTTP/1.0 ") and !std.mem.startsWith(u8, first, "HTTP/1.1 ")) or
        !digits(first[9..12]) or (first.len > 12 and first[12] != ' ') or !fieldValue(first)) return error.InvalidResponse;
    const status = std.fmt.parseInt(u16, first[9..12], 10) catch return error.InvalidResponse;
    if (status < 100 or status > 599) return error.InvalidResponse;
    var delay: ?[]const u8 = null;
    var duplicate = false;
    while (lines.next()) |line| {
        if (line.len == 0) return .{ .status = status, .retry_after_ms = if (duplicate) null else retryAfter(delay, now) };
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidResponse;
        if (colon == 0 or !fieldValue(line[colon + 1 ..])) return error.InvalidResponse;
        const name = line[0..colon];
        for (name) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", byte) == null) return error.InvalidResponse;
        if (status == 200) body.header(name, std.mem.trim(u8, line[colon + 1 ..], " \t"));
        if (std.ascii.eqlIgnoreCase(name, "retry-after")) {
            if (delay != null) duplicate = true;
            delay = std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return error.InvalidResponse;
}

fn retryAfter(raw: ?[]const u8, now: i64) ?u32 {
    const value = raw orelse return null;
    if (digits(value)) {
        var seconds: u32 = 0;
        for (value) |byte| seconds = seconds *| 10 +| (byte - '0');
        return seconds *| 1000;
    }
    if (value.len != 29 or !std.mem.endsWith(u8, value, " GMT")) return null;
    const hint = retry.hint(null, value, now) orelse return null;
    return @intCast(@min(hint.delay, std.math.maxInt(u32)));
}

fn guardError(err: anyerror) ExchangeError {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.Timeout => error.Timeout,
        error.OutOfMemory => error.OutOfMemory,
        error.ConnectionClosed => error.ConnectionClosed,
        else => error.ProtocolError,
    };
}

fn keepAnswer(_: Io, _: otlp.Transport.Answer) void {}

fn digits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn equal(value: []const u8, expected: []const u8) bool {
    return std.mem.eql(u8, value, expected);
}

fn fieldValue(value: []const u8) bool {
    for (value) |byte| if (byte != '\t' and (byte < ' ' or byte == 0x7f)) return false;
    return true;
}

fn isLoopback(address: Io.net.IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| ip.bytes[0] == 127,
        .ip6 => |ip| std.mem.allEqual(u8, ip.bytes[0..15], 0) and ip.bytes[15] == 1,
    };
}

test "OTLP reads close-delimited JSON, skips typed 204 and bounds chunked JSON" {
    const io = std.testing.io;
    const buffers = try std.testing.allocator.create(Buffers);
    defer std.testing.allocator.destroy(buffers);
    const head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
    const rejection = "{\"partialSuccess\":{\"rejectedSpans\":1}}";
    var reading_json = false;
    var closed: Io.Reader = .fixed(head ++ "Connection: close\r\n\r\n" ++ rejection);
    const response = try receiveResponse(io, &closed, .standard, buffers, &reading_json);
    try std.testing.expectEqual(common.Signal.traces, response.collector.rejected.signal);
    try std.testing.expectEqual(@as(u64, 1), response.collector.rejected.count);

    reading_json = false;
    var empty: Io.Reader = .fixed("HTTP/1.1 204 No Content\r\nContent-Type: application/json\r\n\r\n");
    const skipped = try receiveResponse(io, &empty, .standard, buffers, &reading_json);
    try std.testing.expectEqual(@as(u16, 204), skipped.status);
    try std.testing.expect(!reading_json and skipped.collector == .none);

    // Otherwise valid JSON padded to one byte over the decoded body limit.
    const padding: [maximum_response - 1]u8 = @splat(' ');
    const size = std.fmt.comptimePrint("{x}\r\n", .{maximum_response + 1});
    var chunked: Io.Reader = .fixed(head ++ "Transfer-Encoding: chunked\r\n\r\n" ++ size ++ "{}" ++ padding ++ "\r\n0\r\n\r\n");
    const oversized = try receiveResponse(io, &chunked, .standard, buffers, &reading_json);
    try std.testing.expectEqual(@as(u16, 200), oversized.status);
    try std.testing.expect(oversized.collector == .unreadable);
}

test "OTLP JSON responses accept only unambiguous nonnegative int64 counts" {
    var scratch: [2 * maximum_response]u8 = undefined;
    const invalid = [_][]const u8{
        "",
        "[]",
        "{",
        "{\"partialSuccess\":true}",
        "{\"partialSuccess\":{\"errorMessage\":false}}",
        "{\"partialSuccess\":{\"rejectedSpans\":1,\"rejectedLogRecords\":2}}",
        "{\"partialSuccess\":{\"rejectedSpans\":1,\"rejectedSpans\":2}}",
        "{\"partialSuccess\":{\"rejectedSpans\":-1}}",
        "{\"partialSuccess\":{\"rejectedSpans\":1.5}}",
        "{\"partialSuccess\":{\"rejectedSpans\":\"1_0\"}}",
        "{\"partialSuccess\":{\"rejectedSpans\":\"9223372036854775808\"}}",
    };
    for (invalid) |input| try std.testing.expect(parseCollector(input, &scratch) == .unreadable);
    try std.testing.expect(parseCollector("{}", &scratch) == .none);
    try std.testing.expect(parseCollector("{\"partialSuccess\":{}}", &scratch) == .none);
    const maximum = parseCollector("{\"partialSuccess\":{\"rejectedDataPoints\":9223372036854775807}}", &scratch);
    try std.testing.expectEqual(common.Signal.metrics, maximum.rejected.signal);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(i64)), maximum.rejected.count);
}
