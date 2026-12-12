//! Scoped, one-hop HTTP/1.1 for an admitted Electric shape origin.
const std = @import("std");
const http = @import("http.zig");
const query = @import("query.zig");
const secrets = @import("../secrets/binding.zig");
const socket_io = @import("../mcp/client_egress_socket.zig");
const guarded = @import("../mcp/client_egress.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Tls = std.crypto.tls.Client;
const WireError = ConnectionError || error{RequestDenied};
pub const Error = Allocator.Error || error{InvalidConfiguration};
pub const Connector = guarded.Connector;
pub const Trust = guarded.Trust;
pub const ConnectionError = @import("../mcp/client_rpc.zig").Error;

const route = "/v1/shape";
const max_url = 64 * 1024;
const max_head = 32 * 1024;
const max_fields = 128;
const max_interim = 4;
const max_chunk_line = 1024;
const max_request_id = 256;
const max_credential = 16 * 1024;
const max_body = 256 * 1024 * 1024;
const max_timeout_ms = 30 * 60 * 1000;

pub const Authority = struct {
    context: ?*anyopaque,
    /// Admit the shape request to the configured origin and fixed route. The value
    /// contains no query, bearer token or correlation ID. Return a numeric pin.
    pin: *const fn (?*anyopaque, Io, secrets.Redacted, Io.Clock.Timestamp) ConnectionError!?Io.net.IpAddress,
};

pub const PostIntent = struct {
    endpoint: secrets.Redacted,
    url_sha256: [32]u8,
    body_sha256: [32]u8,
    body_bytes: usize,
};

/// Separate host capability for direct Electric subset POSTs. Its proof binds
/// exactly the target and payload without disclosing either in diagnostics.
pub const PostAuthority = struct {
    context: ?*anyopaque,
    approve: *const fn (?*anyopaque, Io, PostIntent, Io.Clock.Timestamp) ConnectionError!bool,
};

pub const Services = struct {
    authority: Authority,
    connector: Connector = .native,
    trust: ?Trust = null,
    subset_post: ?PostAuthority = null,
};

pub const Limits = struct {
    body_bytes: usize = 16 * 1024 * 1024,
    subset_post_bytes: usize = http.max_subset_post_bytes,
    head_timeout_ms: u32 = 90_000,
    body_idle_ms: u32 = 90_000,
    body_timeout_ms: u32 = 300_000,
};

/// Keep this client and its injected services alive through open requests.
/// Bodyless headers belong to the per-request allocator scope. A streaming
/// response owns its headers until the caller settles the stream with finish.
pub const Client = struct {
    allocator: Allocator,
    target: Target,
    services: Services,
    limits: Limits,

    pub fn init(allocator: Allocator, configured_url: []const u8, services: Services, limits: Limits) Error!Client {
        if (configured_url.len > max_url or limits.body_bytes == 0 or limits.body_bytes > max_body or
            limits.subset_post_bytes == 0 or limits.subset_post_bytes > http.max_subset_post_bytes)
            return error.InvalidConfiguration;
        for ([_]u32{ limits.head_timeout_ms, limits.body_idle_ms, limits.body_timeout_ms }) |timeout| {
            if (timeout == 0 or timeout > max_timeout_ms) return error.InvalidConfiguration;
        }
        const origin = query.origin(configured_url) catch return error.InvalidConfiguration;
        const endpoint = try std.mem.concat(allocator, u8, &.{ origin, route });
        errdefer allocator.free(endpoint);
        const target = try Target.parse(endpoint, origin.len);
        if (target.secure and (services.trust == null or std.options.http_disable_tls)) return error.InvalidConfiguration;
        return .{ .allocator = allocator, .target = target, .services = services, .limits = limits };
    }

    pub fn deinit(client: *Client) void {
        client.allocator.free(client.target.endpoint);
        client.* = undefined;
    }

    pub fn transport(client: *const Client) http.Transport {
        return .{ .context = @constCast(client), .send = send };
    }

    fn send(context: ?*anyopaque, allocator: Allocator, io: Io, request: http.Request) http.Error!http.Response {
        const client: *const Client = @ptrCast(@alignCast(context orelse return error.RequestFailed));
        try io.checkCancel();
        const path = client.target.path(request.url.bytes) orelse return error.RequestFailed;
        if (request.request_id.len == 0 or request.request_id.len > max_request_id or !http.validText(request.request_id))
            return error.RequestFailed;
        if (request.authorization) |authorization| {
            if (authorization.bytes.len == 0 or authorization.bytes.len > max_credential or !http.validText(authorization.bytes))
                return error.RequestFailed;
        }
        if (request.payload == .subset_post) {
            const bytes = request.payload.subset_post.bytes;
            if (client.services.subset_post == null or request.accept != .unspecified or bytes.len < 2 or
                bytes.len > client.limits.subset_post_bytes or bytes[0] != '{' or bytes[bytes.len - 1] != '}' or
                !std.unicode.utf8ValidateSlice(bytes)) return error.RequestDenied;
        }
        const deadline = after(io, client.limits.head_timeout_ms);
        const result = socket_io.timed(open, io, deadline, .{ client, allocator, io, request, path, deadline }, Pending.abandon) catch |err|
            return switch (err) {
                error.OutOfMemory, error.Canceled, error.RequestDenied => |failure| failure,
                else => error.RequestFailed,
            };
        return result.response;
    }

    fn open(client: *const Client, allocator: Allocator, io: Io, request: http.Request, path: []const u8, deadline: Io.Clock.Timestamp) WireError!Pending {
        if (request.payload == .subset_post) {
            const service = client.services.subset_post orelse return error.RequestDenied;
            const body = request.payload.subset_post.bytes;
            const Sha = std.crypto.hash.sha2.Sha256;
            var intent: PostIntent = .{
                .endpoint = .init(client.target.endpoint),
                .url_sha256 = undefined,
                .body_sha256 = undefined,
                .body_bytes = body.len,
            };
            Sha.hash(request.url.bytes, &intent.url_sha256, .{});
            Sha.hash(body, &intent.body_sha256, .{});
            if (!try service.approve(service.context, io, intent, deadline)) return error.RequestDenied;
            try socket_io.check(io, deadline);
        }
        const authority = client.services.authority;
        const peer = (try authority.pin(authority.context, io, .init(client.target.endpoint), deadline)) orelse
            return if (request.payload == .subset_post) error.RequestDenied else error.ConnectionClosed;
        if (!client.target.admits(peer))
            return if (request.payload == .subset_post) error.RequestDenied else error.ConnectionClosed;
        try socket_io.check(io, deadline);

        const exchange = try client.allocator.create(Exchange);
        errdefer {
            std.crypto.secureZero(u8, std.mem.asBytes(exchange));
            client.allocator.destroy(exchange);
        }
        const connector = client.services.connector;
        const socket = try connector.open(connector.context, io, peer, deadline);
        errdefer socket.close(io);
        exchange.allocator = client.allocator;
        exchange.socket_open = true;
        exchange.terminal = null;
        exchange.channel = socket_io.Channel.init(io, socket, deadline, &exchange.input, &exchange.output, client.limits.body_bytes * 8 + max_head * (max_interim + 3));
        exchange.tls = null;
        if (client.target.secure) try exchange.handshake(client.target.host, client.services.trust orelse return error.ProtocolError);
        const writer = if (exchange.tls) |*tls| &tls.writer else &exchange.channel.writer;
        writeRequest(writer, client.target.wire_authority, path, request) catch
            return exchange.channel.write_error orelse error.ConnectionClosed;
        if (exchange.tls != null) exchange.channel.writer.flush() catch
            return exchange.channel.write_error orelse error.ConnectionClosed;

        exchange.head = try exchange.readHead();
        const head = &exchange.head;
        if (head.bodyless()) {
            const metadata = try HeaderCopy.init(allocator, head.fields[0..head.count]);
            const status = head.status;
            exchange.destroy();
            return .{
                .response = .{ .status = status, .headers = metadata.fields },
                .metadata = metadata,
            };
        }
        exchange.total = after(io, client.limits.body_timeout_ms);
        exchange.idle_ms = client.limits.body_idle_ms;
        exchange.remaining = client.limits.body_bytes;
        exchange.framing = if (head.length) |length| .{ .length = length } else if (head.chunked) .{ .chunked = .line } else .until_close;
        return .{
            .response = .{
                .status = head.status,
                .headers = head.fields[0..head.count],
                .body = .{ .context = exchange, .read = Exchange.read, .finish = Exchange.finish },
            },
            .exchange = exchange,
        };
    }
};

const Target = struct {
    endpoint: []const u8,
    route_index: usize,
    wire_authority: []const u8,
    host: []const u8,
    port: u16,
    secure: bool,
    literal: ?Io.net.IpAddress,

    fn parse(endpoint: []const u8, route_index: usize) Error!Target {
        const origin = endpoint[0..route_index];
        for (origin) |byte| if (byte <= ' ' or byte >= 0x7f or byte == '\\') return error.InvalidConfiguration;
        const uri = std.Uri.parse(origin) catch return error.InvalidConfiguration;
        const secure = std.ascii.eqlIgnoreCase(uri.scheme, "https");
        const wire_authority = origin[uri.scheme.len + 3 ..];
        const wire_host = switch (uri.host orelse return error.InvalidConfiguration) {
            .raw, .percent_encoded => |value| value,
        };
        if (wire_host.len == 0 or !std.mem.startsWith(u8, wire_authority, wire_host)) return error.InvalidConfiguration;
        const suffix = wire_authority[wire_host.len..];
        if (uri.port != null) {
            if (suffix.len < 2 or suffix[0] != ':' or !digits(suffix[1..])) return error.InvalidConfiguration;
        } else if (suffix.len != 0) return error.InvalidConfiguration;
        const port = uri.port orelse @as(u16, if (secure) 443 else 80);
        if (port == 0) return error.InvalidConfiguration;
        const v6 = wire_host[0] == '[';
        if (v6 and (wire_host.len < 3 or wire_host[wire_host.len - 1] != ']')) return error.InvalidConfiguration;
        const host = if (v6) wire_host[1 .. wire_host.len - 1] else wire_host;
        const literal: ?Io.net.IpAddress = if (v6)
            Io.net.IpAddress.parseIp6(host, port) catch return error.InvalidConfiguration
        else
            Io.net.IpAddress.parseIp4(host, port) catch null;
        if (literal == null) Io.net.HostName.validate(host) catch return error.InvalidConfiguration;
        if (!secure and !std.ascii.eqlIgnoreCase(host, "localhost") and
            (literal == null or !loopback(literal.?))) return error.InvalidConfiguration;
        return .{
            .endpoint = endpoint,
            .route_index = route_index,
            .wire_authority = wire_authority,
            .host = host,
            .port = port,
            .secure = secure,
            .literal = literal,
        };
    }

    fn path(target: Target, url: []const u8) ?[]const u8 {
        if (url.len > max_url or !std.mem.startsWith(u8, url, target.endpoint)) return null;
        const tail = url[target.endpoint.len..];
        if (tail.len > 0 and (tail[0] != '?' or !validQuery(tail[1..]))) return null;
        return url[target.route_index..];
    }

    fn admits(target: Target, address: Io.net.IpAddress) bool {
        if (address.getPort() != target.port) return false;
        if (target.literal) |literal| if (!literal.eql(&address)) return false;
        return target.secure or loopback(address);
    }
};

fn loopback(address: Io.net.IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| ip.bytes[0] == 127,
        .ip6 => |ip| std.mem.eql(u8, &ip.bytes, &Io.net.Ip6Address.loopback(0).bytes),
    };
}

fn validQuery(bytes: []const u8) bool {
    var index: usize = 0;
    while (index < bytes.len) : (index += 1) {
        const byte = bytes[index];
        if (byte == '%') {
            if (bytes.len - index < 3 or !std.ascii.isHex(bytes[index + 1]) or !std.ascii.isHex(bytes[index + 2])) return false;
            index += 2;
        } else if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "-._~!$&'()*+,;=:@/?", byte) == null) {
            return false;
        }
    }
    return true;
}

fn writeRequest(writer: *Io.Writer, authority: []const u8, path: []const u8, request: http.Request) Io.Writer.Error!void {
    const body = switch (request.payload) {
        .none => null,
        .subset_post => |payload| payload.bytes,
    };
    try writer.print("{s} {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\nAccept-Encoding: identity\r\nX-Request-ID: {s}\r\n", .{
        if (body == null) "GET" else "POST", path, authority, request.request_id,
    });
    if (request.accept == .event_stream) try writer.writeAll("Accept: text/event-stream\r\n");
    if (request.authorization) |authorization| try writer.print("Authorization: {s}\r\n", .{authorization.bytes});
    if (body) |bytes| {
        try writer.print("Content-Type: application/json\r\nContent-Length: {d}\r\n", .{bytes.len});
    }
    try writer.writeAll("\r\n");
    if (body) |bytes| try writer.writeAll(bytes);
    try writer.flush();
}

const HeaderCopy = struct {
    allocator: Allocator,
    fields: []http.Header = &.{},
    bytes: []u8 = &.{},

    fn init(allocator: Allocator, fields: []const http.Header) Allocator.Error!HeaderCopy {
        if (fields.len == 0) return .{ .allocator = allocator };
        const headers = try allocator.alloc(http.Header, fields.len);
        errdefer allocator.free(headers);
        var length: usize = 0;
        for (fields) |field| length += field.name.len + field.value.len;
        const bytes = try allocator.alloc(u8, length);
        var tail = bytes;
        for (fields, headers) |field, *out| {
            const name = tail[0..field.name.len];
            @memcpy(name, field.name);
            tail = tail[name.len..];
            const value = tail[0..field.value.len];
            @memcpy(value, field.value);
            tail = tail[value.len..];
            out.* = .{ .name = name, .value = value };
        }
        return .{ .allocator = allocator, .fields = headers, .bytes = bytes };
    }

    fn release(copy: HeaderCopy) void {
        copy.allocator.free(copy.bytes);
        copy.allocator.free(copy.fields);
    }
};

const Pending = struct {
    response: http.Response,
    exchange: ?*Exchange = null,
    metadata: ?HeaderCopy = null,

    fn abandon(_: Io, pending: Pending) void {
        if (pending.exchange) |exchange| exchange.destroy();
        if (pending.metadata) |copy| copy.release();
    }
};

const Head = struct {
    status: u16,
    length: ?u64 = null,
    chunked: bool = false,
    identity: bool = true,
    count: usize = 0,
    fields: [max_fields]http.Header = undefined,

    fn bodyless(head: *const Head) bool {
        return head.status == 204 or head.status == 205 or
            (head.status >= 300 and head.status < 400) or head.length == 0;
    }
};

const Chunk = union(enum) { line, data: usize, separator };
const Framing = union(enum) { length: u64, chunked: Chunk, until_close };

const Exchange = struct {
    allocator: Allocator,
    socket_open: bool,
    channel: socket_io.Channel,
    tls: ?Tls,
    total: Io.Clock.Timestamp,
    idle_ms: u32,
    remaining: usize,
    framing: Framing,
    terminal: ?http.Error = null,
    input: [max_head]u8,
    output: [Tls.min_buffer_len]u8,
    tls_input: [max_head + Tls.min_buffer_len]u8,
    tls_output: [Tls.min_buffer_len]u8,
    head_bytes: [max_head]u8,
    head: Head,

    fn close(exchange: *Exchange) void {
        if (!exchange.socket_open) return;
        exchange.socket_open = false;
        exchange.channel.socket.close(exchange.channel.io);
    }

    fn destroy(exchange: *Exchange) void {
        exchange.close();
        const allocator = exchange.allocator;
        std.crypto.secureZero(u8, std.mem.asBytes(exchange));
        allocator.destroy(exchange);
    }

    fn finish(context: ?*anyopaque, _: Io, _: http.Finish) void {
        const exchange: *Exchange = @ptrCast(@alignCast(context orelse return));
        exchange.destroy();
    }

    fn handshake(exchange: *Exchange, host: []const u8, trust: Trust) WireError!void {
        const io = exchange.channel.io;
        var entropy: [Tls.Options.entropy_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        io.randomSecure(&entropy) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.ConnectionClosed,
        };
        exchange.tls = Tls.init(&exchange.channel.reader, &exchange.channel.writer, .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = exchange.allocator, .io = io, .lock = trust.lock, .bundle = trust.bundle } },
            .realtime_now = Io.Clock.real.now(io),
            .read_buffer = &exchange.tls_input,
            .write_buffer = &exchange.tls_output,
            .entropy = &entropy,
        }) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.ReadFailed => exchange.channel.read_error orelse error.ConnectionClosed,
            error.WriteFailed => exchange.channel.write_error orelse error.ConnectionClosed,
            else => error.ProtocolError,
        };
    }

    fn reader(exchange: *Exchange) *Io.Reader {
        return if (exchange.tls) |*tls| &tls.reader else &exchange.channel.reader;
    }

    fn readHead(exchange: *Exchange) WireError!Head {
        var wire: std.http.Reader = .{
            .in = exchange.reader(),
            .state = .ready,
            .interface = undefined,
            .max_head_len = max_head,
            .side = .response,
        };
        for (0..max_interim + 1) |_| {
            const raw = wire.receiveHead() catch return exchange.channel.read_error orelse error.InvalidResponse;
            if (raw.len > max_head) return error.InvalidResponse;
            @memcpy(exchange.head_bytes[0..raw.len], raw);
            const head = try parseHead(exchange.head_bytes[0..raw.len]);
            if (head.status >= 200) return head;
            if (head.status == 101) return error.InvalidResponse;
            wire.state = .ready;
        }
        return error.InvalidResponse;
    }

    fn read(context: ?*anyopaque, io: Io, output: []u8) http.Error!usize {
        const exchange: *Exchange = @ptrCast(@alignCast(context orelse return error.BodyFailed));
        if (!exchange.socket_open) return if (exchange.terminal) |failure| failure else 0;
        const count = exchange.readOpen(io, output) catch |failure| {
            exchange.terminal = failure;
            exchange.close();
            return failure;
        };
        if (count == 0) exchange.close();
        return count;
    }

    fn readOpen(exchange: *Exchange, io: Io, output: []u8) http.Error!usize {
        if (io.vtable != exchange.channel.io.vtable or io.userdata != exchange.channel.io.userdata or output.len == 0)
            return error.BodyFailed;
        if (!exchange.head.identity) return error.BodyFailed;
        const idle = after(io, exchange.idle_ms);
        exchange.channel.deadline = if (idle.raw.nanoseconds < exchange.total.raw.nanoseconds) idle else exchange.total;
        socket_io.check(io, exchange.channel.deadline) catch |err| return bodyError(err);
        const count = try switch (exchange.framing) {
            .length => |*remaining| if (remaining.* == 0) @as(http.Error!usize, 0) else exchange.readLength(output, remaining),
            .chunked => |*state| exchange.readChunk(output, state),
            .until_close => exchange.readClosing(output),
        };
        socket_io.check(io, exchange.channel.deadline) catch |err| return bodyError(err);
        exchange.remaining -= count;
        return count;
    }

    fn readLength(exchange: *Exchange, output: []u8, length: *u64) http.Error!usize {
        if (length.* > exchange.remaining) return error.BodyTooLarge;
        const count = try exchange.readPayload(output[0..@min(output.len, @as(usize, @intCast(length.*)))]);
        if (count == 0) return error.BodyFailed;
        length.* -= count;
        return count;
    }

    fn readChunk(exchange: *Exchange, output: []u8, state: *Chunk) http.Error!usize {
        while (true) switch (state.*) {
            .separator => {
                const crlf = exchange.reader().takeArray(2) catch return exchange.readFailure();
                if (!http.equal(crlf, "\r\n")) return error.BodyFailed;
                state.* = .line;
            },
            .line => {
                const header = try exchange.line(max_chunk_line);
                const size = header[0 .. std.mem.findScalar(u8, header, ';') orelse header.len];
                if (size.len == 0 or size.len > 16 or !fieldText(header)) return error.BodyFailed;
                for (size) |byte| if (!std.ascii.isHex(byte)) return error.BodyFailed;
                const length = std.fmt.parseInt(u64, size, 16) catch return error.BodyFailed;
                if (length > exchange.remaining) return error.BodyTooLarge;
                if (length == 0) {
                    try exchange.readTrailers();
                    return 0;
                }
                state.* = .{ .data = @intCast(length) };
            },
            .data => |length| {
                const count = try exchange.readPayload(output[0..@min(output.len, length)]);
                if (count == 0) return error.BodyFailed;
                state.* = if (count == length) .separator else .{ .data = length - count };
                return count;
            },
        };
    }

    fn readTrailers(exchange: *Exchange) http.Error!void {
        var remaining: usize = max_head;
        for (0..max_fields + 1) |index| {
            if (remaining < 2) return error.BodyFailed;
            const trailer = try exchange.line(remaining - 2);
            if (trailer.len == 0) return;
            if (index == max_fields) return error.BodyFailed;
            remaining -= trailer.len + 2;
            const field = parseField(trailer) catch return error.BodyFailed;
            if (std.ascii.eqlIgnoreCase(field.name, "content-length") or std.ascii.eqlIgnoreCase(field.name, "transfer-encoding"))
                return error.BodyFailed;
        }
        return error.BodyFailed;
    }

    fn readClosing(exchange: *Exchange, output: []u8) http.Error!usize {
        // Probe a full payload's EOF privately so an over-limit byte cannot escape.
        if (exchange.remaining == 0) {
            var probe: [1]u8 = undefined;
            if (try exchange.readPayload(&probe) != 0) return error.BodyTooLarge;
            return 0;
        }
        return exchange.readPayload(output[0..@min(output.len, exchange.remaining)]);
    }

    fn readPayload(exchange: *Exchange, output: []u8) http.Error!usize {
        var writer = Io.Writer.fixed(output);
        while (true) {
            const count = exchange.reader().stream(&writer, .limited(output.len)) catch |err| return switch (err) {
                error.EndOfStream => 0,
                else => exchange.readFailure(),
            };
            if (count != 0) return count;
            socket_io.check(exchange.channel.io, exchange.channel.deadline) catch |err| return bodyError(err);
        }
    }

    fn line(exchange: *Exchange, limit: usize) http.Error![]const u8 {
        const result = exchange.reader().takeDelimiterInclusive('\n') catch return exchange.readFailure();
        if (result.len < 2 or result.len - 2 > limit or !std.mem.endsWith(u8, result, "\r\n")) return error.BodyFailed;
        return result[0 .. result.len - 2];
    }

    fn readFailure(exchange: *Exchange) http.Error {
        return bodyError(exchange.channel.read_error orelse error.InvalidResponse);
    }
};

fn parseHead(raw: []const u8) WireError!Head {
    var lines = std.mem.splitSequence(u8, raw, "\r\n");
    const status_line = lines.first();
    if (status_line.len < 12 or (!std.mem.startsWith(u8, status_line, "HTTP/1.0 ") and
        !std.mem.startsWith(u8, status_line, "HTTP/1.1 ")) or
        !digits(status_line[9..12]) or (status_line.len > 12 and status_line[12] != ' ') or !fieldText(status_line))
        return error.InvalidResponse;
    const status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.InvalidResponse;
    if (status < 100 or status > 599) return error.InvalidResponse;
    var head: Head = .{ .status = status };
    var saw_encoding = false;
    while (lines.next()) |line| {
        if (line.len == 0) return head;
        if (head.count == max_fields) return error.InvalidResponse;
        const field = try parseField(line);
        head.fields[head.count] = field;
        head.count += 1;
        if (std.ascii.eqlIgnoreCase(field.name, "content-length")) {
            if (head.length != null or head.chunked or !digits(field.value)) return error.InvalidResponse;
            head.length = std.fmt.parseInt(u64, field.value, 10) catch return error.InvalidResponse;
        } else if (std.ascii.eqlIgnoreCase(field.name, "transfer-encoding")) {
            if (head.length != null or head.chunked or !std.ascii.eqlIgnoreCase(field.value, "chunked"))
                return error.InvalidResponse;
            head.chunked = true;
        } else if (std.ascii.eqlIgnoreCase(field.name, "content-encoding")) {
            if (saw_encoding) return error.InvalidResponse;
            saw_encoding = true;
            head.identity = std.ascii.eqlIgnoreCase(field.value, "identity");
        }
    }
    return error.InvalidResponse;
}

fn parseField(line: []const u8) WireError!http.Header {
    const name, const raw = std.mem.cutScalar(u8, line, ':') orelse return error.InvalidResponse;
    if (name.len == 0) return error.InvalidResponse;
    const value = std.mem.trim(u8, raw, " \t");
    for (name) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", byte) == null)
            return error.InvalidResponse;
    }
    if (!fieldText(value)) return error.InvalidResponse;
    return .{ .name = name, .value = value };
}

fn digits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn fieldText(value: []const u8) bool {
    for (value) |byte| if (byte != '\t' and (byte < ' ' or byte == 0x7f)) return false;
    return true;
}

fn after(io: Io, milliseconds: u32) Io.Clock.Timestamp {
    return Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(milliseconds), .clock = .awake });
}

fn bodyError(err: WireError) http.Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |failure| failure,
        else => error.BodyFailed,
    };
}
