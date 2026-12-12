//! One-hop HTTP CAS transport over an admitted numeric peer and scoped TLS trust.
const std = @import("std");
const remote = @import("remote.zig");
const contract = @import("store.zig");
const redacted = @import("../secrets/binding.zig");
const socket_io = @import("../mcp/client_egress_socket.zig");
const guarded = @import("../mcp/client_egress.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tls = std.crypto.tls.Client;
const Error = contract.ArtifactStoreError;
pub const ConnectionError = @import("../mcp/client_rpc.zig").Error;
pub const Method = @FieldType(remote.Request, "method");
pub const Connector = guarded.Connector;
pub const Trust = guarded.Trust;

const max_url = 4096;
const max_head = 32 * 1024;
const max_fields = 128;
const max_interim = 4;
const max_chunk_line = 1024;

pub const Authority = struct {
    context: ?*anyopaque,
    /// Return the already authorized numeric address for this request.
    /// The transport does not resolve hostnames or follow redirects.
    pin: *const fn (?*anyopaque, Io, redacted.Redacted, Method, Io.Clock.Timestamp) ConnectionError!?Io.net.IpAddress,
};

pub const Services = struct {
    authority: Authority,
    connector: Connector = .native,
    trust: ?Trust = null,
};

pub const Limits = struct {
    upload_bytes: usize = 256 * 1024 * 1024,
    download_bytes: usize = 256 * 1024 * 1024,
};

/// Owns the configured endpoint. Hold the client and injected services alive
/// until all borrowed transports and their exchanges have completed.
pub const Client = struct {
    allocator: Allocator,
    target: Target,
    services: Services,
    limits: Limits,

    pub fn init(allocator: Allocator, endpoint: []const u8, services: Services, limits: Limits) Error!Client {
        if (limits.upload_bytes == 0 or limits.download_bytes == 0 or limits.download_bytes == std.math.maxInt(usize))
            return error.InvalidConfiguration;
        if (endpoint.len == 0 or endpoint.len > max_url) return error.InvalidConfiguration;
        const base = try allocator.dupe(u8, std.mem.trimEnd(u8, endpoint, "/"));
        errdefer allocator.free(base);
        const target = try Target.parse(base);
        if (target.secure and (services.trust == null or std.options.http_disable_tls)) return error.InvalidConfiguration;
        return .{ .allocator = allocator, .target = target, .services = services, .limits = limits };
    }

    pub fn deinit(client: *Client) void {
        client.allocator.free(client.target.endpoint);
        client.* = undefined;
    }

    pub fn transport(client: *const Client) remote.Transport {
        return .{ .context = @constCast(client), .exchange = exchange };
    }

    fn exchange(context: *anyopaque, io: Io, allocator: Allocator, request: remote.Request) Error!remote.Response {
        const client: *const Client = @ptrCast(@alignCast(context));
        try io.checkCancel();
        const path = client.target.path(request.url, request.method) orelse return error.InvalidConfiguration;
        try client.checkRequest(request, path);
        const timeout = request.timeout.toDeadline(io);
        if (timeout != .deadline or timeout.deadline.clock != .awake) return error.InvalidConfiguration;
        const deadline = timeout.deadline;
        const answer = socket_io.timed(send, io, deadline, .{ client, io, allocator, request, path, deadline }, OwnedResponse.release) catch |err|
            return switch (err) {
                error.OutOfMemory, error.Canceled => |failure| failure,
                else => error.TransportFailed,
            };
        return answer.value;
    }

    fn checkRequest(client: *const Client, request: remote.Request, path: []const u8) Error!void {
        if (request.headers.len > max_fields or request.body.len > client.limits.upload_bytes) return error.InvalidConfiguration;
        if ((request.method == .get or request.method == .head) and request.body.len != 0) return error.InvalidConfiguration;
        var count = path.len + client.target.wire_authority.len + 128;
        const reserved = [_][]const u8{
            "host",              "connection", "accept-encoding", "content-encoding", "content-length",      "expect",
            "transfer-encoding", "trailer",    "te",              "upgrade",          "proxy-authorization", "proxy-connection",
        };
        for (request.headers, 0..) |header, index| {
            if (header.name.len == 0 or header.name.len > 256 or header.value.len > 16 * 1024) return error.InvalidConfiguration;
            for (header.name) |byte| if (!token(byte)) return error.InvalidConfiguration;
            for (header.value) |byte| if (byte < ' ' or byte == 0x7f) return error.InvalidConfiguration;
            for (reserved) |name| if (std.ascii.eqlIgnoreCase(name, header.name)) return error.InvalidConfiguration;
            for (request.headers[0..index]) |earlier| {
                if (std.ascii.eqlIgnoreCase(earlier.name, header.name)) return error.InvalidConfiguration;
            }
            count += header.name.len + header.value.len + 4;
            if (count > max_head) return error.InvalidConfiguration;
        }
    }

    fn send(client: *const Client, io: Io, allocator: Allocator, request: remote.Request, path: []const u8, deadline: Io.Clock.Timestamp) ConnectionError!OwnedResponse {
        const authority = client.services.authority;
        const pin = (try authority.pin(authority.context, io, .init(request.url), request.method, deadline)) orelse return error.ConnectionClosed;
        if (!client.target.admits(pin)) return error.ConnectionClosed;
        try socket_io.check(io, deadline);

        const buffers = try allocator.create(Buffers);
        defer {
            std.crypto.secureZero(u8, std.mem.asBytes(buffers));
            allocator.destroy(buffers);
        }
        const connector = client.services.connector;
        const stream = try connector.open(connector.context, io, pin, deadline);
        defer stream.close(io);
        const bound = @min(request.max_response_bytes, client.limits.download_bytes);
        // Bound the encrypted and transfer-coded bytes in addition to decoded payload.
        const wire_limit = 8 *| bound +| max_head * (max_interim + 3);
        var channel = socket_io.Channel.init(io, stream, deadline, &buffers.input, &buffers.output, wire_limit);
        var tls: ?Tls = null;
        if (client.target.secure) {
            const trust = client.services.trust orelse return error.ProtocolError;
            var entropy: [Tls.Options.entropy_len]u8 = undefined;
            defer std.crypto.secureZero(u8, &entropy);
            io.randomSecure(&entropy) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                else => error.ConnectionClosed,
            };
            tls = Tls.init(&channel.reader, &channel.writer, .{
                .host = .{ .explicit = client.target.host },
                .ca = .{ .bundle = .{ .gpa = allocator, .io = io, .lock = trust.lock, .bundle = trust.bundle } },
                .realtime_now = Io.Clock.real.now(io),
                .read_buffer = &buffers.tls_input,
                .write_buffer = &buffers.tls_output,
                .entropy = &entropy,
            }) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.ReadFailed => channel.read_error orelse error.ConnectionClosed,
                error.WriteFailed => channel.write_error orelse error.ConnectionClosed,
                else => error.ProtocolError,
            };
        }
        defer if (tls) |*state| std.crypto.secureZero(u8, std.mem.asBytes(state));
        const writer = if (tls) |*state| &state.writer else &channel.writer;
        writeRequest(writer, client.target.wire_authority, path, request) catch
            return channel.write_error orelse error.ConnectionClosed;
        if (tls != null) channel.writer.flush() catch return channel.write_error orelse error.ConnectionClosed;
        const reader = if (tls) |*state| &state.reader else &channel.reader;

        const answer = readResponse(reader, allocator, request.method, bound) catch |err| {
            if (channel.read_error) |read_error| return read_error;
            return err;
        };
        return .{ .allocator = allocator, .value = answer };
    }
};

const Buffers = struct {
    input: [max_head]u8,
    output: [Tls.min_buffer_len]u8,
    tls_input: [max_head + Tls.min_buffer_len]u8,
    tls_output: [Tls.min_buffer_len]u8,
};

const OwnedResponse = struct {
    allocator: Allocator,
    value: remote.Response,

    fn release(_: Io, answer: OwnedResponse) void {
        answer.value.deinit(answer.allocator);
    }
};

const Target = struct {
    endpoint: []const u8,
    wire_authority: []const u8,
    host: []const u8,
    port: u16,
    secure: bool,
    literal: ?Io.net.IpAddress,
    path_index: usize,

    fn parse(endpoint: []const u8) Error!Target {
        for (endpoint) |byte| if (byte <= ' ' or byte >= 0x7f or byte == '\\') return error.InvalidConfiguration;
        const scheme_end = std.mem.find(u8, endpoint, "://") orelse return error.InvalidConfiguration;
        const scheme = endpoint[0..scheme_end];
        const secure = std.ascii.eqlIgnoreCase(scheme, "https");
        if (!secure and !std.ascii.eqlIgnoreCase(scheme, "http")) return error.InvalidConfiguration;
        const uri = std.Uri.parse(endpoint) catch return error.InvalidConfiguration;
        if (uri.user != null or uri.password != null or uri.query != null or uri.fragment != null) return error.InvalidConfiguration;
        const rest = endpoint[scheme_end + 3 ..];
        const host_end = std.mem.findScalar(u8, rest, '/') orelse rest.len;
        const wire_authority = rest[0..host_end];
        if (!validBasePath(rest[host_end..])) return error.InvalidConfiguration;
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
        if (!secure and !std.ascii.eqlIgnoreCase(wire_host, "localhost") and
            !std.mem.eql(u8, wire_host, "127.0.0.1") and !std.mem.eql(u8, wire_host, "[::1]"))
            return error.InvalidConfiguration;
        return .{
            .endpoint = endpoint,
            .wire_authority = wire_authority,
            .host = host,
            .port = port,
            .secure = secure,
            .literal = literal,
            .path_index = scheme_end + 3 + host_end,
        };
    }

    fn path(target: Target, url: []const u8, method: Method) ?[]const u8 {
        if (!std.mem.startsWith(u8, url, target.endpoint)) return null;
        const route = url[target.endpoint.len..];
        const prefix = "/cas/";
        if (!std.mem.startsWith(u8, route, prefix)) return null;
        const segment = route[prefix.len..];
        if (std.mem.eql(u8, segment, "findMissing")) {
            if (method != .post) return null;
        } else {
            if (method == .post) return null;
            _ = contract.Digest.parse(segment) catch return null;
        }
        return url[target.path_index..];
    }

    fn admits(target: Target, pin: Io.net.IpAddress) bool {
        if (pin.getPort() != target.port) return false;
        if (target.literal) |address| if (!address.eql(&pin)) return false;
        return target.secure or switch (pin) {
            .ip4 => |ip| ip.bytes[0] == 127,
            .ip6 => |ip| std.mem.eql(u8, &ip.bytes, &Io.net.Ip6Address.loopback(0).bytes),
        };
    }
};

fn validBasePath(path: []const u8) bool {
    if (path.len == 0) return true;
    var segments = std.mem.splitScalar(u8, path[1..], '/');
    while (segments.next()) |segment| {
        var i: usize = 0;
        var dots: usize = 0;
        var decoded: usize = 0;
        while (i < segment.len) : (decoded += 1) {
            const byte = if (segment[i] == '%') decoded_byte: {
                if (segment.len - i < 3) return false;
                const high = std.fmt.charToDigit(segment[i + 1], 16) catch return false;
                const low = std.fmt.charToDigit(segment[i + 2], 16) catch return false;
                i += 3;
                const value = high * 16 + low;
                if (value < 0x20 or value == 0x7f or value == '/' or value == '\\') return false;
                break :decoded_byte value;
            } else literal: {
                const value = segment[i];
                i += 1;
                if (!std.ascii.isAlphanumeric(value) and std.mem.findScalar(u8, "-._~!$&'()*+,;=:@", value) == null)
                    return false;
                break :literal value;
            };
            if (byte == '.') dots += 1;
        }
        if (decoded == dots and (dots == 1 or dots == 2)) return false;
    }
    return true;
}

fn writeRequest(writer: *Io.Writer, wire_authority: []const u8, path: []const u8, request: remote.Request) Io.Writer.Error!void {
    const method = switch (request.method) {
        .get => "GET",
        .head => "HEAD",
        .put => "PUT",
        .post => "POST",
    };
    try writer.print("{s} {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\nAccept-Encoding: identity\r\n", .{ method, path, wire_authority });
    if (request.method == .put or request.method == .post)
        try writer.print("Content-Length: {d}\r\n", .{request.body.len});
    for (request.headers) |header| try writer.print("{s}: {s}\r\n", .{ header.name, header.value });
    try writer.writeAll("\r\n");
    try writer.writeAll(request.body);
    try writer.flush();
}

const Head = struct {
    status: u16,
    content_length: ?u64 = null,
    chunked: bool = false,
    range: ?[]const u8 = null,
};

fn readResponse(reader: *Io.Reader, allocator: Allocator, method: Method, bound: usize) ConnectionError!remote.Response {
    var wire: std.http.Reader = .{ .in = reader, .state = .ready, .interface = undefined, .max_head_len = max_head, .side = .response };
    for (0..max_interim + 1) |_| {
        const raw = wire.receiveHead() catch |err| return switch (err) {
            error.ReadFailed, error.HttpConnectionClosing, error.HttpRequestTruncated => error.ConnectionClosed,
            else => error.InvalidResponse,
        };
        const head = try parseHead(raw, method != .head and bound != 0);
        if (head.status < 200) {
            if (head.status == 101) return error.InvalidResponse;
            wire.state = .ready;
            continue;
        }
        var response: remote.Response = .{ .status = head.status, .content_length = head.content_length };
        errdefer response.deinit(allocator);
        if (head.range) |range| response.range = try allocator.dupe(u8, range);
        if (method == .head or bound == 0 or head.status >= 300 or head.status == 204 or head.status == 205) return response;

        response.body = if (head.content_length) |length|
            try readLength(reader, allocator, length, bound)
        else if (head.chunked)
            try readChunked(reader, allocator, bound)
        else
            try readUntilClosed(reader, allocator, bound);
        return response;
    }
    return error.InvalidResponse;
}

fn parseHead(raw: []const u8, read_body: bool) ConnectionError!Head {
    var lines = std.mem.splitSequence(u8, raw, "\r\n");
    const status_line = lines.first();
    if (status_line.len < 12 or (!std.mem.startsWith(u8, status_line, "HTTP/1.0 ") and !std.mem.startsWith(u8, status_line, "HTTP/1.1 ")) or
        !digits(status_line[9..12]) or (status_line.len > 12 and status_line[12] != ' ') or !fieldText(status_line)) return error.InvalidResponse;
    const status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.InvalidResponse;
    if (status < 100 or status > 599) return error.InvalidResponse;
    var head: Head = .{ .status = status };
    var saw_range = false;
    var saw_encoding = false;
    var count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) return head;
        count += 1;
        if (count > max_fields) return error.InvalidResponse;
        const header = try parseField(line);
        if (std.ascii.eqlIgnoreCase(header.name, "content-length")) {
            if (head.content_length != null or head.chunked or !digits(header.value)) return error.InvalidResponse;
            const size = std.fmt.parseInt(u64, header.value, 10) catch return error.InvalidResponse;
            if (size > (1 << 53) - 1) return error.InvalidResponse;
            head.content_length = size;
        } else if (std.ascii.eqlIgnoreCase(header.name, "transfer-encoding")) {
            if (head.content_length != null or head.chunked or !std.ascii.eqlIgnoreCase(header.value, "chunked"))
                return error.InvalidResponse;
            head.chunked = true;
        } else if (std.ascii.eqlIgnoreCase(header.name, "content-encoding")) {
            if (!read_body or status < 200 or status >= 300 or status == 204 or status == 205) continue;
            if (saw_encoding or !std.ascii.eqlIgnoreCase(header.value, "identity")) return error.InvalidResponse;
            saw_encoding = true;
        } else if (std.ascii.eqlIgnoreCase(header.name, "range")) {
            head.range = if (!saw_range and header.value.len <= max_chunk_line) header.value else null;
            saw_range = true;
        }
    }
    return error.InvalidResponse;
}

fn readLength(reader: *Io.Reader, allocator: Allocator, length: u64, bound: usize) ConnectionError![]u8 {
    if (length > bound) return error.InvalidResponse;
    const result = try allocator.alloc(u8, @intCast(length));
    errdefer allocator.free(result);
    reader.readSliceAll(result) catch return error.InvalidResponse;
    return result;
}

fn readChunked(reader: *Io.Reader, allocator: Allocator, bound: usize) ConnectionError![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    while (true) {
        const line = try readLine(reader, max_chunk_line);
        const size_text = line[0 .. std.mem.findScalar(u8, line, ';') orelse line.len];
        if (size_text.len == 0 or size_text.len > 16 or !fieldText(line)) return error.InvalidResponse;
        for (size_text) |byte| if (!std.ascii.isHex(byte)) return error.InvalidResponse;
        const length = std.fmt.parseInt(u64, size_text, 16) catch return error.InvalidResponse;
        if (length > bound - body.items.len) return error.InvalidResponse;
        if (length == 0) break;
        const part = try grow(allocator, &body, @intCast(length), bound);
        reader.readSliceAll(part) catch return error.InvalidResponse;
        const separator = reader.takeArray(2) catch return error.InvalidResponse;
        if (!std.mem.eql(u8, separator, "\r\n")) return error.InvalidResponse;
    }
    var remaining: usize = max_head;
    for (0..max_fields + 1) |index| {
        if (remaining < 2) return error.InvalidResponse;
        const line = try readLine(reader, remaining - 2);
        if (line.len == 0) return body.toOwnedSlice(allocator);
        if (index == max_fields) return error.InvalidResponse;
        remaining -= line.len + 2;
        const field = try parseField(line);
        if (std.ascii.eqlIgnoreCase(field.name, "content-length") or std.ascii.eqlIgnoreCase(field.name, "transfer-encoding"))
            return error.InvalidResponse;
    }
    return error.InvalidResponse;
}

fn readUntilClosed(reader: *Io.Reader, allocator: Allocator, bound: usize) ConnectionError![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    var buffer: [8192]u8 = undefined;
    while (true) {
        const remaining = bound - body.items.len;
        const block = buffer[0..@min(buffer.len, remaining + 1)];
        const count = reader.readSliceShort(block) catch return error.InvalidResponse;
        if (count > remaining) return error.InvalidResponse;
        const part = try grow(allocator, &body, count, bound);
        @memcpy(part, block[0..count]);
        if (count < block.len) return body.toOwnedSlice(allocator);
    }
}

fn grow(allocator: Allocator, body: *std.ArrayList(u8), length: usize, bound: usize) Allocator.Error![]u8 {
    const needed = body.items.len + length;
    if (needed > body.capacity)
        try body.ensureTotalCapacityPrecise(allocator, @min(bound, @max(needed, body.capacity *| 2)));
    return body.addManyAsSliceAssumeCapacity(length);
}

fn readLine(reader: *Io.Reader, limit: usize) ConnectionError![]const u8 {
    const line = reader.takeDelimiterInclusive('\n') catch return error.InvalidResponse;
    if (line.len < 2 or line.len - 2 > limit or !std.mem.endsWith(u8, line, "\r\n")) return error.InvalidResponse;
    return line[0 .. line.len - 2];
}

fn parseField(line: []const u8) ConnectionError!remote.Header {
    const name, const raw = std.mem.cutScalar(u8, line, ':') orelse return error.InvalidResponse;
    if (name.len == 0) return error.InvalidResponse;
    const value = std.mem.trim(u8, raw, " \t");
    for (name) |byte| if (!token(byte)) return error.InvalidResponse;
    if (!fieldText(value)) return error.InvalidResponse;
    return .{ .name = name, .value = value };
}

fn digits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn token(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", byte) != null;
}

fn fieldText(value: []const u8) bool {
    for (value) |byte| if (byte != '\t' and (byte < ' ' or byte == 0x7f)) return false;
    return true;
}
