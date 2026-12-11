//! Guarded one-hop MCP Streamable HTTP over an authorized numeric TCP pin.
const std = @import("std");
const builtin = @import("builtin");
const http = @import("client_http.zig");
const rpc = @import("client_rpc.zig");
const socket_io = @import("client_egress_socket.zig");
const secret = @import("../secrets/binding.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = rpc.Error;
const Redacted = secret.Redacted;
const Tls = std.crypto.tls.Client;
const Method = @FieldType(http.Request, "method");
const max_head = 32 * 1024;
const max_url = 64 * 1024;
const max_request = 16 * 1024 * 1024;
const max_body = 64 * 1024 * 1024;
const max_session = 4096;
const max_media = 512;
const max_token = 16 * 1024;
const max_interim = 4;
const max_chunk_line = 1024;

pub const Authority = struct {
    context: ?*anyopaque,
    /// Admit this exact URL and method, returning the already authorized numeric peer.
    /// Absence is a refusal. The transport never resolves the URL itself.
    pin: *const fn (?*anyopaque, Io, Redacted, Method, Io.Clock.Timestamp) Error!?Io.net.IpAddress,
};

pub const Grant = struct {
    endpoint: Redacted,
    address: Io.net.IpAddress,
    allow_delete: bool = true,

    pub fn authority(grant: *const Grant) Authority {
        return .{ .context = @constCast(grant), .pin = select };
    }

    fn select(context: ?*anyopaque, _: Io, endpoint: Redacted, method: Method, _: Io.Clock.Timestamp) Error!?Io.net.IpAddress {
        const grant: *const Grant = @ptrCast(@alignCast(context orelse return null));
        if (!equal(grant.endpoint.reveal(), endpoint.reveal()) or (method == .delete and !grant.allow_delete)) return null;
        return grant.address;
    }
};

pub const Connector = struct {
    context: ?*anyopaque,
    /// Opens only this numeric peer and transfers the plain TCP stream to the caller.
    open: *const fn (?*anyopaque, Io, Io.net.IpAddress, Io.Clock.Timestamp) Error!Io.net.Stream,

    pub const native: Connector = .{ .context = null, .open = openNative };

    fn openNative(context: ?*anyopaque, io: Io, address: Io.net.IpAddress, deadline: Io.Clock.Timestamp) Error!Io.net.Stream {
        switch (builtin.os.tag) {
            .linux, .macos, .freebsd, .openbsd, .netbsd, .dragonfly => return socket_io.connect(context, io, address, deadline),
            else => return error.ConnectionClosed,
        }
    }
};

pub const Trust = struct {
    bundle: *std.crypto.Certificate.Bundle,
    lock: *Io.RwLock,
};

pub const Egress = struct {
    authority: Authority,
    connector: Connector = .native,
    /// The host supplies initialized HTTPS trust roots for the lifetime of the adapter.
    trust: ?Trust = null,
    response_limit: usize = max_body,

    pub fn transport(egress: *const Egress) http.Transport {
        return .{ .context = @constCast(egress), .send = send };
    }

    fn send(context: ?*anyopaque, allocator: Allocator, io: Io, request: http.Request) Error!http.Response {
        const egress: *const Egress = @ptrCast(@alignCast(context orelse return error.ConnectionClosed));
        const deadline = try awakeDeadline(request.deadline);
        try socket_io.check(io, deadline);
        const target = try Target.parse(request.endpoint.reveal());
        try checkRequest(request);
        if (egress.response_limit == 0 or egress.response_limit > max_body) return error.ProtocolError;
        if (target.tls and (egress.trust == null or std.options.http_disable_tls)) return error.ConnectionClosed;
        const pin = (try egress.authority.pin(egress.authority.context, io, request.endpoint, request.method, deadline)) orelse return error.ConnectionClosed;
        if (pin.getPort() != target.port) return error.ConnectionClosed;
        if (target.literal) |address| if (!address.eql(&pin)) return error.ConnectionClosed;
        if (!target.tls and request.bearer != null and (!target.loopbackAuthority() or !loopback(pin))) return error.ConnectionClosed;
        try socket_io.check(io, deadline);

        const exchange = try allocator.create(Exchange);
        const stream = egress.connector.open(egress.connector.context, io, pin, deadline) catch |err| {
            allocator.destroy(exchange);
            return err;
        };
        exchange.* = .{
            .allocator = allocator,
            .socket = socket_io.Channel.init(io, stream, deadline, &exchange.wire_input, &exchange.wire_output, inputLimit(egress.response_limit)),
            .deadline = deadline,
            .response_limit = egress.response_limit,
        };
        errdefer exchange.close();
        try socket_io.check(io, deadline);
        if (target.tls) {
            const trust = egress.trust orelse return error.ConnectionClosed;
            try socket_io.timed(Exchange.connectTls, io, deadline, .{ exchange, target.host, trust }, keepHandshake);
        }
        try exchange.sendRequest(target, request);
        const response = try exchange.response();
        try socket_io.check(io, deadline);
        if (response.body == null) exchange.close();
        return response;
    }
};

fn keepHandshake(_: Io, _: void) void {}

fn inputLimit(decoded: usize) usize {
    // Bound transfer coding and TLS framing too. Neither can grow the accepted decoded body.
    return 8 * decoded + max_head * (max_interim + 3);
}

const Target = struct {
    tls: bool,
    host: []const u8,
    port: u16,
    authority: []const u8,
    target: []const u8,
    literal: ?Io.net.IpAddress,

    fn parse(endpoint: []const u8) Error!Target {
        if (endpoint.len == 0 or endpoint.len > max_url) return error.ProtocolError;
        for (endpoint) |byte| if (byte <= ' ' or byte >= 0x7f or byte == '\\') return error.ProtocolError;
        const scheme_end = std.mem.find(u8, endpoint, "://") orelse return error.ProtocolError;
        const tls = std.ascii.eqlIgnoreCase(endpoint[0..scheme_end], "https");
        if (!tls and !std.ascii.eqlIgnoreCase(endpoint[0..scheme_end], "http")) return error.ProtocolError;
        const uri = std.Uri.parse(endpoint) catch return error.ProtocolError;
        if (uri.user != null or uri.password != null or uri.fragment != null) return error.ProtocolError;
        const host_field = uri.host orelse return error.ProtocolError;
        if (host_field != .percent_encoded) return error.ProtocolError;
        const wire_host = host_field.percent_encoded;
        if (wire_host.len == 0 or std.mem.findScalar(u8, wire_host, '%') != null) return error.ProtocolError;
        const remainder = endpoint[scheme_end + 3 ..];
        const path_start = std.mem.findAny(u8, remainder, "/?") orelse remainder.len;
        const authority = remainder[0..path_start];
        if (!std.mem.startsWith(u8, authority, wire_host)) return error.ProtocolError;
        const suffix = authority[wire_host.len..];
        if (uri.port != null) {
            if (suffix.len < 2 or suffix[0] != ':' or !digits(suffix[1..])) return error.ProtocolError;
        } else if (suffix.len != 0) return error.ProtocolError;
        const port = uri.port orelse @as(u16, if (tls) 443 else 80);
        if (port == 0) return error.ProtocolError;
        const v6 = wire_host[0] == '[';
        const host = if (v6) blk: {
            if (wire_host.len < 3 or wire_host[wire_host.len - 1] != ']') return error.ProtocolError;
            break :blk wire_host[1 .. wire_host.len - 1];
        } else wire_host;
        const literal = if (v6)
            Io.net.IpAddress.parseIp6(host, port) catch return error.ProtocolError
        else
            Io.net.IpAddress.parseIp4(host, port) catch null;
        if (literal == null) Io.net.HostName.validate(host) catch return error.ProtocolError;
        return .{ .tls = tls, .host = host, .port = port, .authority = authority, .target = remainder[path_start..], .literal = literal };
    }

    fn loopbackAuthority(target: Target) bool {
        return if (target.literal) |address| loopback(address) else std.ascii.eqlIgnoreCase(target.host, "localhost");
    }
};

fn loopback(address: Io.net.IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| ip.bytes[0] == 127,
        .ip6 => |ip| std.mem.allEqual(u8, ip.bytes[0..15], 0) and ip.bytes[15] == 1,
    };
}

fn awakeDeadline(timeout: Io.Timeout) Error!Io.Clock.Timestamp {
    if (timeout != .deadline or timeout.deadline.clock != .awake) return error.ProtocolError;
    return timeout.deadline;
}

fn checkRequest(request: http.Request) Error!void {
    if (request.method == .post) {
        if (request.body.len == 0 or request.body.len > max_request or !std.unicode.utf8ValidateSlice(request.body)) return error.ProtocolError;
    } else if (request.body.len != 0) return error.ProtocolError;
    if (request.headers.session) |id| if (!visible(id.reveal(), max_session)) return error.ProtocolError;
    if (request.headers.protocol) |version| if (!visible(version, 128)) return error.ProtocolError;
    if (request.bearer) |token| if (!visible(token.reveal(), max_token)) return error.ProtocolError;
}

const Exchange = struct {
    allocator: Allocator,
    socket: socket_io.Channel,
    deadline: Io.Clock.Timestamp,
    response_limit: usize,
    delivered: usize = 0,
    wire_input: [max_head]u8 = undefined,
    wire_output: [Tls.min_buffer_len]u8 = undefined,
    tls_input: [max_head + Tls.min_buffer_len]u8 = undefined,
    tls_output: [Tls.min_buffer_len]u8 = undefined,
    tls: ?Tls = null,
    parser: std.http.Reader = undefined,
    body: Body = .ended,
    media: [max_media]u8 = undefined,
    session: [max_session]u8 = undefined,

    fn connectTls(exchange: *Exchange, host: []const u8, trust: Trust) Error!void {
        if (std.options.http_disable_tls) return error.ConnectionClosed;
        const io = exchange.socket.io;
        var entropy: [Tls.Options.entropy_len]u8 = undefined;
        io.random(&entropy);
        defer std.crypto.secureZero(u8, &entropy);
        exchange.tls = Tls.init(&exchange.socket.reader, &exchange.socket.writer, .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = exchange.allocator, .io = io, .lock = trust.lock, .bundle = trust.bundle } },
            .write_buffer = &exchange.tls_output,
            .read_buffer = &exchange.tls_input,
            .entropy = &entropy,
            .realtime_now = Io.Clock.real.now(io),
        }) catch |err| return switch (err) {
            error.ReadFailed => exchange.socket.read_error orelse error.ConnectionClosed,
            error.WriteFailed => exchange.socket.write_error orelse error.ConnectionClosed,
            error.Canceled => error.Canceled,
            else => error.ConnectionClosed,
        };
    }

    fn sendRequest(exchange: *Exchange, target: Target, request: http.Request) Error!void {
        const writer = if (exchange.tls) |*tls| &tls.writer else &exchange.socket.writer;
        writeHead(writer, target, request) catch return exchange.socket.write_error orelse error.ConnectionClosed;
        if (request.body.len != 0) writer.writeAll(request.body) catch return exchange.socket.write_error orelse error.ConnectionClosed;
        writer.flush() catch return exchange.socket.write_error orelse error.ConnectionClosed;
        if (exchange.tls != null) exchange.socket.writer.flush() catch return exchange.socket.write_error orelse error.ConnectionClosed;
    }

    fn response(exchange: *Exchange) Error!http.Response {
        const reader = if (exchange.tls) |*tls| &tls.reader else &exchange.socket.reader;
        exchange.parser = .{ .in = reader, .interface = undefined, .state = .ready, .max_head_len = max_head, .side = .response };
        for (0..max_interim + 1) |_| {
            const bytes = exchange.parser.receiveHead() catch |err| return switch (err) {
                error.ReadFailed => exchange.socket.read_error orelse error.ConnectionClosed,
                error.HttpConnectionClosing => error.ConnectionClosed,
                else => error.ProtocolError,
            };
            const head = try parseHead(bytes);
            if (head.status < 200) {
                if (head.status == 101) return error.ProtocolError;
                continue;
            }
            // No redirect, rejected response, or payload prohibited by status is ever drained.
            if (head.status == 204 or head.status >= 300) return .{ .status = head.status };
            if (head.length) |size| if (size > exchange.response_limit) return error.ProtocolError;
            const media = copyHeader(&exchange.media, head.media);
            const session = copyHeader(&exchange.session, head.session);
            exchange.body = if (head.chunked) .{ .chunked = .{} } else if (head.length) |length|
                .{ .length = @intCast(length) }
            else
                .until_close;
            return .{
                .status = head.status,
                .content_type = media,
                .session = if (session) |value| Redacted.init(value) else null,
                .body = .{ .context = exchange, .read = read, .finish = finish },
            };
        }
        return error.ProtocolError;
    }

    fn read(context: ?*anyopaque, io: Io, output: []u8, timeout: Io.Timeout) Error!usize {
        const exchange: *Exchange = @ptrCast(@alignCast(context orelse return error.ConnectionClosed));
        if (exchange.socket.io.vtable != io.vtable or exchange.socket.io.userdata != io.userdata or output.len == 0) return error.ProtocolError;
        const request_deadline = try awakeDeadline(timeout);
        const bound = if (request_deadline.raw.nanoseconds < exchange.deadline.raw.nanoseconds) request_deadline else exchange.deadline;
        try socket_io.check(io, bound);
        exchange.socket.deadline = bound;
        const room = exchange.response_limit - exchange.delivered;
        const remaining = switch (exchange.body) {
            .ended => return 0,
            .until_close => room + 1,
            .length => |remaining| if (remaining == 0) return 0 else remaining,
            .chunked => |*chunk| try exchange.prepareChunk(chunk, room),
        };
        if (remaining == 0) return 0;
        var extra: [1]u8 = undefined;
        var writer: Io.Writer = .fixed(if (room == 0) &extra else output[0..@min(room, output.len, remaining)]);
        while (true) {
            const amount = exchange.parser.in.stream(&writer, .limited(writer.buffer.len)) catch |err| switch (err) {
                error.EndOfStream => return if (exchange.body == .until_close) 0 else error.ProtocolError,
                error.ReadFailed => return exchange.socket.read_error orelse error.ConnectionClosed,
                error.WriteFailed => return error.ProtocolError,
            };
            try socket_io.check(io, bound);
            if (amount == 0) continue;
            if (amount > room) return error.ProtocolError;
            exchange.delivered += amount;
            switch (exchange.body) {
                .length => |*left| left.* -= amount,
                .chunked => |*chunk| chunk.remaining -= amount,
                else => {},
            }
            return amount;
        }
    }

    fn prepareChunk(exchange: *Exchange, chunk: *Chunk, room: usize) Error!usize {
        if (chunk.remaining != 0) return chunk.remaining;
        if (chunk.after_data) {
            const separator = try exchange.readLine(max_chunk_line);
            if (separator.len != 0) return error.ProtocolError;
        }
        const line = try exchange.readLine(max_chunk_line);
        if (!fieldText(line)) return error.ProtocolError;
        const digits_end = std.mem.findScalar(u8, line, ';') orelse line.len;
        const length = line[0..digits_end];
        if (length.len == 0 or length.len > 16) return error.ProtocolError;
        for (length) |digit| if (!std.ascii.isHex(digit)) return error.ProtocolError;
        const size = std.fmt.parseInt(u64, length, 16) catch return error.ProtocolError;
        if (size > room) return error.ProtocolError;
        if (size == 0) {
            try exchange.skipTrailers();
            exchange.body = .ended;
            return 0;
        }
        chunk.* = .{ .remaining = @intCast(size), .after_data = true };
        return chunk.remaining;
    }

    fn skipTrailers(exchange: *Exchange) Error!void {
        var total: usize = 0;
        while (total < max_head) {
            const line = try exchange.readLine(max_head - total);
            if (line.len == 0) return;
            total += line.len + 2;
            const colon = std.mem.findScalar(u8, line, ':') orelse return error.ProtocolError;
            if (colon == 0 or !fieldText(line[colon + 1 ..])) return error.ProtocolError;
            for (line[0..colon]) |byte| if (!tokenChar(byte)) return error.ProtocolError;
        }
        return error.ProtocolError;
    }

    fn readLine(exchange: *Exchange, limit: usize) Error![]const u8 {
        try socket_io.check(exchange.socket.io, exchange.socket.deadline);
        const bytes = exchange.parser.in.takeDelimiterInclusive('\n') catch |err| return switch (err) {
            error.ReadFailed => exchange.socket.read_error orelse error.ConnectionClosed,
            else => error.ProtocolError,
        };
        if (bytes.len > limit or !std.mem.endsWith(u8, bytes, "\r\n")) return error.ProtocolError;
        return bytes[0 .. bytes.len - 2];
    }

    fn finish(context: ?*anyopaque, _: Io, _: bool) void {
        const exchange: *Exchange = @ptrCast(@alignCast(context orelse return));
        exchange.close();
    }

    fn close(exchange: *Exchange) void {
        const allocator = exchange.allocator;
        exchange.socket.socket.close(exchange.socket.io);
        std.crypto.secureZero(u8, std.mem.asBytes(exchange));
        allocator.destroy(exchange);
    }
};

const Chunk = struct { remaining: usize = 0, after_data: bool = false };
const Body = union(enum) { ended, until_close, length: usize, chunked: Chunk };

fn writeHead(writer: *Io.Writer, target: Target, request: http.Request) Io.Writer.Error!void {
    try writer.writeAll(if (request.method == .post) "POST " else "DELETE ");
    if (target.target.len == 0 or target.target[0] == '?') try writer.writeByte('/');
    try writer.writeAll(target.target);
    try writer.print(" HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\nAccept-Encoding: identity\r\n", .{target.authority});
    if (request.method == .post) {
        try writer.writeAll("Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\n");
        try writer.print("Content-Length: {d}\r\n", .{request.body.len});
    }
    if (request.headers.protocol) |protocol| try writer.print("MCP-Protocol-Version: {s}\r\n", .{protocol});
    if (request.headers.session) |session| try writer.print("MCP-Session-Id: {s}\r\n", .{session.reveal()});
    if (request.bearer) |token| try writer.print("Authorization: Bearer {s}\r\n", .{token.reveal()});
    try writer.writeAll("\r\n");
}

const Head = struct { status: u16, media: ?[]const u8 = null, session: ?[]const u8 = null, length: ?u64 = null, chunked: bool = false };

fn parseHead(bytes: []const u8) Error!Head {
    var lines = std.mem.splitSequence(u8, bytes, "\r\n");
    const status_line = lines.first();
    if (status_line.len < 12 or (!std.mem.startsWith(u8, status_line, "HTTP/1.1 ") and !std.mem.startsWith(u8, status_line, "HTTP/1.0 ")) or
        !digits(status_line[9..12]) or (status_line.len > 12 and status_line[12] != ' ') or !fieldText(status_line)) return error.ProtocolError;
    const status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.ProtocolError;
    if (status < 100 or status > 599) return error.ProtocolError;
    var result: Head = .{ .status = status };
    const has_body = status >= 200 and status < 300 and status != 204;
    var enc_seen = false;
    while (lines.next()) |line| {
        if (line.len == 0) return result;
        const colon = std.mem.findScalar(u8, line, ':') orelse return error.ProtocolError;
        const name = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (name.len == 0 or !fieldText(value)) return error.ProtocolError;
        for (name) |byte| if (!tokenChar(byte)) return error.ProtocolError;
        if (!has_body) continue;
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (result.length != null or result.chunked or !digits(value)) return error.ProtocolError;
            result.length = std.fmt.parseInt(u64, value, 10) catch return error.ProtocolError;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (result.length != null or result.chunked or !std.ascii.eqlIgnoreCase(value, "chunked")) return error.ProtocolError;
            result.chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
            if (enc_seen or !std.ascii.eqlIgnoreCase(value, "identity")) return error.ProtocolError;
            enc_seen = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (result.media != null or value.len == 0 or value.len > max_media) return error.ProtocolError;
            result.media = value;
        } else if (std.ascii.eqlIgnoreCase(name, "mcp-session-id")) {
            if (result.session != null or !visible(value, max_session)) return error.ProtocolError;
            result.session = value;
        }
    }
    return error.ProtocolError;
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

fn tokenChar(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", byte) != null;
}

fn visible(value: []const u8, maximum: usize) bool {
    if (value.len == 0 or value.len > maximum) return false;
    for (value) |byte| if (byte <= ' ' or byte >= 0x7f) return false;
    return true;
}

fn copyHeader(output: []u8, input: ?[]const u8) ?[]const u8 {
    const value = input orelse return null;
    @memcpy(output[0..value.len], value);
    return output[0..value.len];
}

fn equal(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

test {
    _ = @import("client_egress_conformance.zig");
}
