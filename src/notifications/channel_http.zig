//! Credential-bearing provider calls with a single request and a scoped deadline.
const std = @import("std");
const secret = @import("../secrets/binding.zig");
const endpoint = @import("../integrations/credential_http.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Redacted = secret.Redacted;
pub const Header = struct { name: []const u8, value: Redacted };
pub const Request = struct {
    url: Redacted,
    headers: []const Header = &.{},
    body: []const u8,
    limit: usize,
    redirects: enum { manual } = .manual,
    tracing: enum { disabled } = .disabled,
};

pub const Response = struct { status: u16, body: ?[]const u8 = null, retry_after: ?[]const u8 = null };
pub const Error = Allocator.Error || Io.Cancelable || error{ Unreachable, Timeout };
pub const Transport = struct {
    context: ?*anyopaque,
    /// Request storage borrows the call. The response belongs to the supplied arena.
    send: *const fn (?*anyopaque, Allocator, Io, Request, Io.Timeout) Error!Response,
};

pub const Native = struct {
    client: *std.http.Client,
    pin_loopback: bool = false,

    pub fn service(native: *Native) Transport {
        return .{ .context = native, .send = send };
    }

    fn send(context: ?*anyopaque, arena: Allocator, io: Io, request: Request, timeout: Io.Timeout) Error!Response {
        const native: *const Native = @ptrCast(@alignCast(context orelse return error.Unreachable));
        if (native.client.io.userdata != io.userdata or native.client.io.vtable != io.vtable or
            native.client.http_proxy != null or native.client.https_proxy != null) return error.Unreachable;
        if (timeout == .none) return native.exchange(arena, io, request);
        const deadline = timeout.toDeadline(io);
        if (deadline.toDurationFromNow(io)) |remaining| {
            if (remaining.raw.nanoseconds <= 0) return error.Timeout;
        }
        const Completion = union(enum) { answer: Error!Response, timer: Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var race = Io.Select(Completion).init(io, &results);
        defer race.cancelDiscard();
        race.concurrent(.timer, Io.Timeout.sleep, .{ deadline, io }) catch return error.Unreachable;
        race.concurrent(.answer, Native.exchange, .{ native, arena, io, request }) catch return error.Unreachable;
        return switch (try race.await()) {
            .answer => |answer| answer,
            .timer => |timer| timeout: {
                try timer;
                break :timeout error.Timeout;
            },
        };
    }

    fn exchange(native: *const Native, arena: Allocator, io: Io, request: Request) Error!Response {
        try io.checkCancel();
        const raw = request.url.reveal();
        _ = endpointUrl(raw) catch return error.Unreachable;
        const uri = std.Uri.parse(raw) catch return error.Unreachable;
        const headers = try arena.alloc(std.http.Header, request.headers.len + 1);
        headers[0] = .{ .name = "content-type", .value = "application/json" };
        for (request.headers, headers[1..]) |provided, *header| {
            if (!headerName(provided.name) or !headerValue(provided.value.reveal())) return error.Unreachable;
            header.* = .{ .name = provided.name, .value = provided.value.reveal() };
        }
        var unused = if (native.pin_loopback) try native.connectLoopback(io, uri) else null;
        defer if (unused) |connection| {
            connection.closing = true;
            native.client.connection_pool.release(connection, io);
        };
        var channel = native.client.request(.POST, uri, .{
            .connection = unused,
            .keep_alive = false,
            .redirect_behavior = .unhandled,
            .headers = .{ .authorization = .omit, .user_agent = .omit, .content_type = .omit, .accept_encoding = .{ .override = "identity" } },
            .extra_headers = headers,
        }) catch |err| return transportError(err);
        unused = null;
        defer channel.deinit();
        channel.transfer_encoding = .{ .content_length = request.body.len };
        var content: [4096]u8 = undefined;
        var outbound = channel.sendBodyUnflushed(&content) catch |err| return transportError(err);
        outbound.writer.writeAll(request.body) catch |err| return transportError(err);
        outbound.end() catch |err| return transportError(err);
        const connection = channel.connection orelse return error.Unreachable;
        connection.flush() catch |err| return transportError(err);
        var answer = channel.receiveHead(&.{}) catch |err| return transportError(err);
        var response: Response = .{ .status = @backingInt(answer.head.status) };
        var incoming = answer.head.iterateHeaders();
        while (incoming.next()) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "retry-after") and header.value.len <= 128) {
                response.retry_after = try arena.dupe(u8, header.value);
                break;
            }
        }
        if (request.limit == 0 or answer.head.content_encoding != .identity or (response.status >= 300 and response.status < 400)) return response;
        var transfer: [4096]u8 = undefined;
        const reader = answer.reader(&transfer);
        response.body = reader.allocRemaining(arena, .limited(request.limit)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => incomplete: {
                try io.checkCancel();
                break :incomplete null;
            },
        };
        return response;
    }

    fn connectLoopback(native: *const Native, io: Io, uri: std.Uri) Error!?*std.http.Client.Connection {
        const component = uri.host orelse return error.Unreachable;
        const host = switch (component) {
            .raw, .percent_encoded => |name| name,
        };
        const named = std.ascii.eqlIgnoreCase(host, "localhost");
        const ipv6 = std.mem.eql(u8, host, "[::1]");
        if (!named and !ipv6 and !std.mem.eql(u8, host, "127.0.0.1")) return null;
        const protocol = std.http.Client.Protocol.fromUri(uri) orelse return error.Unreachable;
        if (protocol == .tls) try native.loadRoots(io);
        var options: std.http.Client.ConnectTcpOptions = .{
            .host = .{ .bytes = if (ipv6) "::1" else "127.0.0.1" },
            .port = uri.port orelse if (protocol == .tls) @as(u16, 443) else 80,
            .protocol = protocol,
            .proxied_host = .{ .bytes = if (ipv6) "::1" else host },
        };
        return native.client.connectTcpOptions(options) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => fallback: {
                if (!named) return error.Unreachable;
                options.host = .{ .bytes = "::1" };
                break :fallback native.client.connectTcpOptions(options) catch |cause| return transportError(cause);
            },
        };
    }

    fn loadRoots(native: *const Native, io: Io) Error!void {
        const client = native.client;
        try client.ca_bundle_lock.lock(io);
        defer client.ca_bundle_lock.unlock(io);
        if (client.now != null) return;
        const now = Io.Clock.real.now(io);
        var roots: std.crypto.Certificate.Bundle = .empty;
        defer roots.deinit(client.allocator);
        roots.rescan(client.allocator, io, now) catch |err| return transportError(err);
        std.mem.swap(std.crypto.Certificate.Bundle, &client.ca_bundle, &roots);
        client.now = now;
    }
};

pub fn origin(raw: []const u8) error{InvalidConfiguration}![]const u8 {
    return endpoint.endpoint(raw) catch error.InvalidConfiguration;
}

pub fn endpointUrl(raw: []const u8) error{InvalidConfiguration}![]const u8 {
    if (!std.unicode.utf8ValidateSlice(raw)) return error.InvalidConfiguration;
    for (raw) |byte| {
        if (byte <= ' ' or byte == '\\' or byte == '#' or byte == 0x7f) return error.InvalidConfiguration;
    }
    const query = std.mem.findScalar(u8, raw, '?') orelse raw.len;
    _ = try origin(raw[0..query]);
    return raw;
}

pub fn headerName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "!#$%&'*+-.^_\x60|~", byte) == null) return false;
    }
    for ([_][]const u8{ "host", "content-type", "content-length", "transfer-encoding", "connection", "traceparent", "tracestate", "baggage" }) |reserved| {
        if (std.ascii.eqlIgnoreCase(name, reserved)) return false;
    }
    return true;
}

pub fn headerValue(value: []const u8) bool {
    for (value) |byte| if ((byte < 0x20 and byte != '\t') or byte == 0x7f) return false;
    return true;
}

fn transportError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Unreachable,
    };
}
