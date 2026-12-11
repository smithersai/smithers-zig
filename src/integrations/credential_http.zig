//! Credential-bearing transports receive explicit redirect and tracing policy.
const std = @import("std");
const core = @import("core.zig");

const Text = core.Text;
const Allocator = core.Allocator;
const Error = core.IntegrationError;

pub const max_retry_after_ms = 60_000;

pub const Header = struct { name: Text, value: Text };

pub fn readHeader(headers: []const Header, name: Text) ?Text {
    var first: ?Text = null;
    for (headers) |header| {
        if (std.mem.eql(u8, header.name, name)) return header.value;
        if (first == null and std.ascii.eqlIgnoreCase(header.name, name)) first = header.value;
    }
    return first;
}

pub const Secret = struct {
    bytes: []u8,

    pub fn format(_: Secret, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("[REDACTED]");
    }

    pub fn jsonStringify(_: Secret, stream: anytype) !void {
        try stream.write("[REDACTED]");
    }

    pub fn deinit(secret: *Secret, allocator: Allocator) void {
        std.crypto.secureZero(u8, secret.bytes);
        allocator.free(secret.bytes);
        secret.* = undefined;
    }
};

pub const Credentials = struct {
    context: ?*anyopaque,
    /// On success nonempty storage transfers to the caller, which wipes it.
    load: *const fn (?*anyopaque, Allocator, std.Io, Text) Error!?Secret,
};

pub const Request = struct {
    url: Secret,
    method: std.http.Method,
    body: Text,
    deadline_ms: u64,
    max_body_bytes: usize,
    redirect: enum { manual } = .manual,
    tracing: enum { disabled } = .disabled,
};

pub const Response = struct {
    status: u16,
    body: Text,
    headers: []const Header = &.{},
};

pub const TransportError = Allocator.Error || std.Io.Cancelable || error{ Unreachable, Timeout };

pub const Transport = struct {
    context: ?*anyopaque,
    /// Return the first response without forwarding credentials to a redirect.
    /// Request data borrows storage for the call. Traces must omit its content.
    send: *const fn (?*anyopaque, Allocator, std.Io, Request) TransportError!Response,
};

pub fn endpoint(raw: Text) Error!Text {
    if (raw.len == 0 or !core.validText(raw)) return error.InvalidConfig;
    for (raw) |character| {
        if (character <= ' ' or character == '\\' or character == 0x7f) return error.InvalidConfig;
    }
    const uri = std.Uri.parse(raw) catch return error.InvalidConfig;
    if (uri.user != null or uri.password != null or uri.query != null or uri.fragment != null)
        return error.InvalidConfig;
    const component = uri.host orelse return error.InvalidConfig;
    const host = switch (component) {
        .raw, .percent_encoded => |text| text,
    };
    const absolute = raw[uri.scheme.len + 1 ..];
    if (!std.mem.startsWith(u8, absolute, "//")) return error.InvalidConfig;
    const relative = absolute[2..];
    const authority = relative[0 .. std.mem.findScalar(u8, relative, '/') orelse relative.len];
    if (!validAuthority(host) or !std.mem.startsWith(u8, authority, host)) return error.InvalidConfig;
    const suffix = authority[host.len..];
    if (suffix.len != 0) {
        if (suffix.len < 2 or suffix[0] != ':' or uri.port == null) return error.InvalidConfig;
        for (suffix[1..]) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidConfig;
    }
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "https") and
        !(std.ascii.eqlIgnoreCase(uri.scheme, "http") and isLoopback(host))) return error.InvalidConfig;
    return std.mem.trimEnd(u8, raw, "/");
}

fn validAuthority(host: Text) bool {
    if (host.len == 0 or host.len > 253) return false;
    if (host[0] == '[') {
        if (host[host.len - 1] != ']') return false;
        _ = std.Io.net.Ip6Address.parse(host[1 .. host.len - 1], 0) catch return false;
        return true;
    }
    for (host) |character| switch (character) {
        'A'...'Z', 'a'...'z', '0'...'9', '.', '-' => {},
        else => return false,
    };
    return true;
}

fn isLoopback(host: Text) bool {
    if (std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "[::1]")) return true;
    const address = std.Io.net.Ip4Address.parse(host, 0) catch return false;
    return address.bytes[0] == 127;
}

pub fn retryAfter(headers: []const Header) ?u64 {
    const value = core.trim(readHeader(headers, "retry-after") orelse return null);
    if (value.len == 0) return null;
    var seconds: u64 = 0;
    for (value) |character| {
        if (!std.ascii.isDigit(character)) return null;
        seconds = @min(max_retry_after_ms / 1000, seconds * 10 + character - '0');
    }
    return seconds * 1000;
}
