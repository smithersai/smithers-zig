//! Host admission and browser same-origin policy.
const std = @import("std");

pub const loopback_hosts = [_][]const u8{ "127.0.0.1", "localhost", "::1" };
pub const loopback_headers = [_][]const u8{ "127.0.0.1", "localhost", "[::1]" };

pub const Scheme = enum {
    http,
    https,

    fn defaultPort(scheme: Scheme) u16 {
        return switch (scheme) {
            .http => 80,
            .https => 443,
        };
    }
};

pub const Authority = struct {
    text: []const u8,
    name: []const u8,
    port: ?u16 = null,
    port_text: []const u8 = "",
    ip6: ?[16]u8 = null,

    pub fn parse(text: []const u8) ?Authority {
        if (text.len == 0) return null;
        var authority: Authority = .{ .text = text, .name = "" };
        const split: usize = if (text[0] == '[') split: {
            const end = std.mem.findScalar(u8, text, ']') orelse return null;
            const ip6 = text[1..end];
            for (ip6) |c| if (!std.ascii.isHex(c) and c != ':') return null;
            authority.ip6 = (std.Io.net.Ip6Address.parse(ip6, 0) catch return null).bytes;
            break :split end + 1;
        } else std.mem.findScalar(u8, text, ':') orelse text.len;
        authority.name = text[0..split];
        if (authority.name.len == 0) return null;
        if (authority.ip6 == null and !validName(authority.name)) return null;
        if (split != text.len) {
            if (text[split] != ':') return null;
            authority.port_text = text[split + 1 ..];
            if (authority.port_text.len == 0) return null;
            for (authority.port_text) |c| if (!std.ascii.isDigit(c)) return null;
            authority.port = std.fmt.parseInt(u16, authority.port_text, 10) catch return null;
        }
        return authority;
    }

    pub fn isAllowed(authority: Authority, bind: []const u8, allowed: []const []const u8, only_local: bool) bool {
        for (loopback_headers) |local| {
            if (std.ascii.eqlIgnoreCase(local, authority.name)) return !only_local or authority.port_text.len <= 5;
        }
        if (only_local) return false;
        if (authority.ip6) |ip6| {
            if (std.mem.eql(u8, &ip6, &std.Io.net.Ip6Address.loopback(0).bytes)) return true;
        }
        for (allowed) |name| {
            const configured = Authority.parse(name) orelse continue;
            if (configured.port == null and authority.sameName(configured)) return true;
        }
        if (std.mem.eql(u8, bind, "0.0.0.0") or std.mem.eql(u8, bind, "::")) return false;
        if (std.mem.findScalar(u8, bind, ':') != null) {
            const parsed = std.Io.net.Ip6Address.parse(bind, 0) catch return false;
            const ip6 = authority.ip6 orelse return false;
            return std.mem.eql(u8, &ip6, &parsed.bytes);
        }
        return std.ascii.eqlIgnoreCase(authority.name, bind);
    }

    fn sameName(authority: Authority, other: Authority) bool {
        if (authority.ip6) |left| {
            const right = other.ip6 orelse return false;
            return std.mem.eql(u8, &left, &right);
        }
        return other.ip6 == null and std.ascii.eqlIgnoreCase(authority.name, other.name);
    }
};

pub fn isLoopbackBind(host: []const u8) bool {
    for (loopback_hosts) |local| if (std.mem.eql(u8, host, local)) return true;
    return false;
}

/// The scheme comes from the listener or an explicit administrator setting.
pub fn sameOrigin(authority: Authority, origin: ?[]const u8, scheme: ?Scheme) bool {
    const text = origin orelse return true;
    const external = scheme orelse return false;
    const prefix = switch (external) {
        .http => "http://",
        .https => "https://",
    };
    if (!std.mem.startsWith(u8, text, prefix)) return false;
    const other = Authority.parse(text[prefix.len..]) orelse return false;
    if (!std.ascii.eqlIgnoreCase(authority.text, other.text)) return false;
    for (other.text) |c| if (std.ascii.isUpper(c)) return false;
    if (other.port) |port| {
        if (port == external.defaultPort() or (other.port_text.len > 1 and other.port_text[0] == '0')) return false;
    }
    if (other.ip6) |address| {
        var buf: [42]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buf);
        const ip6: std.Io.net.Ip6Address.Unresolved = .{ .bytes = address, .interface_name = null };
        ip6.format(&writer) catch return false;
        return std.mem.eql(u8, writer.buffered(), other.name[1 .. other.name.len - 1]);
    }
    return true;
}

fn validName(name: []const u8) bool {
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '-') return false;
    const host = if (name[name.len - 1] == '.') name[0 .. name.len - 1] else name;
    if (host.len == 0) return false;
    const dot = std.mem.lastIndexOfScalar(u8, host, '.');
    const last = if (dot) |index| host[index + 1 ..] else host;
    if (last.len == 0) return false;
    for (last) |c| {
        if (!std.ascii.isDigit(c)) return !numericHex(last);
    }
    _ = std.Io.net.Ip4Address.parse(name, 0) catch return false;
    return true;
}

fn numericHex(part: []const u8) bool {
    if (!std.ascii.startsWithIgnoreCase(part, "0x")) return false;
    for (part[2..]) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

test "host allowlist and browser origin are checked independently" {
    const local = Authority.parse("LOCALHOST:7331").?;
    try std.testing.expect(local.isAllowed("127.0.0.1", &.{}, true));
    try std.testing.expect(sameOrigin(local, "http://localhost:7331", .http));
    try std.testing.expect(!sameOrigin(local, "https://localhost:7331", .http));
    try std.testing.expect(!sameOrigin(local, "http://localhost:7331/", .http));
    try std.testing.expect(!sameOrigin(local, "http://localhost:7331", null));
    try std.testing.expect(sameOrigin(local, null, null));
    try std.testing.expect(sameOrigin(Authority.parse("[::1]:7331").?, "http://[::1]:7331", .http));
    try std.testing.expect(!sameOrigin(Authority.parse("localhost:80").?, "http://localhost:80", .http));
    try std.testing.expect(Authority.parse("localhost:65536") == null);

    const network = Authority.parse("Gateway.Example:8443").?;
    try std.testing.expect(network.isAllowed("0.0.0.0", &.{"gateway.example"}, false));
    try std.testing.expect(!network.isAllowed("0.0.0.0", &.{"gateway.example"}, true));
    try std.testing.expect(!network.isAllowed("0.0.0.0", &.{}, false));
    try std.testing.expect(network.isAllowed("gateway.example", &.{}, false));
    try std.testing.expect(sameOrigin(network, "https://gateway.example:8443", .https));
}
