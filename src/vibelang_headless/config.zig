//! Factory configuration and the source's origin and cookie decisions.
const std = @import("std");
const equal = std.mem.eql;

pub const default_factory_url = "https://vibelang.smithers.sh";
pub const Health = struct { ok: bool, agent: Mode };
pub const Mode = enum { mock, live };
pub const Backend = union(Mode) { mock, live: Origin };
pub const Config = struct {
    use_mock: bool = false,
    factory_mode: ?[]const u8 = null,
    factory_url: ?[]const u8 = null,

    pub fn choose(config: Config) error{LiveBackendNotDeployed}!Backend {
        if (config.use_mock or equal(u8, config.factory_mode orelse "", "mock")) return .mock;
        const url = std.mem.trimEnd(u8, config.factory_url orelse default_factory_url, "/");
        return .{ .live = Origin.parse(url) orelse return error.LiveBackendNotDeployed };
    }
};

/// Represents an already canonical HTTP origin. Secret attachment only uses an
/// authority accepted here, without guessing how another URL parser normalizes it.
pub const Origin = struct {
    text: []const u8,

    pub fn parse(text: []const u8) ?Origin {
        const secure = std.mem.startsWith(u8, text, "https://");
        const prefix = if (secure) "https://" else "http://";
        if (!std.mem.startsWith(u8, text, prefix)) return null;
        const authority = text[prefix.len..];
        if (std.mem.findAny(u8, authority, "/?#@%\\") != null) return null;
        for (authority) |byte| if (byte <= 0x20 or byte >= 0x7f or std.ascii.isUpper(byte)) return null;

        const uri = std.Uri.parse(text) catch return null;
        const host = switch (uri.host orelse return null) {
            inline else => |bytes| bytes,
        };
        if (host.len == 0 or !std.mem.startsWith(u8, authority, host) or !canonicalHost(host)) return null;
        if (!secure and !equal(u8, host, "localhost") and !equal(u8, host, "127.0.0.1") and !equal(u8, host, "[::1]")) return null;
        if (uri.port) |port| {
            if (port == @as(u16, if (secure) 443 else 80)) return null;
            const tail = authority[host.len..];
            var buffer: [6]u8 = undefined;
            const canonical = std.fmt.bufPrint(&buffer, ":{d}", .{port}) catch return null;
            if (!equal(u8, tail, canonical)) return null;
        } else if (authority.len != host.len) return null;
        return .{ .text = text };
    }

    /// The supplied URL already names the request that the host will issue.
    pub fn matchesRequest(origin: Origin, url: []const u8) bool {
        return url.len > origin.text.len and
            std.mem.startsWith(u8, url, origin.text) and
            url[origin.text.len] == '/' and
            std.mem.findAny(u8, url, "\x00\r\n\\") == null;
    }

    pub fn acceptsCookie(origin: Origin, cookie: []const u8) bool {
        if (parse(origin.text) == null) return false;
        if (cookieMatches(cookie, "__Host-vibelang-session=")) return true;
        return std.mem.startsWith(u8, origin.text, "http://") and cookieMatches(cookie, "vibelang-session=");
    }
};

fn cookieMatches(cookie: []const u8, prefix: []const u8) bool {
    if (!std.mem.startsWith(u8, cookie, prefix)) return false;
    const value = cookie[prefix.len..];
    if (value.len == 0 or value.len > 4096) return false;
    for (value) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "_.:-", byte) == null) return false;
    }
    return true;
}

fn canonicalHost(host: []const u8) bool {
    if (host[0] == '[') {
        if (host[host.len - 1] != ']') return false;
        const address = std.Io.net.Ip6Address.parse(host[1 .. host.len - 1], 0) catch return false;
        var buffer: [48]u8 = undefined;
        const canonical = std.fmt.bufPrint(&buffer, "{f}", .{address}) catch return false;
        const end = std.mem.findScalar(u8, canonical, ']') orelse return false;
        return equal(u8, host, canonical[0 .. end + 1]);
    }
    const name = if (host[host.len - 1] == '.') host[0 .. host.len - 1] else host;
    if (name.len == 0 or name.len > 253) return false;
    var labels = std.mem.splitScalar(u8, name, '.');
    var last: []const u8 = "";
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        for (label) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
        last = label;
    }
    // WHATWG treats a numeric final label as an IPv4 spelling.
    const numeric = for (last) |byte| {
        if (!std.ascii.isDigit(byte)) break false;
    } else true;
    const hexadecimal = std.mem.startsWith(u8, last, "0x") and for (last[2..]) |byte| {
        if (!std.ascii.isHex(byte)) break false;
    } else true;
    if (numeric or hexadecimal) {
        _ = std.Io.net.Ip4Address.parse(host, 0) catch return false;
    }
    return true;
}

pub fn healthShowsLive(health: Health) bool {
    return health.agent == .live;
}
