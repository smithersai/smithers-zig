//! Collector URL admission before credentials or records can leave the host.
const std = @import("std");
const common = @import("common.zig");

pub const maximum_length = 2_048;
pub const InvalidExporterEndpoint = error{InvalidExporterEndpoint};
pub const error_tag = "@smthrs/observability/InvalidExporterEndpoint";
pub const code = "invalid_exporter_endpoint";

pub const Endpoint = struct {
    base_url: []const u8,
    secure: bool,
    loopback: bool,

    /// Uses the caller's endpoint bytes. No part of an invalid URL is returned.
    pub fn decode(text: []const u8) InvalidExporterEndpoint!Endpoint {
        if (!common.validText(text, maximum_length)) return error.InvalidExporterEndpoint;
        for (text) |byte| {
            if (byte <= 0x20 or byte == 0x7f or byte == '?' or byte == '#' or byte == '\\') {
                return error.InvalidExporterEndpoint;
            }
        }
        const scheme_end = std.mem.find(u8, text, "://") orelse return error.InvalidExporterEndpoint;
        const scheme = text[0..scheme_end];
        const secure = std.ascii.eqlIgnoreCase(scheme, "https");
        if (!secure and !std.ascii.eqlIgnoreCase(scheme, "http")) return error.InvalidExporterEndpoint;
        const authority = text[scheme_end + 3 ..];
        if (authority.len == 0 or authority[0] == '/') return error.InvalidExporterEndpoint;
        const parsed = std.Uri.parse(text) catch return error.InvalidExporterEndpoint;
        if (parsed.user != null or parsed.password != null) return error.InvalidExporterEndpoint;
        const component = parsed.host orelse return error.InvalidExporterEndpoint;
        const hostname = switch (component) {
            .raw, .percent_encoded => |host| host,
        };
        if (!validHost(hostname)) return error.InvalidExporterEndpoint;
        return .{
            .base_url = std.mem.trimEnd(u8, text, "/"),
            .secure = secure,
            .loopback = isLoopback(hostname),
        };
    }

    pub fn signalUrl(endpoint: Endpoint, allocator: std.mem.Allocator, signal: common.Signal) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/v1/{s}", .{ endpoint.base_url, @tagName(signal) });
    }
};

fn validHost(host: []const u8) bool {
    if (host.len == 0) return false;
    if (host[0] == '[') {
        if (host.len < 3 or host[host.len - 1] != ']') return false;
        _ = std.Io.net.Ip6Address.parse(host[1 .. host.len - 1], 0) catch return false;
        return true;
    }
    for (host) |byte| {
        if (byte < 0x80 and !std.ascii.isAlphanumeric(byte) and byte != '.' and byte != '-' and byte != '_') {
            return false;
        }
    }
    return true;
}

fn isLoopback(host: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "[::1]")) return true;
    const address = std.Io.net.Ip4Address.parse(host, 0) catch return false;
    return address.bytes[0] == 127;
}

test "advertised OTLP signal URLs retain configured base path" {
    const allocator = std.testing.allocator;
    const endpoint = try Endpoint.decode("http://127.20.0.8:4318/base///");
    try std.testing.expect(endpoint.loopback);
    const url = try endpoint.signalUrl(allocator, .metrics);
    defer allocator.free(url);
    try std.testing.expectEqualStrings("http://127.20.0.8:4318/base/v1/metrics", url);
    for ([_][]const u8{ "https:///host", "https://host/a?", "https://host/a\n", "http://host\\bad" }) |value| {
        try std.testing.expectError(error.InvalidExporterEndpoint, Endpoint.decode(value));
    }
}
