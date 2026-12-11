//! Gateway workspace identifiers and web URL contracts.
const std = @import("std");
const crypto = @import("../crypto.zig");
const json = @import("json.zig");

pub fn isGatewayWorkspaceId(value: []const u8) bool {
    _ = crypto.Uuid.parse(value) catch return false;
    for (value) |c| if (c >= 'A' and c <= 'F') return false;
    return !std.mem.eql(u8, value, "00000000-0000-0000-0000-000000000000");
}

pub fn isLocalGatewayWorkspaceId(value: []const u8) bool {
    if (value.len != 16) return false;
    for (value) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub fn isGatewayCardWorkspaceId(value: []const u8, local_gateway: bool) bool {
    return isGatewayWorkspaceId(value) or (local_gateway and isLocalGatewayWorkspaceId(value));
}

/// Accepts an absolute HTTP(S) URI in Zig's URI syntax.
pub fn isHttpUrl(input: []const u8) bool {
    const separator = std.mem.indexOf(u8, input, "://") orelse return false;
    const scheme = input[0..separator];
    if (!std.ascii.eqlIgnoreCase(scheme, "http") and !std.ascii.eqlIgnoreCase(scheme, "https")) return false;
    const uri = std.Uri.parse(input) catch return false;
    return uri.host != null and !uri.host.?.isEmpty();
}

pub fn isRelativeUrlPath(input: []const u8) bool {
    if (input.len == 0 or input[0] != '/' or std.mem.startsWith(u8, input, "//")) return false;
    if ((json.utf16Length(input) orelse return false) > 4096) return false;
    for (input) |c| if (c == '\\' or c < 0x20 or c == 0x7f) return false;
    return true;
}

test "local ids need explicit local cards and hosted UUIDs are canonical" {
    try std.testing.expect(isGatewayWorkspaceId("01234567-89ab-cdef-0123-456789abcdef"));
    try std.testing.expect(!isGatewayWorkspaceId("01234567-89AB-CDEF-0123-456789abcdef"));
    try std.testing.expect(!isGatewayWorkspaceId("00000000-0000-0000-0000-000000000000"));
    try std.testing.expect(isGatewayCardWorkspaceId("0123456789abcdef", true));
    try std.testing.expect(!isGatewayCardWorkspaceId("0123456789abcdef", false));
}

test "web links distinguish web URLs and origin-relative paths" {
    try std.testing.expect(isHttpUrl("HTTPS://example.com/a"));
    try std.testing.expect(!isHttpUrl("file:///tmp/a"));
    try std.testing.expect(!isHttpUrl("https:///a"));
    try std.testing.expect(isRelativeUrlPath("/repos?cursor=2"));
    try std.testing.expect(!isRelativeUrlPath("//example.com"));
    try std.testing.expect(!isRelativeUrlPath("/\\example.com"));
}
