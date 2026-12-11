// SPDX-License-Identifier: Apache-2.0
//! Internal path representation from Jujutsu core/src/repo_path.rs at 1d7ce38.
const std = @import("std");

/// UTF-8 is stored verbatim. A byte that cannot form part of UTF-8 is stored
/// as NUL and two uppercase hex digits. Reject escapes that hide valid UTF-8.
pub fn isCanonicalComponent(value: []const u8) bool {
    if (value.len == 0 or std.mem.findScalar(u8, value, '/') != null) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;

    var next: usize = 0;
    while (std.mem.findScalarPos(u8, value, next, 0)) |start| {
        const first = escapedByte(value[start..]) orelse return false;
        next = start + 3;
        const len = std.unicode.utf8ByteSequenceLength(first) catch continue;
        if (len == 1) return false;
        var decoded: [4]u8 = undefined;
        decoded[0] = first;
        var count: usize = 1;
        while (count < len) : (count += 1) {
            const offset = start + count * 3;
            if (offset >= value.len) break;
            decoded[count] = escapedByte(value[offset..]) orelse break;
        }
        if (count == len and std.unicode.utf8ValidateSlice(decoded[0..len])) return false;
    }
    return true;
}

/// Internal `RepoPath` ordering is bytewise with '/' below all other bytes.
pub fn order(lhs: []const u8, rhs: []const u8) std.math.Order {
    const common = @min(lhs.len, rhs.len);
    for (lhs[0..common], rhs[0..common]) |left, right| {
        if (left == right) continue;
        if (left == '/') return .lt;
        if (right == '/') return .gt;
        return std.math.order(left, right);
    }
    return std.math.order(lhs.len, rhs.len);
}

fn escapedByte(value: []const u8) ?u8 {
    if (value.len < 3 or value[0] != 0) return null;
    const high = hexDigit(value[1]) orelse return null;
    const low = hexDigit(value[2]) orelse return null;
    const byte = high * 16 + low;
    return if (byte >= 128) byte else null;
}

fn hexDigit(byte: u8) ?u8 {
    return switch (byte) {
        '0'...'9' => byte - '0',
        'A'...'F' => byte - 'A' + 10,
        else => null,
    };
}

test "Jujutsu preserves only canonical non-UTF-8 component escapes" {
    try std.testing.expect(isCanonicalComponent(" café "));
    try std.testing.expect(isCanonicalComponent("name\x00FF"));
    try std.testing.expect(isCanonicalComponent("\x00C3\x00FF\x00A9"));
    try std.testing.expect(isCanonicalComponent("\x00ED\x00A0\x0080"));
    try std.testing.expect(!isCanonicalComponent("\x00C3\x00A9"));
    try std.testing.expect(!isCanonicalComponent("\x00F0\x009F\x0099\x0082"));
    try std.testing.expect(!isCanonicalComponent("\x00ff"));
    try std.testing.expect(!isCanonicalComponent("\x002F"));
    try std.testing.expect(!isCanonicalComponent("\x00F"));
    try std.testing.expect(!isCanonicalComponent("\xff"));
    try std.testing.expect(!isCanonicalComponent("slash/name"));
    try std.testing.expectEqual(.lt, order("dir/file", "dir\x00FF"));
    try std.testing.expectEqual(.lt, order("dir/file", "dir-other"));
}
