//! UTF-8 JSON string byte accounting under explicit bounds.
const std = @import("std");

pub fn exceedsUtf16(text: []const u8, maximum: usize) bool {
    if (text.len <= maximum) return false;
    if (text.len > maximum *| 3) return true;
    const view = std.unicode.Utf8View.init(text) catch return false;
    var it = view.iterator();
    var units: usize = 0;
    while (it.nextCodepoint()) |cp| {
        units += if (cp > 0xffff) @as(usize, 2) else 1;
        if (units > maximum) return true;
    }
    return false;
}

/// Bytes emitted by RFC 8785 JSON for a string, including quotes and escapes.
pub fn encodedStringBytes(text: []const u8, maximum: usize) ?usize {
    if (text.len > maximum -| 2 or !std.unicode.utf8ValidateSlice(text)) return null;
    return escapedBytes(text, maximum);
}

pub fn escapedBytes(text: []const u8, maximum: usize) ?usize {
    if (maximum < 2) return null;
    var bytes: usize = 2;
    for (text) |byte| {
        const width: usize = switch (byte) {
            '"', '\\', '\n', '\r', '\t', 0x08, 0x0c => 2,
            0x00...0x07, 0x0b, 0x0e...0x1f => 6,
            else => 1,
        };
        if (width > maximum - bytes) return null;
        bytes += width;
    }
    return bytes;
}
