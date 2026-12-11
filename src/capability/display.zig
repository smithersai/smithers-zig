//! Bounded human-readable escaping for permission diagnostics.
const std = @import("std");

pub const max_field_length = 256;
pub const Error = std.Io.Writer.Error || error{InvalidText};
const marker = "…[truncated]";

fn isControl(point: u21) bool {
    return switch (point) {
        0x00...0x1f,
        0x7f...0x9f,
        0xad,
        0x600...0x605,
        0x61c,
        0x6dd,
        0x70f,
        0x890...0x891,
        0x8e2,
        0x180e,
        0x200b...0x200f,
        0x2028...0x202e,
        0x2060...0x2064,
        0x2066...0x206f,
        0xfeff,
        0xfff9...0xfffb,
        0x110bd,
        0x110cd,
        0x13430...0x1343f,
        0x1bca0...0x1bca3,
        0x1d173...0x1d17a,
        0xe0001,
        0xe0020...0xe007f,
        => true,
        else => false,
    };
}

fn chunk(bytes: *[12]u8, utf8: []const u8, point: u21) Error![]const u8 {
    switch (point) {
        '\\' => return "\\\\",
        '\n' => return "\\n",
        '\r' => return "\\r",
        '\t' => return "\\t",
        else => {},
    }
    if (!isControl(point)) return utf8;
    if (point <= 0xffff) return std.fmt.bufPrint(bytes, "\\u{X:0>4}", .{point}) catch error.WriteFailed;
    const adjusted = point - 0x10000;
    return std.fmt.bufPrint(bytes, "\\u{X:0>4}\\u{X:0>4}", .{
        @as(u21, 0xd800) + (adjusted >> 10),
        @as(u21, 0xdc00) + (adjusted & 0x3ff),
    }) catch error.WriteFailed;
}

pub fn field(writer: *std.Io.Writer, value: []const u8) Error!void {
    const view = std.unicode.Utf8View.init(value) catch return error.InvalidText;
    var it = view.iterator();
    var output: [max_field_length * 3]u8 = undefined;
    var safe: usize = 0;
    var bytes: usize = 0;
    var units: usize = 0;
    while (it.nextCodepointSlice()) |slice| {
        const point = std.unicode.utf8Decode(slice) catch return error.InvalidText;
        var buffer: [12]u8 = undefined;
        const text = try chunk(&buffer, slice, point);
        const width = if (text.ptr == slice.ptr) 1 + @as(usize, @intFromBool(point > 0xffff)) else text.len;
        if (units + width > max_field_length) {
            try writer.writeAll(output[0..safe]);
            return writer.writeAll(marker);
        }
        @memcpy(output[bytes..][0..text.len], text);
        bytes += text.len;
        units += width;
        if (units <= max_field_length - (marker.len - 2)) safe = bytes;
    }
    try writer.writeAll(output[0..bytes]);
}

test "field truncation keeps escaped characters whole" {
    var prefix: [243]u8 = undefined;
    @memset(&prefix, 'a');
    const input = prefix ++ "\u{202e}b\u{e0001}".*;
    var buffer: [768]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try field(&writer, &input);
    const expected = prefix ++ marker.*;
    try std.testing.expectEqualStrings(&expected, writer.buffered());
}
