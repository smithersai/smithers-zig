//! Keep human-readable CLI records on one line and neutralize terminal controls.
const std = @import("std");

const Form = enum { raw, backslash, byte_escape, unit_escape, replacement };
const Token = struct {
    bytes: []const u8,
    point: u21,
    form: Form,
};

const Tokens = struct {
    cursor: std.unicode.Wtf8Iterator,
    valid: bool,

    fn init(text: []const u8) Tokens {
        return .{ .cursor = .{ .bytes = text, .i = 0 }, .valid = std.unicode.wtf8ValidateSlice(text) };
    }

    fn next(tokens: *Tokens) ?Token {
        const start = tokens.cursor.i;
        const input = tokens.cursor.bytes;
        if (start == input.len) return null;
        if (!tokens.valid) {
            tokens.cursor.i += 1;
            const byte = input[start];
            const bytes = input[start..tokens.cursor.i];
            return .{ .bytes = bytes, .point = byte, .form = if (byte >= 128) .byte_escape else classify(byte) };
        }
        const point = tokens.cursor.nextCodepoint() orelse return null;
        return .{ .bytes = input[start..tokens.cursor.i], .point = point, .form = classify(point) };
    }
};

fn classify(point: u21) Form {
    return switch (point) {
        '\\' => .backslash,
        0...31, 127...159 => .byte_escape,
        0x061c, 0x200e...0x200f, 0x2028...0x202e, 0x2066...0x2069 => .unit_escape,
        0xd800...0xdfff => .replacement,
        else => .raw,
    };
}

pub fn oneLine(output: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    var tokens: Tokens = .init(text);
    while (tokens.next()) |token| switch (token.form) {
        .raw => try output.writeAll(token.bytes),
        .backslash => try output.writeAll("\\\\"),
        .byte_escape => try output.print("\\x{x:0>2}", .{token.point}),
        .unit_escape => try output.print("\\u{x:0>4}", .{token.point}),
        .replacement => try output.writeAll("\xef\xbf\xbd"),
    };
}

/// Counts UTF-16 units in the rendered text, including any escape sequences.
pub fn width(text: []const u8) usize {
    var tokens: Tokens = .init(text);
    var total: usize = 0;
    while (tokens.next()) |token| total += switch (token.form) {
        .raw => if (token.point > 0xffff) @as(usize, 2) else 1,
        .backslash => 2,
        .byte_escape => 4,
        .unit_escape => 6,
        .replacement => 1,
    };
    return total;
}
