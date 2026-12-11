//! JavaScript's UTF-16 ordering and well-formed JSON string escaping.
const std = @import("std");

pub const Kind = enum { utf8, surrogate, invalid };

/// Legacy callers can represent an isolated UTF-16 surrogate as WTF-8.
/// Paired surrogates must already be combined as one UTF-8 scalar.
pub fn kind(text: []const u8) Kind {
    if (std.unicode.utf8ValidateSlice(text)) return .utf8;
    if (!std.unicode.wtf8ValidateSlice(text)) return .invalid;
    var iterator: std.unicode.Wtf8Iterator = .{ .bytes = text, .i = 0 };
    var high = false;
    while (iterator.nextCodepoint()) |point| {
        if (high and point >= 0xdc00 and point <= 0xdfff) return .invalid;
        high = point >= 0xd800 and point <= 0xdbff;
    }
    return .surrogate;
}

const CodeUnits = struct {
    iterator: std.unicode.Wtf8Iterator,
    trailing: ?u16 = null,

    fn next(units: *CodeUnits) ?u16 {
        if (units.trailing) |unit| {
            units.trailing = null;
            return unit;
        }
        const point = units.iterator.nextCodepoint() orelse return null;
        if (point <= 0xffff) return @intCast(point);
        const pair = point - 0x10000;
        units.trailing = @intCast(0xdc00 + (pair & 0x3ff));
        return @intCast(0xd800 + (pair >> 10));
    }
};

/// The inputs must be well-formed UTF-8 or validated WTF-8.
pub fn lessThan(first: []const u8, second: []const u8) bool {
    var left: CodeUnits = .{ .iterator = .{ .bytes = first, .i = 0 } };
    var right: CodeUnits = .{ .iterator = .{ .bytes = second, .i = 0 } };
    while (left.next()) |l| {
        const r = right.next() orelse return false;
        if (l != r) return l < r;
    }
    return right.next() != null;
}

/// The input must have been classified by kind. Malformed byte sequences are
/// represented by a fixed replacement token in diagnostics.
pub fn writeString(writer: *std.Io.Writer, text: []const u8, encoding: Kind) std.Io.Writer.Error!void {
    switch (encoding) {
        .utf8 => return std.json.Stringify.encodeJsonString(text, .{}, writer),
        .invalid => return writer.writeAll("\"\\ufffd\""),
        .surrogate => {},
    }
    try writer.writeByte('"');
    var iterator: std.unicode.Wtf8Iterator = .{ .bytes = text, .i = 0 };
    var run: usize = 0;
    while (true) {
        const offset = iterator.i;
        const point = iterator.nextCodepoint() orelse break;
        if (point < 0xd800 or point > 0xdfff) continue;
        try std.json.Stringify.encodeJsonStringChars(text[run..offset], .{}, writer);
        try writer.writeAll("\\u");
        try writer.printInt(point, 16, .lower, .{ .width = 4, .fill = '0' });
        run = iterator.i;
    }
    try std.json.Stringify.encodeJsonStringChars(text[run..], .{}, writer);
    try writer.writeByte('"');
}
