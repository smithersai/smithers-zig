//! UTF-8 storage with ECMAScript whitespace and UTF-16 length semantics.
const std = @import("std");

pub fn whitespace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, ' ', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

pub fn trim(text: []const u8) ?[]const u8 {
    var iter = (std.unicode.Utf8View.init(text) catch return null).iterator();
    var first: ?usize = null;
    var last: usize = 0;
    while (true) {
        const before = iter.i;
        const point = iter.nextCodepoint() orelse break;
        if (whitespace(point)) continue;
        if (first == null) first = before;
        last = iter.i;
    }
    return text[first orelse last .. last];
}

pub fn utf16Len(text: []const u8) ?usize {
    var iter = (std.unicode.Utf8View.init(text) catch return null).iterator();
    var len: usize = 0;
    while (iter.nextCodepoint()) |point| len += if (point > 0xffff) @as(usize, 2) else 1;
    return len;
}

pub const Tokens = struct {
    iter: std.unicode.Utf8Iterator,

    pub fn init(text: []const u8) ?Tokens {
        return .{ .iter = (std.unicode.Utf8View.init(text) catch return null).iterator() };
    }

    pub fn next(tokens: *Tokens) ?[]const u8 {
        var begin: ?usize = null;
        while (true) {
            const offset = tokens.iter.i;
            const point = tokens.iter.nextCodepoint() orelse {
                if (begin) |start| return tokens.iter.bytes[start..];
                return null;
            };
            if (whitespace(point)) {
                if (begin) |start| return tokens.iter.bytes[start..offset];
            } else if (begin == null) begin = offset;
        }
    }
};
