//! WHATWG UTF-8 replacement and streaming tail handling.
const std = @import("std");

pub fn replaceInvalidText(allocator: std.mem.Allocator, output: *std.ArrayList(u8), input: []const u8) std.mem.Allocator.Error![]const u8 {
    if (std.unicode.utf8ValidateSlice(input)) return input;
    output.clearRetainingCapacity();
    var rest = input;
    while (rest.len != 0) {
        const lead = rest[0];
        const width = sequenceWidth(lead) orelse {
            try output.appendSlice(allocator, "\xef\xbf\xbd");
            rest = rest[1..];
            continue;
        };
        var count: usize = 1;
        while (count < width and count < rest.len and validContinuation(lead, rest[count], count)) count += 1;
        const text = if (count == width) rest[0..count] else "\xef\xbf\xbd";
        try output.appendSlice(allocator, text);
        rest = rest[count..];
    }
    return output.items;
}

fn sequenceWidth(lead: u8) ?usize {
    return switch (lead) {
        0x00...0x7f => 1,
        0xc2...0xdf => 2,
        0xe0...0xef => 3,
        0xf0...0xf4 => 4,
        else => null,
    };
}

fn validContinuation(lead: u8, next: u8, at: usize) bool {
    if (next < 0x80 or next > 0xbf) return false;
    if (at != 1) return true;
    return switch (lead) {
        0xe0 => next >= 0xa0,
        0xed => next <= 0x9f,
        0xf0 => next >= 0x90,
        0xf4 => next <= 0x8f,
        else => true,
    };
}

pub fn stripBom(text: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, text, "\xef\xbb\xbf")) text[3..] else text;
}

/// A streaming UTF-8 decoder does not flush an unfinished code point when
/// the caller cuts the input at a byte cap.
pub fn stripIncompleteUtf8Tail(text: []const u8) []const u8 {
    var cursor = text.len;
    while (cursor != 0 and text.len - cursor < 4) {
        cursor -= 1;
        const first = text[cursor];
        if (first >= 0x80 and first <= 0xbf) continue;
        const width = sequenceWidth(first) orelse return text;
        const tail = text[cursor..];
        if (tail.len >= width) return text;
        for (tail[1..], 1..) |byte, i| if (!validContinuation(first, byte, i)) return text;
        return text[0..cursor];
    }
    return text;
}

pub fn trimWhitespace(text: []const u8) []const u8 {
    const view = std.unicode.Utf8View.init(text) catch return text;
    var iter = view.iterator();
    var first: ?usize = null;
    var end: usize = 0;
    while (iter.nextCodepointSlice()) |part| {
        if (isWhitespace(std.unicode.utf8Decode(part) catch return text)) continue;
        if (first == null) first = iter.i - part.len;
        end = iter.i;
    }
    return text[first orelse end .. end];
}

pub fn isWhitespace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}
