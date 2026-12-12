//! ECMAScript trim and default lowercase for display names and identity keys.
const std = @import("std");
const data = @import("js_case_data.zig");

pub const Error = std.mem.Allocator.Error || error{InvalidText};

/// The allocator owns the normalized bytes. Isolated UTF-16 surrogates are
/// carried through as WTF-8 and do not take part in contextual casing.
pub fn trimLower(allocator: std.mem.Allocator, text: []const u8) Error![]u8 {
    const trimmed = try trim(text);
    var iterator: std.unicode.Wtf8Iterator = .{ .bytes = trimmed, .i = 0 };
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    try output.ensureTotalCapacity(allocator, iterator.bytes.len);
    var after_cased = false;
    while (iterator.nextCodepoint()) |point| {
        if (point == 0x0130) {
            try output.appendSlice(allocator, "i\u{0307}");
        } else {
            const lowered = if (point == 0x03a3 and after_cased and !beforeCased(iterator))
                0x03c2
            else
                lower(point);
            var bytes: [4]u8 = undefined;
            const length = std.unicode.wtf8Encode(lowered, &bytes) catch return error.InvalidText;
            try output.appendSlice(allocator, bytes[0..length]);
        }
        if (!contains(&data.ignorable, point)) after_cased = contains(&data.cased, point);
    }
    return output.toOwnedSlice(allocator);
}

pub fn trim(text: []const u8) error{InvalidText}![]const u8 {
    if (!std.unicode.wtf8ValidateSlice(text)) return error.InvalidText;
    var iterator: std.unicode.Wtf8Iterator = .{ .bytes = text, .i = 0 };
    var start: ?usize = null;
    var end: usize = 0;
    while (true) {
        const offset = iterator.i;
        const point = iterator.nextCodepoint() orelse break;
        if (whitespace(point)) continue;
        if (start == null) start = offset;
        end = iterator.i;
    }
    return text[(start orelse end)..end];
}

fn whitespace(point: u21) bool {
    return switch (point) {
        0x0009...0x000d, 0x0020, 0x00a0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

fn beforeCased(start: std.unicode.Wtf8Iterator) bool {
    var iterator = start;
    while (iterator.nextCodepoint()) |point| {
        if (!contains(&data.ignorable, point)) return contains(&data.cased, point);
    }
    return false;
}

fn lower(point: u21) u21 {
    var lo: usize = 0;
    var hi: usize = data.lower.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const range = data.lower[mid];
        if (point < range[0]) {
            hi = mid;
        } else if (point > range[1]) {
            lo = mid + 1;
        } else {
            if ((point - range[0]) % range[3] != 0) return point;
            return @intCast(@as(i32, point) + range[2]);
        }
    }
    return point;
}

fn contains(ranges: []const data.Span, point: u21) bool {
    var lo: usize = 0;
    var hi: usize = ranges.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const range = ranges[mid];
        if (point < range[0]) {
            hi = mid;
        } else if (point > range[1]) {
            lo = mid + 1;
        } else {
            return true;
        }
    }
    return false;
}

test "normalization handles expansion, contextual final sigma, Unicode spaces and isolated code units" {
    const allocator = std.testing.allocator;
    const cases = .{
        .{ "\u{feff} \u{00a0} MIXED\t", "mixed" },
        .{ "İΣ.Σ ΟΣ́ ΟΣ́Α", "i\u{0307}σ.ς ος́ οσ́α" },
        .{ "X\xed\xa0\x80Σ", "x\xed\xa0\x80σ" },
        .{ "\u{0085}A\u{0085}", "\u{0085}a\u{0085}" },
        .{ "\u{200a}", "" },
    };
    inline for (cases) |case| {
        const output = try trimLower(allocator, case[0]);
        defer allocator.free(output);
        try std.testing.expectEqualStrings(case[1], output);
    }
}
