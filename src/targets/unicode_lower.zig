//! Locale-independent lowercase keys for declaration collision checks.
const std = @import("std");
const data = @import("unicode_lower_data.zig");

/// Input must be valid UTF-8. Includes the ECMAScript dotted I and final sigma rules.
pub fn lower(allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error![]u8 {
    const ascii = for (bytes) |byte| {
        if (!std.ascii.isAscii(byte)) break false;
    } else true;
    if (ascii) {
        const output = try allocator.alloc(u8, bytes.len);
        _ = std.ascii.lowerString(output, bytes);
        return output;
    }
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(allocator);
    var cursor = std.unicode.Utf8View.initUnchecked(bytes).iterator();
    var preceding_letter = false;
    while (cursor.nextCodepoint()) |unit| {
        switch (unit) {
            0x130 => try output.appendSlice(allocator, "i\u{307}"),
            0x3a3 => try append(allocator, &output, if (preceding_letter and !followingCased(cursor)) 0x3c2 else 0x3c3),
            else => try append(allocator, &output, mapping(unit)),
        }
        if (!contains(&data.ignorable, unit)) preceding_letter = contains(&data.cased, unit);
    }
    return output.toOwnedSlice(allocator);
}

fn append(allocator: std.mem.Allocator, output: *std.ArrayList(u8), point: u21) std.mem.Allocator.Error!void {
    var buffer: [4]u8 = undefined;
    const count = std.unicode.utf8Encode(point, &buffer) catch unreachable;
    try output.appendSlice(allocator, buffer[0..count]);
}

fn followingCased(from: std.unicode.Utf8Iterator) bool {
    var cursor = from;
    while (cursor.nextCodepoint()) |unit| {
        if (!contains(&data.ignorable, unit)) return contains(&data.cased, unit);
    }
    return false;
}

fn mapping(point: u21) u21 {
    var start: usize = 0;
    var end: usize = data.mappings.len;
    while (start < end) {
        const mid = start + (end - start) / 2;
        const row = data.mappings[mid];
        if (point < row.first) {
            end = mid;
        } else if (point > row.last) {
            start = mid + 1;
        } else {
            if ((point - row.first) % row.step != 0) return point;
            return @intCast(@as(i32, point) + row.shift);
        }
    }
    return point;
}

fn contains(intervals: []const data.Interval, point: u21) bool {
    var start: usize = 0;
    var end = intervals.len;
    while (start < end) {
        const mid = start + (end - start) / 2;
        const interval = intervals[mid];
        if (point < interval.first) {
            end = mid;
        } else if (point > interval.last) {
            start = mid + 1;
        } else return true;
    }
    return false;
}
