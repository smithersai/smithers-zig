//! Normalization and bounded edit distance for review finding text.
const std = @import("std");
const unicode = @import("unicode_data.zig");
const nfc = @import("../unicode_nfc.zig");
const lower = @import("../targets/unicode_lower.zig");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;

pub fn trim(input: []const u8) []const u8 {
    const view = std.unicode.Utf8View.init(input) catch return input;
    var cursor = view.iterator();
    var first: ?usize = null;
    var last: usize = 0;
    while (cursor.i < input.len) {
        const offset = cursor.i;
        const point = cursor.nextCodepoint() orelse break;
        if (space(point)) continue;
        if (first == null) first = offset;
        last = cursor.i;
    }
    return if (first) |start| input[start..last] else input[0..0];
}

fn space(point: u21) bool {
    return switch (point) {
        0x9...0xd, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

pub fn key(allocator: Allocator, content: []const u8) Error![]u21 {
    const view = std.unicode.Utf8View.init(content) catch return error.InvalidSchema;
    var expansion: std.ArrayList(u8) = .empty;
    defer expansion.deinit(allocator);
    var cursor = view.iterator();
    while (cursor.nextCodepoint()) |point| {
        if (std.sort.binarySearch(unicode.Mapping, &unicode.compatibility, point, compare)) |index| {
            const row = unicode.compatibility[index];
            const start: usize = row.offset;
            for (unicode.parts[start .. start + row.len]) |part| try appendPoint(allocator, &expansion, part);
        } else try appendPoint(allocator, &expansion, point);
    }
    const composed = nfc.normalizeWithClasses(allocator, expansion.items, combiningClass) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidText => return error.InvalidSchema,
    };
    defer allocator.free(composed);
    const folded = try lower.lower(allocator, composed);
    defer allocator.free(folded);
    var meaningful: std.ArrayList(u21) = .empty;
    defer meaningful.deinit(allocator);
    var characters = std.unicode.Utf8View.initUnchecked(folded).iterator();
    while (characters.nextCodepoint()) |point| {
        if (std.sort.binarySearch(unicode.Interval, &unicode.meaningful, point, intersects) != null)
            try meaningful.append(allocator, point);
    }
    return meaningful.toOwnedSlice(allocator);
}

fn appendPoint(allocator: Allocator, output: *std.ArrayList(u8), point: u21) Error!void {
    var bytes: [4]u8 = undefined;
    const len = std.unicode.utf8Encode(point, &bytes) catch return error.InvalidSchema;
    try output.appendSlice(allocator, bytes[0..len]);
}

/// The shared normalizer is pinned to Unicode 16. Review text follows Unicode 17.
fn combiningClass(point: u21) u8 {
    const index = std.sort.binarySearch(unicode.Class, &unicode.added_classes, point, within) orelse
        return nfc.combiningClass(point);
    return unicode.added_classes[index].value;
}

fn within(point: u21, class: unicode.Class) std.math.Order {
    return intersects(point, .{ .first = class.first, .last = class.last });
}

fn compare(point: u21, mapping: unicode.Mapping) std.math.Order {
    return std.math.order(point, mapping.point);
}

fn intersects(point: u21, interval: unicode.Interval) std.math.Order {
    if (point < interval.first) return .lt;
    if (point > interval.last) return .gt;
    return .eq;
}

/// Compare only the diagonal edit band that can still satisfy 90% similarity.
pub fn near(allocator: Allocator, budget: *usize, a: []const u21, b: []const u21) Error!bool {
    if (std.mem.eql(u21, a, b)) return true;
    const longer = if (a.len >= b.len) a else b;
    const shorter = if (a.len >= b.len) b else a;
    const bound = longer.len / 10;
    if (longer.len - shorter.len > bound) return false;
    const overflow = bound + 1;
    const previous = try allocator.alloc(usize, shorter.len + 1);
    defer allocator.free(previous);
    for (previous, 0..) |*cell, index| cell.* = @min(index, overflow);
    var prior_start: usize = 0;
    var prior_end: usize = @min(shorter.len, bound);
    for (longer, 1..) |point, row| {
        const start = row -| bound;
        const end = @min(shorter.len, row + bound);
        const cells = end - start + 1;
        if (cells > budget.*) return error.ReviewLimit;
        budget.* -= cells;
        var diagonal = if (start > prior_start and start - 1 <= prior_end) previous[start - 1] else overflow;
        var left = overflow;
        var minimum = overflow;
        for (start..end + 1) |column| {
            const above = if (column >= prior_start and column <= prior_end) previous[column] else overflow;
            const replacement = if (column == 0)
                row
            else
                @min(left + 1, above + 1, diagonal + @intFromBool(shorter[column - 1] != point));
            const distance = @min(replacement, overflow);
            previous[column] = distance;
            diagonal = above;
            left = distance;
            minimum = @min(minimum, distance);
        }
        if (minimum > bound) return false;
        prior_start = start;
        prior_end = end;
    }
    return previous[shorter.len] <= bound;
}

test "bounded edit distance agrees with a full matrix near the cutoff" {
    const allocator = std.testing.allocator;
    var generator: std.Random.DefaultPrng = .init(8712);
    const random = generator.random();
    var left: [32]u21 = undefined;
    var right: [32]u21 = undefined;
    var matrix: [33][33]usize = undefined;
    for (0..400) |_| {
        const count = random.intRangeAtMost(usize, 1, left.len);
        const other = random.intRangeAtMost(usize, count -| 4, @min(count + 4, right.len));
        for (left[0..count]) |*point| point.* = random.intRangeAtMost(u21, 'a', 'f');
        @memcpy(right[0..@min(count, other)], left[0..@min(count, other)]);
        for (right[@min(count, other)..other]) |*point| point.* = random.intRangeAtMost(u21, 'a', 'f');
        if (other > 0) {
            for (0..random.intRangeAtMost(usize, 0, 5)) |_| {
                right[random.uintLessThan(usize, other)] = random.intRangeAtMost(u21, 'a', 'f');
            }
        }
        for (0..count + 1) |row| matrix[row][0] = row;
        for (0..other + 1) |column| matrix[0][column] = column;
        for (1..count + 1) |row| {
            for (1..other + 1) |column| {
                matrix[row][column] = @min(
                    matrix[row - 1][column] + 1,
                    matrix[row][column - 1] + 1,
                    matrix[row - 1][column - 1] + @intFromBool(left[row - 1] != right[column - 1]),
                );
            }
        }
        const expected = matrix[count][other] <= @max(count, other) / 10;
        var budget: usize = 1000;
        try std.testing.expectEqual(expected, try near(allocator, &budget, left[0..count], right[0..other]));
    }
}
