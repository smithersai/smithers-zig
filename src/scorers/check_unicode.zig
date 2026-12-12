//! ECMAScript Unicode matching classes and simple case folding.
const std = @import("std");
const data = @import("check_unicode_data.zig");
const prior = @import("../unicode_nfc.zig");

pub fn isLetterOrNumber(point: u21) bool {
    if (contains(&data.letter_additions, point)) return true;
    return prior.isLetterOrNumber(point) and !contains(&data.letter_removals, point);
}

pub fn isLeading(point: u21) bool {
    return contains(&data.leading, point);
}

pub fn fold(point: u21) u21 {
    const entry = std.sort.binarySearch(data.Delta, &data.folds, point, compareDelta) orelse return point;
    const run = data.folds[entry];
    if ((point - run.first) % run.step != 0) return point;
    return @intCast(@as(i32, point) + run.shift);
}

fn contains(ranges: []const data.Range, point: u21) bool {
    return std.sort.binarySearch(data.Range, ranges, point, compareRange) != null;
}

fn compareRange(point: u21, range: data.Range) std.math.Order {
    if (point < range.first) return .lt;
    if (point > range.last) return .gt;
    return .eq;
}

fn compareDelta(point: u21, delta: data.Delta) std.math.Order {
    if (point < delta.first) return .lt;
    if (point > delta.last) return .gt;
    return .eq;
}
