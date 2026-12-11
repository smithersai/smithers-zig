//! Visible, NFC-normalized names and remote description filtering.
const std = @import("std");
const data = @import("client_unicode_data.zig");

pub fn validName(name: []const u8, limit: usize) bool {
    if (name.len == 0 or name.len > limit or name[0] == ' ' or name[name.len - 1] == ' ') return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or std.mem.find(u8, name, "  ") != null) return false;
    const view = std.unicode.Utf8View.init(name) catch return false;
    var cursor = view.iterator();
    const first = cursor.nextCodepoint() orelse return false;
    if (contains(&data.marks, first) or invalidPoint(first)) return false;
    var starter = first;
    var previous = combiningRank(first);
    while (cursor.nextCodepoint()) |point| {
        if (invalidPoint(point)) return false;
        const rank = combiningRank(point);
        if (rank != 0 and previous > rank) return false;
        if ((previous == 0 or previous < rank) and composes(starter, point)) return false;
        if (rank == 0) starter = point;
        previous = rank;
    }
    return true;
}

pub fn visible(arena: std.mem.Allocator, prose: []const u8) std.mem.Allocator.Error![]const u8 {
    var result: std.ArrayList(u8) = .empty;
    const view = std.unicode.Utf8View.init(prose) catch return "";
    var cursor = view.iterator();
    while (cursor.nextCodepointSlice()) |bytes| {
        const point = std.unicode.utf8Decode(bytes) catch continue;
        if (!contains(&data.invisible_prose, point)) try result.appendSlice(arena, bytes);
    }
    return result.items;
}

fn invalidPoint(point: u21) bool {
    return contains(&data.forbidden_name, point) or contains(&data.non_nfc, point);
}

fn composes(starter: u21, following: u21) bool {
    // Hangul L + V and LV + T compose algorithmically.
    if (starter >= 0x1100 and starter < 0x1113 and following >= 0x1161 and following < 0x1176) return true;
    if (starter >= 0xac00 and starter < 0xd7a4 and (starter - 0xac00) % 28 == 0 and following > 0x11a7 and following <= 0x11c2) return true;
    const key: u42 = (@as(u42, starter) << 21) | following;
    return std.sort.binarySearch(u42, &data.compositions, key, compare) != null;
}

fn compare(a: u42, b: u42) std.math.Order {
    return std.math.order(a, b);
}

fn combiningRank(point: u21) u8 {
    var low: usize = 0;
    var high: usize = data.combining.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        const interval = data.combining[mid];
        if (point < interval.first) {
            high = mid;
        } else if (point > interval.last) {
            low = mid + 1;
        } else return interval.rank;
    }
    return 0;
}

fn contains(ranges: []const data.Range, point: u21) bool {
    var low: usize = 0;
    var high: usize = ranges.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        const interval = ranges[mid];
        if (point < interval.first) {
            high = mid;
        } else if (point > interval.last) {
            low = mid + 1;
        } else return true;
    }
    return false;
}
