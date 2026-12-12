//! JavaScript's ordinary record enumeration puts array-index names first.
const std = @import("std");
const not_index = std.math.maxInt(u32);

pub fn indices(allocator: std.mem.Allocator, keys: []const []const u8) std.mem.Allocator.Error!?[]const usize {
    var previous: u32 = 0;
    var reorder = false;
    for (keys) |key| {
        const current = propertyIndex(key);
        if (previous > current) {
            reorder = true;
            break;
        }
        previous = current;
    }
    if (!reorder) return null;
    const order = try allocator.alloc(usize, keys.len);
    for (order, 0..) |*entry, index| entry.* = index;
    std.mem.sortUnstable(usize, order, keys, lessThan);
    return order;
}

pub fn propertyIndex(key: []const u8) u32 {
    if (key.len == 0 or key.len > 10 or (key.len != 1 and key[0] == '0')) return not_index;
    var number: u64 = 0;
    for (key) |byte| {
        if (!std.ascii.isDigit(byte)) return not_index;
        number = 10 * number + (byte - '0');
    }
    return @intCast(@min(number, not_index));
}

fn lessThan(keys: []const []const u8, left: usize, right: usize) bool {
    const a = propertyIndex(keys[left]);
    const b = propertyIndex(keys[right]);
    return if (a == b) left < right else a < b;
}
