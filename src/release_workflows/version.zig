//! The release input only accepts SemVer without a prefix or build metadata.
const std = @import("std");

pub const Version = struct {
    core: [3][]const u8,
    prerelease: ?[]const u8,

    pub fn parse(value: []const u8) error{InvalidVersion}!Version {
        if (value.len == 0 or value.len > 128) return error.InvalidVersion;
        const split = std.mem.findScalar(u8, value, '-') orelse value.len;
        var core = std.mem.splitScalar(u8, value[0..split], '.');
        var parts: [3][]const u8 = undefined;
        for (&parts) |*part| {
            part.* = core.next() orelse return error.InvalidVersion;
            if (part.len == 0 or !decimal(part.*) or hasLeadingZero(part.*)) return error.InvalidVersion;
        }
        if (core.next() != null) return error.InvalidVersion;
        if (split == value.len) return .{ .core = parts, .prerelease = null };
        const suffix = value[split + 1 ..];
        var ids = std.mem.splitScalar(u8, suffix, '.');
        while (ids.next()) |id| {
            if (id.len == 0 or (decimal(id) and hasLeadingZero(id))) return error.InvalidVersion;
            for (id) |byte| {
                if (!std.ascii.isAlphanumeric(byte) and byte != '-') return error.InvalidVersion;
            }
        }
        return .{ .core = parts, .prerelease = suffix };
    }

    /// Registry tags can point to any SemVer, including build metadata.
    pub fn parseRegistry(value: []const u8) error{InvalidVersion}!Version {
        if (value.len > 256) return error.InvalidVersion;
        const plus = std.mem.findScalar(u8, value, '+') orelse return parse(value);
        var ids = std.mem.splitScalar(u8, value[plus + 1 ..], '.');
        while (ids.next()) |id| {
            if (id.len == 0) return error.InvalidVersion;
            for (id) |byte| {
                if (!std.ascii.isAlphanumeric(byte) and byte != '-') return error.InvalidVersion;
            }
        }
        return parse(value[0..plus]);
    }

    pub fn order(left: Version, right: Version) std.math.Order {
        for (left.core, right.core) |a, b| {
            const result = compareDecimal(a, b);
            if (result != .eq) return result;
        }
        const a = left.prerelease orelse return if (right.prerelease == null) .eq else .gt;
        const b = right.prerelease orelse return .lt;
        var first = std.mem.splitScalar(u8, a, '.');
        var second = std.mem.splitScalar(u8, b, '.');
        while (first.next()) |x| {
            const y = second.next() orelse return .gt;
            const x_num = decimal(x);
            const y_num = decimal(y);
            const result = if (x_num and y_num) compareDecimal(x, y) else if (x_num != y_num)
                if (x_num) std.math.Order.lt else .gt
            else
                std.mem.order(u8, x, y);
            if (result != .eq) return result;
        }
        return if (second.next() == null) .eq else .lt;
    }
};

fn decimal(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn hasLeadingZero(value: []const u8) bool {
    return value.len > 1 and value[0] == '0';
}

fn compareDecimal(left: []const u8, right: []const u8) std.math.Order {
    if (left.len != right.len) return std.math.order(left.len, right.len);
    return std.mem.order(u8, left, right);
}
