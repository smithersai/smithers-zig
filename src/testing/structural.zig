//! Structural comparison of native values supplied to test assertions.
const std = @import("std");

pub const maximum_depth = 128;
const Json = std.json.Value;
const Identity = struct { address: usize, kind: enum { array, object } };
const Pair = struct { left: Identity, right: Identity };

pub fn same(left: ?Json, right: ?Json) bool {
    const value = left orelse return right == null;
    var ancestors: [maximum_depth]Pair = undefined;
    return compare(value, right orelse return false, &ancestors, 0);
}

fn compare(left: Json, right: Json, ancestors: *[maximum_depth]Pair, depth: usize) bool {
    if (numeric(left)) {
        const expected = number(left) orelse return false;
        const actual = number(right) orelse return false;
        if (expected == 0 and actual == 0) return @as(u64, @bitCast(expected)) == @as(u64, @bitCast(actual));
        return expected == actual or (std.math.isNan(expected) and std.math.isNan(actual));
    }

    const first = identity(left) orelse return switch (left) {
        .null => right == .null,
        .bool => right == .bool and left.bool == right.bool,
        .string => right == .string and std.mem.eql(u8, left.string, right.string),
        else => false,
    };
    const second = identity(right) orelse return false;
    if (depth == maximum_depth) return std.meta.eql(first, second);
    var left_cycle = false;
    var right_cycle = false;
    for (ancestors[0..depth]) |prior| {
        left_cycle = left_cycle or std.meta.eql(prior.left, first);
        right_cycle = right_cycle or std.meta.eql(prior.right, second);
    }
    if (left_cycle or right_cycle) return left_cycle and right_cycle;
    if (first.kind != second.kind) return false;
    ancestors[depth] = .{ .left = first, .right = second };
    switch (left) {
        .array => |array| {
            if (array.items.len != right.array.items.len) return false;
            for (array.items, right.array.items) |item, other| {
                if (!compare(item, other, ancestors, depth + 1)) return false;
            }
        },
        .object => |object| {
            if (object.count() != right.object.count()) return false;
            var fields = object.iterator();
            while (fields.next()) |field| {
                const other = right.object.get(field.key_ptr.*) orelse return false;
                if (!compare(field.value_ptr.*, other, ancestors, depth + 1)) return false;
            }
        },
        else => return false,
    }
    return true;
}

fn identity(value: Json) ?Identity {
    return switch (value) {
        .array => |array| .{ .address = @intFromPtr(array.items.ptr), .kind = .array },
        .object => |object| .{ .address = @intFromPtr(object.keys().ptr), .kind = .object },
        else => null,
    };
}

fn numeric(value: Json) bool {
    return value == .integer or value == .float or value == .number_string;
}

fn number(value: Json) ?f64 {
    return switch (value) {
        .integer => |integer| @floatFromInt(integer),
        .float => |float| float,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch null,
        else => null,
    };
}

test "structural comparison preserves IEEE number distinctions and normalized JSON numbers" {
    const testing = std.testing;
    try testing.expect(same(.{ .integer = 1 }, .{ .number_string = "1.0" }));
    try testing.expect(same(.{ .float = std.math.nan(f64) }, .{ .float = std.math.nan(f64) }));
    try testing.expect(!same(.{ .float = std.math.nan(f64) }, .{ .float = std.math.inf(f64) }));
    try testing.expect(!same(.{ .float = -0.0 }, .{ .integer = 0 }));
    try testing.expect(!same(null, .null));
}

test "structural comparison handles cyclic fixtures without confusing cycle markers with records" {
    const allocator = std.testing.allocator;
    var first = std.json.Array.init(allocator);
    defer first.deinit();
    try first.append(.null);
    first.items[0] = .{ .array = first };
    var second = std.json.Array.init(allocator);
    defer second.deinit();
    try second.append(.null);
    second.items[0] = .{ .array = second };
    try std.testing.expect(same(.{ .array = first }, .{ .array = second }));

    var record: std.json.ObjectMap = .{};
    defer record.deinit(allocator);
    try record.put(allocator, "_tag", .{ .string = "Circular" });
    second.items[0] = .{ .object = record };
    try std.testing.expect(!same(.{ .array = first }, .{ .array = second }));
}
