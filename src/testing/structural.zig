//! Structural comparison of native values supplied to test assertions.
const std = @import("std");

pub const maximum_depth = 128;
const Json = std.json.Value;
const Identity = struct { address: usize, length: usize, kind: enum { array, object } };
const Pair = struct { left: Identity, right: Identity };

/// Diagnostic projection uses the pinned depth limit and preserves identity
/// of tails deeper than that limit.
pub fn sameBounded(left: ?Json, right: ?Json) bool {
    const value = left orelse return right == null;
    var ancestors: [maximum_depth]Pair = undefined;
    return compare(value, right orelse return false, &ancestors, 0);
}

fn compare(left: Json, right: Json, ancestors: *[maximum_depth]Pair, depth: usize) bool {
    if (compareScalar(left, right)) |equal| return equal;
    const first = identity(left).?;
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

/// Compare complete typed data without recursion or a diagnostic depth limit.
pub fn same(allocator: std.mem.Allocator, left: ?Json, right: ?Json) std.mem.Allocator.Error!bool {
    const first = left orelse return right == null;
    const second = right orelse return false;
    const Frame = struct {
        left: Json,
        right: Json,
        identities: Pair,
        next: usize = 0,
    };
    var frames: std.ArrayList(Frame) = .empty;
    defer frames.deinit(allocator);
    var expected: std.AutoHashMapUnmanaged(Identity, void) = .empty;
    defer expected.deinit(allocator);
    var actual: std.AutoHashMapUnmanaged(Identity, void) = .empty;
    defer actual.deinit(allocator);
    var value = first;
    var other = second;
    while (true) {
        if (compareScalar(value, other)) |equal| {
            if (!equal) return false;
        } else {
            const lhs = identity(value).?;
            const rhs = identity(other) orelse return false;
            const left_cycle = expected.contains(lhs);
            const right_cycle = actual.contains(rhs);
            if (left_cycle != right_cycle) return false;
            if (!left_cycle) {
                if (lhs.kind != rhs.kind or lhs.length != rhs.length) return false;
                if (lhs.length != 0) {
                    try expected.put(allocator, lhs, {});
                    try actual.put(allocator, rhs, {});
                    try frames.append(allocator, .{ .left = value, .right = other, .identities = .{ .left = lhs, .right = rhs } });
                }
            }
        }
        while (frames.items.len != 0) {
            const frame = &frames.items[frames.items.len - 1];
            if (frame.next == frame.identities.left.length) {
                _ = expected.remove(frame.identities.left);
                _ = actual.remove(frame.identities.right);
                _ = frames.pop();
                continue;
            }
            const index = frame.next;
            frame.next += 1;
            switch (frame.left) {
                .array => |array| {
                    value = array.items[index];
                    other = frame.right.array.items[index];
                },
                .object => |object| {
                    value = object.values()[index];
                    other = frame.right.object.get(object.keys()[index]) orelse return false;
                },
                else => unreachable, // Frames are created only for containers.
            }
            break;
        } else return true;
    }
}

fn compareScalar(left: Json, right: Json) ?bool {
    return switch (left) {
        .null => right == .null,
        .bool => right == .bool and left.bool == right.bool,
        .string => right == .string and std.mem.eql(u8, left.string, right.string),
        .array, .object => null,
        .integer, .float, .number_string => numbersEqual(left, right),
    };
}

fn identity(value: Json) ?Identity {
    return switch (value) {
        .array => |array| .{ .address = @intFromPtr(array.items.ptr), .length = array.items.len, .kind = .array },
        .object => |object| .{ .address = @intFromPtr(object.keys().ptr), .length = object.count(), .kind = .object },
        else => null,
    };
}

fn numbersEqual(left: Json, right: Json) bool {
    if (left == .integer) return matchesInteger(left.integer, right);
    if (right == .integer) return matchesInteger(right.integer, left);
    const first = number(left) orelse return false;
    const second = number(right) orelse return false;
    if (first == 0 and second == 0) return @as(u64, @bitCast(first)) == @as(u64, @bitCast(second));
    return first == second or (std.math.isNan(first) and std.math.isNan(second));
}

fn matchesInteger(wanted: i64, value: Json) bool {
    if (value == .integer) return wanted == value.integer;
    const actual = number(value) orelse return false;
    if (wanted == 0 and actual == 0) return !std.math.signbit(actual);
    const limit: f64 = 0x1.0p63;
    if (actual < -limit or actual >= limit or actual != @trunc(actual)) return false;
    return @as(i64, @intFromFloat(actual)) == wanted;
}

fn number(value: Json) ?f64 {
    return switch (value) {
        .float => |float| float,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch null,
        else => null,
    };
}

test "structural comparison preserves IEEE number distinctions and normalized JSON numbers" {
    const testing = std.testing;
    try testing.expect(sameBounded(.{ .integer = 1 }, .{ .number_string = "1.0" }));
    try testing.expect(sameBounded(.{ .float = std.math.nan(f64) }, .{ .float = std.math.nan(f64) }));
    try testing.expect(!sameBounded(.{ .float = std.math.nan(f64) }, .{ .float = std.math.inf(f64) }));
    try testing.expect(!sameBounded(.{ .float = -0.0 }, .{ .integer = 0 }));
    try testing.expect(!sameBounded(.{ .integer = 9_007_199_254_740_993 }, .{ .integer = 9_007_199_254_740_992 }));
    try testing.expect(!sameBounded(.{ .integer = 9_007_199_254_740_993 }, .{ .float = 9_007_199_254_740_992 }));
    try testing.expect(!sameBounded(.{ .integer = std.math.maxInt(i64) }, .{ .float = 0x1.0p63 }));
    try testing.expect(!sameBounded(null, .null));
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
    try std.testing.expect(sameBounded(.{ .array = first }, .{ .array = second }));
    try std.testing.expect(try same(allocator, .{ .array = first }, .{ .array = second }));

    var record: std.json.ObjectMap = .{};
    defer record.deinit(allocator);
    try record.put(allocator, "_tag", .{ .string = "Circular" });
    second.items[0] = .{ .object = record };
    try std.testing.expect(!sameBounded(.{ .array = first }, .{ .array = second }));
    try std.testing.expect(!try same(allocator, .{ .array = first }, .{ .array = second }));
}
