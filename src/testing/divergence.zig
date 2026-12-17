//! Reports the first difference between two supplied journal traces.
const std = @import("std");
const journal = @import("journal_assertions.zig");
const structural = @import("structural.zig");

pub const FixtureDivergenceError = struct {
    index: u64,
    field: union(enum) {
        entry: Pair(?journal.Entry),
        index: Pair(u64),
        step_key: Pair([]const u8),
        kind: Pair([]const u8),
        outcome: Pair(journal.TerminalStatus),
        value: Pair(?std.json.Value),
    },
};

fn Pair(comptime T: type) type {
    return struct { expected: T, actual: T };
}

/// Compares entries in their supplied order. The first field mismatch uses
/// the recorded index on the expected side when that entry exists.
pub fn firstDivergence(expected: []const journal.Entry, actual: []const journal.Entry) ?FixtureDivergenceError {
    const paired = @min(expected.len, actual.len);
    for (expected[0..paired], actual[0..paired]) |left, right| {
        const field: @FieldType(FixtureDivergenceError, "field") = if (left.index != right.index)
            .{ .index = .{ .expected = left.index, .actual = right.index } }
        else if (!std.mem.eql(u8, left.step_key, right.step_key))
            .{ .step_key = .{ .expected = left.step_key, .actual = right.step_key } }
        else if (!std.mem.eql(u8, left.kind, right.kind))
            .{ .kind = .{ .expected = left.kind, .actual = right.kind } }
        else if (left.outcome != right.outcome)
            .{ .outcome = .{ .expected = left.outcome, .actual = right.outcome } }
        else if (!structural.sameBounded(left.value, right.value))
            .{ .value = .{ .expected = left.value, .actual = right.value } }
        else
            continue;
        return .{ .index = left.index, .field = field };
    }
    if (paired < expected.len) return .{ .index = expected[paired].index, .field = .{ .entry = .{ .expected = expected[paired], .actual = null } } };
    if (paired < actual.len) return .{ .index = actual[paired].index, .field = .{ .entry = .{ .expected = null, .actual = actual[paired] } } };
    return null;
}

pub fn assertNoDivergence(expected: []const journal.Entry, actual: []const journal.Entry, detail: ?*?FixtureDivergenceError) error{FixtureDivergence}!void {
    const difference = firstDivergence(expected, actual);
    if (detail) |out| out.* = difference;
    if (difference != null) return error.FixtureDivergence;
}

test "journal divergence preserves ordered positions and first field precedence" {
    const testing = std.testing;
    const first: journal.Entry = .{ .index = 10, .step_key = "fetch", .kind = "effect", .outcome = .aborted };
    var second = first;
    second.kind = "step";
    second.outcome = .completed;
    var detail: ?FixtureDivergenceError = null;
    try testing.expectError(error.FixtureDivergence, assertNoDivergence(&.{first}, &.{second}, &detail));
    try testing.expectEqual(10, detail.?.index);
    try testing.expectEqualStrings("effect", detail.?.field.kind.expected);
    second.index = 12;
    try testing.expectEqual(12, firstDivergence(&.{first}, &.{second}).?.field.index.actual);
    const missing = firstDivergence(&.{ first, second }, &.{first}).?;
    try testing.expectEqual(12, missing.index);
    try testing.expectEqual(null, missing.field.entry.actual);
    const extra = firstDivergence(&.{first}, &.{ first, second }).?;
    try testing.expectEqual(12, extra.index);
    try testing.expectEqual(null, extra.field.entry.expected);
    try assertNoDivergence(&.{first}, &.{first}, &detail);
    try testing.expectEqual(null, detail);
}

test "journal divergence ignores object field order and preserves absence" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var left: std.json.ObjectMap = .{};
    defer left.deinit(allocator);
    try left.put(allocator, "a", .{ .integer = 1 });
    try left.put(allocator, "b", .{ .bool = true });
    var right: std.json.ObjectMap = .{};
    defer right.deinit(allocator);
    try right.put(allocator, "b", .{ .bool = true });
    try right.put(allocator, "a", .{ .float = 1 });
    const first: journal.Entry = .{ .index = 1, .step_key = "check", .kind = "step", .outcome = .completed, .value = .{ .object = left } };
    var second = first;
    second.value = .{ .object = right };
    try assertNoDivergence(&.{first}, &.{second}, null);
    second.value = null;
    const mismatch = firstDivergence(&.{first}, &.{second}).?;
    try testing.expectEqual(1, mismatch.index);
    try testing.expectEqual(null, mismatch.field.value.actual);
    var large = first;
    large.value = .{ .integer = 9_007_199_254_740_993 };
    second.value = .{ .integer = 9_007_199_254_740_992 };
    try testing.expect(firstDivergence(&.{large}, &.{second}).?.field == .value);
}
