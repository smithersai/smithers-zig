//! Build paired native journal values with a known equality outcome.
const std = @import("std");
const native = @import("smithers").testing;
const testing = std.testing;
const Json = std.json.Value;
const Pair = struct { left: Json, right: Json, equal: bool };

fn fixture(byte: u8) Pair {
    return switch (@as(u3, @truncate(byte))) {
        0 => .{ .left = .{ .integer = 3 }, .right = .{ .number_string = "3.0" }, .equal = true },
        1 => .{ .left = .{ .integer = 9_007_199_254_740_993 }, .right = .{ .integer = 9_007_199_254_740_992 }, .equal = false },
        2 => .{ .left = .{ .integer = 9_007_199_254_740_992 }, .right = .{ .float = 9_007_199_254_740_992 }, .equal = true },
        3 => .{ .left = .{ .integer = std.math.maxInt(i64) }, .right = .{ .float = 0x1.0p63 }, .equal = false },
        4 => .{ .left = .{ .float = -0.0 }, .right = .{ .integer = 0 }, .equal = false },
        5 => .{ .left = .{ .float = std.math.nan(f64) }, .right = .{ .float = std.math.inf(f64) }, .equal = false },
        6 => .{ .left = .{ .float = std.math.nan(f64) }, .right = .{ .float = std.math.nan(f64) }, .equal = true },
        7 => .{ .left = .null, .right = .{ .bool = false }, .equal = false },
    };
}

fn array(arena: std.mem.Allocator, value: Json, prefix: Json, repeat: bool) !Json {
    var items = try std.json.Array.initCapacity(arena, if (repeat) 3 else 2);
    items.appendAssumeCapacity(prefix);
    items.appendAssumeCapacity(value);
    if (repeat) items.appendAssumeCapacity(value);
    return .{ .array = items };
}

fn object(arena: std.mem.Allocator, value: Json, prefix: Json, opposite: bool) !Json {
    var fields: std.json.ObjectMap = .empty;
    if (opposite) try fields.put(arena, "label", prefix);
    try fields.put(arena, "value", value);
    if (!opposite) try fields.put(arena, "label", prefix);
    return .{ .object = fields };
}

fn runCase(bytes: []const u8) !void {
    if (bytes.len == 0) return;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var values = fixture(bytes[0]);
    for (bytes[1..@min(bytes.len, 65)]) |byte| {
        const prefix: Json = if (byte & 0x04 == 0) .null else .{ .integer = byte };
        if (byte & 0x01 == 0) {
            // Duplicate only a shallow leaf. Repeated composite references
            // could grow a diagnostic projection exponentially.
            const repeat = byte & 0x02 != 0 and values.left != .array and values.left != .object;
            values.left = try array(allocator, values.left, prefix, repeat);
            values.right = try array(allocator, values.right, prefix, repeat);
        } else {
            values.left = try object(allocator, values.left, prefix, false);
            values.right = try object(allocator, values.right, prefix, true);
        }
    }
    try testing.expectEqual(values.equal, try native.structural.same(testing.allocator, values.left, values.right));
    try testing.expectEqual(values.equal, try native.structural.same(testing.allocator, values.right, values.left));
    try testing.expectEqual(values.equal, native.structural.sameBounded(values.left, values.right));
    const left: native.journal_assertions.Entry = .{ .index = 17, .step_key = "same", .kind = "step", .outcome = .completed, .value = values.left };
    var right = left;
    right.value = values.right;
    const difference = native.divergence.firstDivergence(&.{left}, &.{right});
    if (values.equal) {
        try testing.expectEqual(null, difference);
    } else {
        try testing.expectEqual(17, difference.?.index);
        try testing.expect(difference.?.field == .value);
    }
}

fn generated(_: void, smith: *testing.Smith) !void {
    if (smith.in) |seed| return runCase(seed);
    var bytes: [65]u8 = undefined;
    try runCase(bytes[0..smith.slice(&bytes)]);
}

test "native fixture comparison and journal divergence agree on typed values" {
    try testing.fuzz({}, generated, .{ .corpus = &.{
        "\x00\x02\x01",
        "\x01\x01\x02\x05",
        "\x02\x00\x01",
        "\x03\x02\x02",
        "\x04\x05",
        "\x05\x01",
        "\x06\x06\x05",
        "\x07",
    } });
}
