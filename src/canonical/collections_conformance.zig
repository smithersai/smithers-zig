const std = @import("std");
const collections = @import("collections.zig");
const Node = collections.Node;
const Property = collections.Property;
const Value = collections.Value;

const a: Value = .{ .scalar = .{ .string = "a" } };
const b: Value = .{ .scalar = .{ .string = "b" } };
const c: Value = .{ .scalar = .{ .string = "c" } };

test "collections order nested sets but preserve arrays, descriptors, untouched nodes, and self references" {
    const allocator = std.testing.allocator;
    const original_set: Node = .{ .kind = .{ .set = &.{ b, a } }, .constructor = "Bag", .integrity = .sealed };
    const another_set: Node = .{ .kind = .{ .set = &.{ c, b } } };
    const untouched: Node = .{ .kind = .{ .array = &.{ b, a } } };
    const shared: Node = .{ .kind = .{ .array = &.{ b, .{ .node = &original_set }, null, a } }, .constructor = "Lines" };
    var root: Node = undefined;
    const fields = [_]Property{
        .{ .key = .{ .text = "left" }, .slot = .{ .data = .{ .node = &shared } } },
        .{ .key = .{ .text = "plain" }, .slot = .{ .data = .{ .node = &untouched } } },
        .{ .key = .{ .text = "right" }, .slot = .{ .data = .{ .node = &shared } } },
        .{ .key = .{ .text = "self" }, .slot = .{ .data = .{ .node = &root } } },
        .{ .key = .{ .text = "loaded" }, .slot = .{ .accessor = &root }, .enumerable = false, .configurable = false, .writable = false },
        .{ .key = .{ .symbol = .{ .description = "hidden" } }, .slot = .{ .data = .{ .node = &another_set } }, .enumerable = false },
    };
    root = .{ .kind = .record, .properties = &fields, .integrity = .frozen };
    var sorted = try collections.sortCollections(allocator, .{ .node = &root });
    defer sorted.deinit();
    const copy = sorted.value.node;
    try std.testing.expect(copy != &root);
    try std.testing.expectEqual(.frozen, copy.integrity);
    try std.testing.expect(copy.properties[3].slot.data.node == copy);
    try std.testing.expect(copy.properties[1].slot.data.node == &untouched);
    const left = copy.properties[0].slot.data.node;
    try std.testing.expect(left == copy.properties[2].slot.data.node and left != &shared);
    try std.testing.expectEqualStrings("Lines", left.typeName());
    try std.testing.expectEqualStrings("b", left.kind.array[0].?.scalar.string);
    try std.testing.expectEqual(null, left.kind.array[2]);
    try std.testing.expectEqualStrings("a", left.kind.array[3].?.scalar.string);
    const bag = left.kind.array[1].?.node;
    try std.testing.expect(bag != &original_set);
    try std.testing.expectEqualStrings("Bag", bag.typeName());
    try std.testing.expectEqual(.sealed, bag.integrity);
    try std.testing.expectEqualStrings("a", bag.kind.set[0].scalar.string);
    try std.testing.expectEqualStrings("b", original_set.kind.set[0].scalar.string);
    try std.testing.expectEqual(fields[4].slot.accessor, copy.properties[4].slot.accessor);
    try std.testing.expect(!copy.properties[4].enumerable and !copy.properties[4].configurable and !copy.properties[4].writable);
    try std.testing.expectEqualStrings("b", copy.properties[5].slot.data.node.kind.set[0].scalar.string);
}

test "collection ranks order map keys and values and preserve distinct compound keys with equal ranks" {
    const allocator = std.testing.allocator;
    const first_key: Node = .{ .kind = .record, .properties = &.{.{ .key = .{ .text = "x" }, .slot = .{ .data = .{ .scalar = .{ .number = 1 } } } }} };
    const second_key = first_key;
    const third_key = first_key;
    const zero: Node = .{ .kind = .record, .properties = &.{.{ .key = .{ .text = "x" }, .slot = .{ .data = .{ .scalar = .{ .number = 0 } } } }} };
    const map: Node = .{ .kind = .{ .map = &.{
        .{ .key = .{ .node = &first_key }, .value = b },
        .{ .key = .{ .node = &second_key }, .value = a },
        .{ .key = .{ .node = &zero }, .value = c },
        .{ .key = .{ .node = &third_key }, .value = a },
    } } };
    var sorted = try collections.sortCollections(allocator, .{ .node = &map });
    defer sorted.deinit();
    const entries = sorted.value.node.kind.map;
    try std.testing.expectEqual(4, entries.len);
    try std.testing.expect(entries[0].key.node == &zero);
    try std.testing.expect(entries[1].key.node == &second_key);
    try std.testing.expect(entries[2].key.node == &third_key);
    try std.testing.expect(entries[3].key.node == &first_key);
    try std.testing.expectEqualStrings("c", entries[0].value.scalar.string);
    try std.testing.expectEqualStrings("a", entries[1].value.scalar.string);
    try std.testing.expectEqualStrings("b", entries[3].value.scalar.string);
    const distinct: Node = .{ .kind = .{ .set = &.{
        .{ .scalar = .{ .string = "\u{e000}" } },
        .{ .scalar = .{ .number = 2 } },
        .{ .scalar = .{ .string = "😀" } },
        .{ .scalar = .{ .number = 10 } },
    } } };
    var lexical = try collections.sortCollections(allocator, .{ .node = &distinct });
    defer lexical.deinit();
    const elements = lexical.value.node.kind.set;
    try std.testing.expectEqual(10, elements[0].scalar.number);
    try std.testing.expectEqual(2, elements[1].scalar.number);
    try std.testing.expectEqualStrings("😀", elements[2].scalar.string);
    try std.testing.expectEqualStrings("\u{e000}", elements[3].scalar.string);
}

test "collection graph preserves a set of itself and borrows a cycle without collections" {
    const allocator = std.testing.allocator;
    var ring: Node = undefined;
    const members: [2]Value = .{ b, .{ .node = &ring } };
    ring = .{ .kind = .{ .set = &members } };
    var result = try collections.sortCollections(allocator, .{ .node = &ring });
    defer result.deinit();
    try std.testing.expect(result.value.node != &ring);
    try std.testing.expect(result.value.node.kind.set[0].node == result.value.node);
    try std.testing.expectEqualStrings("b", result.value.node.kind.set[1].scalar.string);

    var independent: Node = undefined;
    const array = [_]?Value{.{ .node = &independent }};
    independent = .{ .kind = .{ .array = &array } };
    var unchanged = try collections.sortCollections(allocator, .{ .node = &independent });
    defer unchanged.deinit();
    try std.testing.expect(unchanged.value.node == &independent);
}

test "collection rank walks a deep shared graph without expanding its leaves" {
    const allocator = std.testing.allocator;
    const depth = 6_000;
    const nodes = try allocator.alloc(Node, depth * 2);
    defer allocator.free(nodes);
    const values = try allocator.alloc([2]?Value, depth * 2);
    defer allocator.free(values);
    for ([_]Value{ a, b }, 0..) |leaf, tree| {
        const offset = tree * depth;
        for (0..depth) |level| {
            const i = offset + level;
            const child: Value = if (level == 0) leaf else .{ .node = &nodes[i - 1] };
            values[i] = .{ child, child };
            nodes[i] = .{ .kind = .{ .array = &values[i] } };
        }
    }
    const first = &nodes[depth - 1];
    const second = &nodes[nodes.len - 1];
    const root: Node = .{ .kind = .{ .set = &.{ .{ .node = second }, c, .{ .node = first } } } };
    var result = try collections.sortCollections(allocator, .{ .node = &root });
    defer result.deinit();
    const items = result.value.node.kind.set;
    try std.testing.expect(items[0].node == first and items[1].node == second);
    try std.testing.expectEqualStrings("c", items[2].scalar.string);
}

test "copying a deeply nested collection leaves sibling aliases untouched" {
    const allocator = std.testing.allocator;
    const root: Node = .{ .kind = .{ .set = &.{ b, a } } };
    const leaf: Node = .{ .kind = .record };
    const depth = 10_000;
    const nodes = try allocator.alloc(Node, depth);
    defer allocator.free(nodes);
    const edges = try allocator.alloc([2]?Value, depth);
    defer allocator.free(edges);
    for (nodes, edges, 0..) |*node, *items, i| {
        items.* = .{ .{ .node = if (i == 0) &root else &nodes[i - 1] }, .{ .node = &leaf } };
        node.* = .{ .kind = .{ .array = items } };
    }
    var result = try collections.sortCollections(allocator, .{ .node = &nodes[depth - 1] });
    defer result.deinit();
    var current = result.value.node;
    var i: usize = depth;
    while (i > 0) {
        i -= 1;
        try std.testing.expect(current != &nodes[i]);
        try std.testing.expect(current.kind.array[1].?.node == &leaf);
        current = current.kind.array[0].?.node;
    }
    try std.testing.expect(current != &root);
    try std.testing.expectEqualStrings("a", current.kind.set[0].scalar.string);
    try std.testing.expectEqualStrings("b", root.kind.set[0].scalar.string);
}

test "long compound map key ranks compare their values and keep stable equal ties" {
    const allocator = std.testing.allocator;
    const bytes: [2000]u8 = @splat('k');
    const text: Value = .{ .scalar = .{ .string = &bytes } };
    const inner: Node = .{ .kind = .{ .array = &.{text} } };
    var keys: [4]Node = undefined;
    for (&keys) |*key| key.* = .{ .kind = .{ .array = &.{ text, .{ .node = &inner } } } };
    const one: Value = .{ .scalar = .{ .number = 1 } };
    const twelve: Value = .{ .scalar = .{ .number = 12 } };
    const value: Node = .{ .kind = .{ .array = &.{ one, text } } };
    const entries: [4]collections.Entry = .{
        .{ .key = .{ .node = &keys[0] }, .value = twelve },
        .{ .key = .{ .node = &keys[1] }, .value = one },
        .{ .key = .{ .node = &keys[2] }, .value = .{ .node = &value } },
        .{ .key = .{ .node = &keys[3] }, .value = one },
    };
    const node: Node = .{ .kind = .{ .map = &entries } };
    var result = try collections.sortCollections(allocator, .{ .node = &node });
    defer result.deinit();
    for ([_]usize{ 1, 3, 0, 2 }, result.value.node.kind.map) |i, entry| {
        try std.testing.expect(entry.key.node == &keys[i]);
    }
}

test "collection normalization releases temporary and copied nodes after allocation failures" {
    const Fixture = struct {
        fn check(allocator: std.mem.Allocator) !void {
            const left: Node = .{ .kind = .{ .array = &.{b} } };
            const right: Node = .{ .kind = .{ .array = &.{a} } };
            const collection: Node = .{ .kind = .{ .set = &.{ .{ .node = &left }, .{ .node = &right } } } };
            const node: Node = .{ .kind = .{ .array = &.{.{ .node = &collection }} } };
            var normalized = try collections.sortCollections(allocator, .{ .node = &node });
            defer normalized.deinit();
            try std.testing.expect(normalized.value.node.kind.array[0].?.node.kind.set[0].node == &right);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.check, .{});
}
