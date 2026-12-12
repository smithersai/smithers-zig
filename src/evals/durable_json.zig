//! Conversion between the persisted suite graph and native evaluator JSON.
const std = @import("std");
const common = @import("common.zig");
const durable = @import("durable_data.zig");

const Allocator = common.Allocator;
const Json = common.Json;
const Value = durable.Value;
const Error = Allocator.Error || error{InvalidData};

pub fn encode(allocator: Allocator, value: Json) Allocator.Error!common.Owned([]const u8) {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var convert: FromJson = .{ .arena = scratch.allocator() };
    const graph = convert.value(value, 0) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidData => {
            var refusal = try common.Owned([]const u8).init(allocator);
            refusal.result = .{ .refused = common.errorAt(.invalid_suite, "Evaluation data cannot be encoded for durability", null) };
            return refusal;
        },
    };
    return durable.encode(allocator, graph);
}

/// The arena owns a native graph. Undefined, sparse arrays, BigInt and
/// null-prototype records belong to the lossless durable graph interface.
pub fn toJson(arena: Allocator, root: Value) Error!Json {
    var convert: ToJson = .{ .arena = arena };
    defer convert.arrays.deinit(arena);
    defer convert.records.deinit(arena);
    return convert.value(root, 0);
}

const Budget = struct {
    nodes: usize = 0,
    edges: usize = 0,
    bytes: usize = 0,

    fn row(budget: *Budget, depth: usize, edges: usize) Error!void {
        if (depth >= durable.limits.depth or budget.nodes == durable.limits.nodes or
            edges > durable.limits.edges - budget.edges) return error.InvalidData;
        budget.nodes += 1;
        budget.edges += edges;
    }

    fn text(budget: *Budget, standard: bool, arena: Allocator, bytes: []const u8) Error![]const u8 {
        if (bytes.len > durable.limits.bytes - budget.bytes) return error.InvalidData;
        budget.bytes += bytes.len;
        const valid = if (standard) std.unicode.utf8ValidateSlice(bytes) else std.unicode.wtf8ValidateSlice(bytes);
        if (!valid) return error.InvalidData;
        return arena.dupe(u8, bytes);
    }
};

const FromJson = struct {
    arena: Allocator,
    budget: Budget = .{},
    seen: std.AutoHashMapUnmanaged(Key, Value) = .empty,

    const Key = struct { kind: enum { array, object }, address: usize, count: usize };

    fn value(convert: *FromJson, input: Json, depth: usize) Error!Value {
        return switch (input) {
            .string => |text| .{ .string = try convert.budget.text(false, convert.arena, text) },
            .integer => |number| .{ .number = @floatFromInt(number) },
            .float => |number| .{ .number = number },
            .number_string => |number| .{ .number = std.fmt.parseFloat(f64, number) catch return error.InvalidData },
            .null => .null,
            .bool => |boolean| .{ .boolean = boolean },
            .array => |source| convert.array(source, depth),
            .object => |source| convert.object(source, depth),
        };
    }

    fn array(convert: *FromJson, input: std.json.Array, depth: usize) Error!Value {
        const items = input.items;
        const key: Key = .{ .kind = .array, .address = @intFromPtr(items.ptr), .count = items.len };
        const identifiable = input.capacity != 0;
        if (identifiable) if (convert.seen.get(key)) |known| return known;
        try convert.budget.row(depth, items.len);
        const record = try convert.arena.create(durable.Array);
        const entries = try convert.arena.alloc(durable.Array.Entry, items.len);
        record.* = .{ .len = @intCast(items.len), .entries = entries };
        const graph: Value = .{ .array = record };
        if (identifiable) try convert.seen.put(convert.arena, key, graph);
        for (items, entries, 0..) |entry, *out, index| out.* = .{
            .index = @intCast(index),
            .value = try convert.value(entry, depth + 1),
        };
        return graph;
    }

    fn object(convert: *FromJson, input: std.json.ObjectMap, depth: usize) Error!Value {
        const key: Key = .{ .kind = .object, .address = @intFromPtr(input.keys().ptr), .count = input.count() };
        const identifiable = input.capacity() != 0;
        if (identifiable) if (convert.seen.get(key)) |known| return known;
        try convert.budget.row(depth, input.count());
        const record = try convert.arena.create(durable.Object);
        const members = try convert.arena.alloc(durable.Object.Member, input.count());
        record.* = .{ .members = members };
        const graph: Value = .{ .object = record };
        if (identifiable) try convert.seen.put(convert.arena, key, graph);
        for (input.keys(), input.values(), members) |name, entry, *out| out.* = .{
            .key = try convert.budget.text(false, convert.arena, name),
            .value = try convert.value(entry, depth + 1),
        };
        return graph;
    }
};

const ToJson = struct {
    arena: Allocator,
    budget: Budget = .{},
    arrays: std.AutoHashMapUnmanaged(*const durable.Array, Json) = .empty,
    records: std.AutoHashMapUnmanaged(*const durable.Object, Json) = .empty,

    fn value(convert: *ToJson, input: Value, depth: usize) Error!Json {
        return switch (input) {
            .undefined_value, .bigint => error.InvalidData,
            .null => .null,
            .boolean => |boolean| .{ .bool = boolean },
            .number => |number| numeric(number),
            .string => |text| .{ .string = try convert.budget.text(true, convert.arena, text) },
            .array => |source| convert.array(source, depth),
            .object => |record| convert.object(record, depth),
        };
    }

    fn array(convert: *ToJson, input: *const durable.Array, depth: usize) Error!Json {
        if (convert.arrays.get(input)) |known| return known;
        if (input.entries.len != input.len) return error.InvalidData;
        try convert.budget.row(depth, input.entries.len);
        var result = try std.json.Array.initCapacity(convert.arena, @max(1, input.entries.len));
        try result.resize(input.entries.len);
        @memset(result.items, .null);
        const encoded: Json = .{ .array = result };
        try convert.arrays.put(convert.arena, input, encoded);
        for (input.entries, result.items, 0..) |entry, *out, index| {
            if (entry.index != index) return error.InvalidData;
            out.* = try convert.value(entry.value, depth + 1);
        }
        return encoded;
    }

    fn object(convert: *ToJson, input: *const durable.Object, depth: usize) Error!Json {
        if (convert.records.get(input)) |known| return known;
        if (input.null_prototype) return error.InvalidData;
        try convert.budget.row(depth, input.members.len);
        var result: std.json.ObjectMap = .empty;
        try result.ensureTotalCapacity(convert.arena, @max(1, input.members.len));
        for (input.members) |entry| {
            const key = try convert.budget.text(true, convert.arena, entry.key);
            const slot = result.getOrPutAssumeCapacity(key);
            if (slot.found_existing) return error.InvalidData;
            slot.value_ptr.* = .null;
        }
        const encoded: Json = .{ .object = result };
        try convert.records.put(convert.arena, input, encoded);
        for (input.members, result.values()) |entry, *out| out.* = try convert.value(entry.value, depth + 1);
        return encoded;
    }
};

fn numeric(number: f64) Json {
    const exact = (1 << 53) - 1;
    if (number >= -exact and number <= exact and @trunc(number) == number and !(number == 0 and std.math.signbit(number)))
        return .{ .integer = @intFromFloat(number) };
    return .{ .float = number };
}

test "eval durable JSON bridge preserves cycles and refuses lossy projection" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var record: std.json.ObjectMap = .empty;
    try record.ensureTotalCapacity(arena, 2);
    record.putAssumeCapacity("self", .null);
    record.putAssumeCapacity("number", .{ .float = -0.0 });
    record.getPtr("self").?.* = .{ .object = record };
    var bytes = try encode(allocator, .{ .object = record });
    defer bytes.deinit();
    try std.testing.expectEqualStrings(durable.version ++ "[{\"self\":0,\"number\":-6}]", bytes.result.ok);
    var graph = try durable.decode(allocator, bytes.result.ok);
    defer graph.deinit();
    const restored = try toJson(arena, graph.result.ok);
    try std.testing.expectEqual(restored.object.keys().ptr, restored.object.get("self").?.object.keys().ptr);
    try std.testing.expect(std.math.signbit(restored.object.get("number").?.float));
    try std.testing.expectError(error.InvalidData, toJson(arena, .{ .bigint = "12345678901234567890" }));
    try std.testing.expectError(error.InvalidData, toJson(arena, .{ .array = &.{ .len = 1, .entries = &.{} } }));
}
