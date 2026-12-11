//! Bounded, detached JSON for permission failures.
const std = @import("std");
const canonical = @import("../canonical.zig");

const max_depth = 16;
const max_members = 1024;
const max_bytes = 64 * 1024;

pub const Error = error{ MetadataTooDeep, MetadataTooManyMembers, MetadataTooLarge, MetadataCycle, InvalidMetadata };
const CopyError = std.mem.Allocator.Error || Error;

const Budget = struct {
    bytes: usize = max_bytes,
    members: usize = max_members,

    fn consume(budget: *Budget, size: usize) Error!void {
        if (size > budget.bytes) return error.MetadataTooLarge;
        budget.bytes -= size;
    }

    fn consumeMembers(budget: *Budget, members: usize) Error!void {
        if (members > budget.members) return error.MetadataTooManyMembers;
        budget.members -= members;
        try budget.consume(if (members > 0) members + 1 else 2);
    }
};

const Identity = struct {
    kind: enum { object, array },
    address: usize,
};

const Snapshot = struct {
    value: std.json.Value,
    height: usize = 0,
};

const Cached = struct {
    snapshot: Snapshot,
    members: usize,
    bytes: usize,
};

const Walker = struct {
    arena: std.mem.Allocator,
    budget: Budget = .{},
    cache: std.AutoHashMapUnmanaged(Identity, Cached) = .empty,
    ancestors: [max_depth + 1]?Identity = @splat(null),

    fn copy(walker: *Walker, value: std.json.Value, depth: usize) CopyError!Snapshot {
        if (depth > max_depth) return error.MetadataTooDeep;
        if (value != .object and value != .array) return .{ .value = try walker.copyScalar(value) };
        const identity: ?Identity = switch (value) {
            .object => |object| if (object.count() > 0)
                .{ .kind = .object, .address = @intFromPtr(object.keys().ptr) }
            else
                null,
            .array => |array| if (array.items.len > 0)
                .{ .kind = .array, .address = @intFromPtr(array.items.ptr) }
            else
                null,
            else => return error.InvalidMetadata,
        };
        walker.ancestors[depth] = identity;
        if (identity) |key| {
            for (walker.ancestors[0..depth]) |ancestor| if (ancestor) |active| {
                if (active.kind == key.kind and active.address == key.address) return error.MetadataCycle;
            };
            if (walker.cache.get(key)) |found| {
                if (found.snapshot.height > max_depth - depth) return error.MetadataTooDeep;
                if (found.members > walker.budget.members) return error.MetadataTooManyMembers;
                walker.budget.members -= found.members;
                try walker.budget.consume(found.bytes);
                return found.snapshot;
            }
        }
        const budget = walker.budget;
        const result = try walker.copyContainer(value, depth);
        if (identity) |key| try walker.cache.put(walker.arena, key, .{
            .snapshot = result,
            .members = budget.members - walker.budget.members,
            .bytes = budget.bytes - walker.budget.bytes,
        });
        return result;
    }

    fn copyContainer(walker: *Walker, value: std.json.Value, depth: usize) CopyError!Snapshot {
        var height: usize = 0;
        switch (value) {
            .object => |object| {
                try walker.budget.consumeMembers(object.count());
                var out: std.json.ObjectMap = .{};
                try out.ensureTotalCapacity(walker.arena, object.count());
                for (object.keys(), object.values()) |key, member| {
                    try consumeString(&walker.budget, key);
                    try walker.budget.consume(1);
                    const child = try walker.copy(member, depth + 1);
                    height = @max(height, 1 + child.height);
                    out.putAssumeCapacity(try walker.arena.dupe(u8, key), child.value);
                }
                return .{ .value = .{ .object = out }, .height = height };
            },
            .array => |array| {
                try walker.budget.consumeMembers(array.items.len);
                var out = try std.json.Array.initCapacity(walker.arena, array.items.len);
                for (array.items) |item| {
                    const child = try walker.copy(item, depth + 1);
                    height = @max(height, 1 + child.height);
                    out.appendAssumeCapacity(child.value);
                }
                return .{ .value = .{ .array = out }, .height = height };
            },
            else => return error.InvalidMetadata,
        }
    }

    fn copyScalar(walker: *Walker, value: std.json.Value) CopyError!std.json.Value {
        switch (value) {
            .string => |text| {
                try consumeString(&walker.budget, text);
                return .{ .string = try walker.arena.dupe(u8, text) };
            },
            .number_string => |number| {
                if (number.len > walker.budget.bytes) return error.MetadataTooLarge;
                var buffer: [64]u8 = undefined;
                var writer: std.Io.Writer = .fixed(&buffer);
                try writeScalar(walker.arena, value, &writer);
                try walker.budget.consume(writer.buffered().len);
                return .{ .number_string = try walker.arena.dupe(u8, writer.buffered()) };
            },
            .integer, .float, .bool, .null => {
                var buffer: [64]u8 = undefined;
                var writer: std.Io.Writer = .fixed(&buffer);
                try writeScalar(walker.arena, value, &writer);
                try walker.budget.consume(writer.buffered().len);
                return value;
            },
            else => return error.InvalidMetadata,
        }
    }
};

/// The allocator must be an arena owned by the error snapshot. Depth and
/// member limits bound the walk, including malformed cyclic native inputs.
pub fn snapshot(arena: std.mem.Allocator, value: std.json.Value) CopyError!std.json.Value {
    var walker: Walker = .{ .arena = arena };
    defer walker.cache.deinit(arena);
    const result = try walker.copy(value, 0);
    return result.value;
}

fn consumeString(budget: *Budget, text: []const u8) Error!void {
    if (text.len > budget.bytes) return error.MetadataTooLarge;
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidMetadata;
    try budget.consume(2);
    for (text) |byte| try budget.consume(switch (byte) {
        '"', '\\', '\n', '\r', '\t', 0x08, 0x0c => 2,
        0x00...0x07, 0x0b, 0x0e...0x1f => 6,
        else => 1,
    });
}

fn writeScalar(arena: std.mem.Allocator, value: std.json.Value, writer: *std.Io.Writer) CopyError!void {
    canonical.write(arena, writer, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidMetadata,
    };
}

test "metadata budget counts JSON escaping and refuses repeated members" {
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const string = try allocator.alloc(u8, max_bytes / 2);
    defer allocator.free(string);
    @memset(string, '\n');
    try std.testing.expectError(error.MetadataTooLarge, snapshot(arena.allocator(), .{ .string = string }));
    var array = try std.json.Array.initCapacity(allocator, max_members + 1);
    defer array.deinit();
    array.appendNTimesAssumeCapacity(.null, max_members + 1);
    try std.testing.expectError(error.MetadataTooManyMembers, snapshot(arena.allocator(), .{ .array = array }));
}

test "metadata snapshots share DAG entries while counting all occurrences" {
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var leaf = try std.json.Array.initCapacity(allocator, 1);
    defer leaf.deinit();
    leaf.appendAssumeCapacity(.{ .string = "permission" });
    var root = try std.json.Array.initCapacity(allocator, 2);
    defer root.deinit();
    root.appendNTimesAssumeCapacity(.{ .array = leaf }, 2);
    const result = try snapshot(arena.allocator(), .{ .array = root });
    try std.testing.expect(result.array.items[0].array.items.ptr == result.array.items[1].array.items.ptr);

    var many = try std.json.Array.initCapacity(allocator, max_members / 2 + 1);
    defer many.deinit();
    many.appendNTimesAssumeCapacity(.{ .array = leaf }, max_members / 2 + 1);
    try std.testing.expectError(error.MetadataTooManyMembers, snapshot(arena.allocator(), .{ .array = many }));

    root.items[1] = .{ .array = root };
    try std.testing.expectError(error.MetadataCycle, snapshot(arena.allocator(), .{ .array = root }));
}
