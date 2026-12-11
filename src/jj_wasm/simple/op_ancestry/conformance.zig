// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const ancestry = @import("../op_ancestry.zig");
const object = @import("../object.zig");
const operations = @import("../op_store.zig");
const storage = @import("../store.zig");
const allocator = std.testing.allocator;
const io = std.testing.io;
const Id = object.Id;

const Memory = struct {
    rows: []const Row,
    reads: usize = 0,
    cancel: ?Id = null,

    const Row = struct { id: Id, bytes: []const u8 };

    fn store(memory: *Memory) storage.Store {
        return .{ .source = .{ .context = memory, .read = read } };
    }

    fn read(context: ?*anyopaque, owner: std.mem.Allocator, operation_io: std.Io, kind: object.Kind, id: Id) storage.ReadError![]u8 {
        try operation_io.checkCancel();
        const memory: *Memory = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        if (kind != .operation) return error.ObjectNotFound;
        memory.reads += 1;
        if (memory.cancel) |stop| if (std.mem.eql(u8, &id, &stop)) return error.Canceled;
        for (memory.rows) |row| {
            if (std.mem.eql(u8, &id, &row.id)) return owner.dupe(u8, row.bytes);
        }
        return error.ObjectNotFound;
    }
};

test "operation ancestry follows merged topology independently of timestamp order" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const owner = arena.allocator();
    const root = operations.root_operation_id;
    const base = try operation(owner, &.{root}, 5000);
    const left = try operation(owner, &.{base.id}, 4000);
    const right = try operation(owner, &.{base.id}, 10000);
    const merged = try operation(owner, &.{ left.id, right.id }, -2000);
    const sibling = try operation(owner, &.{root}, 10000);
    var memory: Memory = .{ .rows = &.{ base, left, right, merged, sibling } };

    try std.testing.expect(try ancestry.isAncestor(allocator, io, memory.store(), right.id, merged.id, .{}));
    try std.testing.expect(try ancestry.isAncestor(allocator, io, memory.store(), base.id, merged.id, .{}));
    try std.testing.expect(try ancestry.isAncestor(allocator, io, memory.store(), root, merged.id, .{}));
    try std.testing.expect(try ancestry.isAncestor(allocator, io, memory.store(), merged.id, merged.id, .{}));
    try std.testing.expect(!try ancestry.isAncestor(allocator, io, memory.store(), right.id, left.id, .{}));
    try std.testing.expect(!try ancestry.isAncestor(allocator, io, memory.store(), merged.id, base.id, .{}));
    memory.reads = 0;
    try std.testing.expect(!try ancestry.isAncestor(allocator, io, memory.store(), sibling.id, merged.id, .{}));
    try std.testing.expectEqual(@as(usize, 4), memory.reads);
    memory.reads = 0;
    try std.testing.expect(try ancestry.isAncestor(allocator, io, memory.store(), root, root, .{}));
    try std.testing.expectEqual(@as(usize, 0), memory.reads);
}

test "operation ancestry authenticates the match and projects a legacy parentless operation" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const owner = arena.allocator();
    const view_id: Id = @splat(0x22);
    const legacy: operations.Operation = .{ .view_id = view_id };
    const legacy_bytes = try std.mem.concat(owner, u8, &.{ "\x0a\x40", &view_id });
    const legacy_row: Memory.Row = .{ .id = legacy.contentHash(), .bytes = legacy_bytes };
    const root = operations.root_operation_id;
    const successor = try operation(owner, &.{legacy_row.id}, 9);
    var memory: Memory = .{ .rows = &.{ legacy_row, successor } };
    try std.testing.expect(try ancestry.isAncestor(allocator, io, memory.store(), root, successor.id, .{}));

    memory.rows = &.{successor};
    try std.testing.expectError(error.ObjectNotFound, ancestry.isAncestor(allocator, io, memory.store(), legacy_row.id, successor.id, .{}));
    memory.rows = &.{ successor, .{ .id = legacy_row.id, .bytes = successor.bytes } };
    try std.testing.expectError(error.ObjectIdentityMismatch, ancestry.isAncestor(allocator, io, memory.store(), legacy_row.id, successor.id, .{}));
    try std.testing.expectError(error.ObjectIdentityMismatch, ancestry.isAncestor(allocator, io, memory.store(), legacy_row.id, legacy_row.id, .{}));
}

test "operation ancestry bounds each walk and preserves cancellation" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const owner = arena.allocator();
    const root = operations.root_operation_id;
    const before = try operation(owner, &.{root}, 0);
    const head = try operation(owner, &.{before.id}, 1);
    var memory: Memory = .{ .rows = &.{ before, head } };
    try std.testing.expectError(error.TraversalLimit, ancestry.isAncestor(allocator, io, memory.store(), root, head.id, .{ .operations = 2 }));
    try std.testing.expectError(error.TraversalLimit, ancestry.isAncestor(allocator, io, memory.store(), root, head.id, .{ .parent_links = 1 }));
    try std.testing.expectError(error.TraversalLimit, ancestry.isAncestor(allocator, io, memory.store(), root, head.id, .{ .depth = 2 }));
    try std.testing.expect(try ancestry.isAncestor(allocator, io, memory.store(), root, head.id, .{ .operations = 3, .parent_links = 2, .depth = 3 }));

    memory.cancel = before.id;
    try std.testing.expectError(error.Canceled, ancestry.isAncestor(allocator, io, memory.store(), root, head.id, .{}));
    memory.cancel = null;
    try std.testing.checkAllAllocationFailures(allocator, allocationProbe, .{ memory.store(), root, head.id });
}

fn operation(owner: std.mem.Allocator, parents: []const Id, millis: i64) !Memory.Row {
    const value: operations.Operation = .{
        .view_id = @splat(1),
        .parents = parents,
        .metadata = .{ .end_time = .{ .millis_since_epoch = millis } },
        .commit_predecessors = &.{},
    };
    return .{ .id = value.contentHash(), .bytes = try operations.encodeOperation(owner, value) };
}

fn allocationProbe(failing: std.mem.Allocator, store: storage.Store, ancestor: Id, descendant: Id) !void {
    try std.testing.expect(try ancestry.isAncestor(failing, io, store, ancestor, descendant, .{}));
}
