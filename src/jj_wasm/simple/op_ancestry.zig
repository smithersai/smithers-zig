// SPDX-License-Identifier: Apache-2.0
//! Bounded operation ancestry for the working-copy freshness rules in
//! Jujutsu 1d7ce38. Operation timestamps are ordering metadata, not evidence
//! of ancestry.
const std = @import("std");
const op_store = @import("op_store.zig");
const storage = @import("store.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Id = op_store.OperationId;

pub const Error = storage.Error || error{ CyclicOperationGraph, InvalidOperationGraph };

pub const Limits = struct {
    /// Number of distinct operations that can be verified in one walk.
    operations: usize = 16_384,
    /// Number of parent links read, including duplicate references.
    parent_links: usize = 65_536,
    /// Maximum number of operations on the active path, including the start.
    depth: usize = 4096,
};

/// An operation is its own ancestor once authenticated. Stops at a verified
/// match. When no match exists, verifies the entire visited ancestor graph.
pub fn isAncestor(allocator: Allocator, io: Io, store: storage.Store, ancestor_id: Id, descendant_id: Id, limits: Limits) Error!bool {
    try io.checkCancel();
    var walk: Walk = .{ .allocator = allocator, .limits = limits };
    defer walk.deinit();
    try walk.push(io, store, descendant_id);
    while (walk.frames.items.len != 0) {
        try io.checkCancel();
        const frame = &walk.frames.items[walk.frames.items.len - 1];
        if (std.mem.eql(u8, &frame.id, &ancestor_id)) return true;
        const parent = try walk.nextParent() orelse continue;
        try walk.push(io, store, parent);
    }
    return false;
}

const Mark = enum { active, done };

const Frame = struct {
    id: Id,
    start: usize,
    next: usize,
    end: usize,
};

const Walk = struct {
    allocator: Allocator,
    limits: Limits,
    frames: std.ArrayList(Frame) = .empty,
    edges: std.ArrayList(Id) = .empty,
    visited: std.AutoHashMapUnmanaged(Id, Mark) = .empty,

    fn deinit(walk: *Walk) void {
        walk.frames.deinit(walk.allocator);
        walk.edges.deinit(walk.allocator);
        walk.visited.deinit(walk.allocator);
    }

    fn push(walk: *Walk, io: Io, store: storage.Store, id: Id) Error!void {
        if (walk.limits.operations == 0 or walk.frames.items.len >= walk.limits.depth) return error.TraversalLimit;
        var operation = try store.readOperation(walk.allocator, io, id);
        defer operation.deinit();
        try walk.admit(id, operation.value.readParents());
    }

    fn admit(walk: *Walk, id: Id, parents: []const Id) Error!void {
        if (parents.len > walk.limits.parent_links) return error.TraversalLimit;
        for (parents) |parent| {
            if (std.mem.eql(u8, &id, &parent)) return error.CyclicOperationGraph;
        }
        const start = walk.edges.items.len;
        try walk.edges.appendSlice(walk.allocator, parents);
        try walk.frames.append(walk.allocator, .{ .id = id, .start = start, .next = start, .end = start + parents.len });
        try walk.visited.put(walk.allocator, id, .active);
        walk.limits.operations -= 1;
        walk.limits.parent_links -= parents.len;
    }

    fn nextParent(walk: *Walk) Error!?Id {
        const frame = &walk.frames.items[walk.frames.items.len - 1];
        while (frame.next < frame.end) {
            const parent = walk.edges.items[frame.next];
            frame.next += 1;
            const mark = walk.visited.get(parent) orelse return parent;
            if (mark == .active) return error.CyclicOperationGraph;
        }
        const mark = walk.visited.getPtr(frame.id) orelse return error.InvalidOperationGraph;
        mark.* = .done;
        walk.edges.shrinkRetainingCapacity(frame.start);
        _ = walk.frames.pop();
        return null;
    }
};

test "operation ancestry detects a back edge between active frames" {
    const allocator = std.testing.allocator;
    var walk: Walk = .{ .allocator = allocator, .limits = .{} };
    defer walk.deinit();
    const first: Id = @splat(1);
    const second: Id = @splat(2);
    try walk.admit(first, &.{second});
    try std.testing.expectEqual(second, (try walk.nextParent()).?);
    try walk.admit(second, &.{first});
    try std.testing.expectError(error.CyclicOperationGraph, walk.nextParent());
}

test {
    _ = @import("op_ancestry/conformance.zig");
}
