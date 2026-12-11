// SPDX-License-Identifier: Apache-2.0
//! Plan the immutable view and operation for a guarded Jujutsu op restore.
const std = @import("std");
const commits = @import("commit.zig");
const index = @import("commit_index.zig");
const init = @import("init_plan.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const wc = @import("working_copy.zig");
const encode = @import("working_copy_encode.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Id = object.Id;
pub const Error = Allocator.Error || Io.Cancelable || object.Error || op_store.Error || encode.Error || error{
    InvalidRestoreOperation,
    RequiresOperationReconciliation,
    RequiresIndexMerge,
    WorkspaceChangedAfterOperation,
    WorkingCopyMismatch,
    RequiresResolvedTree,
};

pub const History = struct {
    id: Id,
    operation: op_store.Operation,
    view: op_store.View,
    index: *const index.Segment,
    working: ?commits.Commit,
};

pub const Input = struct {
    current: History,
    target: History,
    operation_heads: []const Id,
    checkout: wc.Checkout,
    metadata: init.OperationTiming,
};

pub const Plan = struct {
    arena: std.heap.ArenaAllocator,
    view: init.EncodedObject,
    operation: init.EncodedObject,
    checkout_bytes: []const u8,
    previous_root: ?Id,
    target_root: Id,
    workspace_commit: Id,

    pub fn deinit(plan_value: *Plan) void {
        plan_value.arena.deinit();
        plan_value.* = undefined;
    }
};

/// Project a restored view using the current index when it already contains
/// the target's complete commit graph. No filesystem work is performed here.
pub fn plan(allocator: Allocator, io: Io, input: Input) Error!Plan {
    try io.checkCancel();
    if (input.operation_heads.len != 1 or !same(input.current.id, input.operation_heads[0]))
        return error.RequiresOperationReconciliation;
    try validateHistory(input.current);
    try validateHistory(input.target);
    const workspace = input.checkout.workspace_name.value;
    const old_id = input.current.view.workspaceCommit(workspace);
    const new_id = input.target.view.workspaceCommit(workspace) orelse return error.WorkspaceChangedAfterOperation;
    if (!otherWorkspacesEqual(input.current.view, input.target.view, workspace)) return error.WorkspaceChangedAfterOperation;
    if (old_id != null and !same(input.checkout.operation_id, input.current.id)) return error.WorkingCopyMismatch;

    const previous = if (old_id) |raw| root: {
        const id = try object.exact(Id, raw);
        const working = input.current.working orelse return error.WorkingCopyMismatch;
        break :root try resolvedRoot(allocator, input.current.index, id, working);
    } else none: {
        if (input.current.working != null) return error.WorkingCopyMismatch;
        break :none null;
    };
    const target_id = try object.exact(Id, new_id);
    const target_commit = input.target.working orelse return error.WorkingCopyMismatch;
    const target_root = try resolvedRoot(allocator, input.target.index, target_id, target_commit);
    try coveredGraph(io, input.current.index, input.target.index);

    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    var view = input.target.view;
    view.remote_views = input.current.view.remote_views;
    view.git_refs = input.current.view.git_refs;
    view.git_heads = input.current.view.git_heads;
    const view_id = view.contentHash();
    const view_wire = try op_store.encodeView(owner, view);

    const restored: op_store.Operation = .{
        .view_id = view_id,
        .parents = &.{input.current.id},
        .metadata = .{
            .description = try std.fmt.allocPrint(owner, "restore to operation {s}", .{&object.hex(input.target.id)}),
            .start_time = input.metadata.start_time,
            .end_time = input.metadata.end_time,
            .hostname = input.metadata.hostname,
            .username = input.metadata.username,
        },
        .commit_predecessors = &.{},
    };
    const id = restored.contentHash();
    const bytes = try op_store.encodeOperation(owner, restored);
    const checkout = try encode.encodeCheckout(owner, .{ .operation_id = id, .workspace_name = input.checkout.workspace_name });
    return .{
        .arena = arena,
        .view = .{ .id = view_id, .bytes = view_wire },
        .operation = .{ .id = id, .bytes = bytes },
        .checkout_bytes = checkout,
        .previous_root = previous,
        .target_root = target_root,
        .workspace_commit = target_id,
    };
}

fn validateHistory(history: History) Error!void {
    if (same(history.id, op_store.root_operation_id)) {
        if (!history.operation.synthetic_root or !same(history.operation.view_id, op_store.root_view_id))
            return error.InvalidRestoreOperation;
        return;
    }
    if (history.operation.synthetic_root or !same(history.operation.contentHash(), history.id) or
        !same(history.view.contentHash(), history.operation.view_id)) return error.InvalidRestoreOperation;
}

fn otherWorkspacesEqual(left: op_store.View, right: op_store.View, workspace: []const u8) bool {
    const lhs = left.wc_commit_ids;
    const rhs = right.wc_commit_ids;
    var i: usize = 0;
    var j: usize = 0;
    while (true) {
        while (i < lhs.len and std.mem.eql(u8, lhs[i].name, workspace)) : (i += 1) {}
        while (j < rhs.len and std.mem.eql(u8, rhs[j].name, workspace)) : (j += 1) {}
        if (i == lhs.len or j == rhs.len) return i == lhs.len and j == rhs.len;
        if (!std.mem.eql(u8, lhs[i].name, rhs[j].name) or !std.mem.eql(u8, lhs[i].value, rhs[j].value))
            return false;
        i += 1;
        j += 1;
    }
}

fn resolvedRoot(allocator: Allocator, graph: *const index.Segment, id: Id, commit: commits.Commit) Error!Id {
    if (commit.root_trees.len != 1) return error.RequiresResolvedTree;
    if (same(id, object.root_commit) or !same(id, try commit.contentHash(allocator))) return error.WorkingCopyMismatch;
    const entry = graph.entryById(id) orelse return error.WorkingCopyMismatch;
    if (!std.mem.eql(u8, &entry.change_id, &commit.change_id) or entry.parents.count() != commit.parents.len)
        return error.WorkingCopyMismatch;
    for (commit.parents, 0..) |parent, offset| {
        const pos = entry.parents.at(@intCast(offset)) orelse return error.WorkingCopyMismatch;
        const actual = graph.entryByPosition(pos) orelse return error.WorkingCopyMismatch;
        if (!same(parent, actual.commit_id)) return error.WorkingCopyMismatch;
    }
    return commit.root_trees[0];
}

fn coveredGraph(io: Io, current: *const index.Segment, target: *const index.Segment) Error!void {
    if (target.numCommits() > current.numCommits()) return error.RequiresIndexMerge;
    for (0..target.numCommits()) |pos| {
        if (pos % 256 == 0) try io.checkCancel();
        const old = target.entryByPosition(@intCast(pos)) orelse return error.RequiresIndexMerge;
        const saved = current.entryById(old.commit_id) orelse return error.RequiresIndexMerge;
        if (old.generation != saved.generation or !std.mem.eql(u8, &old.change_id, &saved.change_id) or
            old.parents.count() != saved.parents.count()) return error.RequiresIndexMerge;
        for (0..old.parents.count()) |offset| {
            const lhs = old.parents.at(@intCast(offset)) orelse return error.RequiresIndexMerge;
            const rhs = saved.parents.at(@intCast(offset)) orelse return error.RequiresIndexMerge;
            const expected = target.entryByPosition(lhs) orelse return error.RequiresIndexMerge;
            const actual = current.entryByPosition(rhs) orelse return error.RequiresIndexMerge;
            if (!same(expected.commit_id, actual.commit_id)) return error.RequiresIndexMerge;
        }
    }
}

fn same(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

test {
    _ = @import("op_restore_plan_conformance.zig");
}
