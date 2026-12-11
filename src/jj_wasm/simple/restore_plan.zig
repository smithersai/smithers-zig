// SPDX-License-Identifier: Apache-2.0
//! Pure plan for the pinned Smithers WASI restore transaction after the
//! working copy has been snapshotted and its source revision resolved.
const std = @import("std");
const commits = @import("commit.zig");
const index = @import("commit_index.zig");
const object = @import("object.zig");
const operations = @import("op_store.zig");
const rewrite = @import("snapshot_operation.zig");
const working_copy = @import("working_copy.zig");
const working_copy_encode = @import("working_copy_encode.zig");
const Allocator = std.mem.Allocator;
const Id = object.Id;

pub const Error = rewrite.Error || working_copy_encode.Error || error{
    RequiresResolvedWorkingTree,
    RequiresResolvedSourceTree,
};
pub const Metadata = rewrite.Metadata;
pub const Commit = rewrite.Parent;

pub const Input = struct {
    operation_id: Id,
    operation: operations.Operation,
    view: operations.View,
    operation_heads: []const Id,
    checkout: working_copy.Checkout,
    working: Commit,
    source: Commit,
    metadata: Metadata,
    /// Validated against the association for operation_id by the caller.
    commit_index: *const index.Segment,
    /// Needed when the working commit can reset its author timestamp and its
    /// sole parent is a non-root commit.
    parent: ?Commit = null,
};

pub const State = struct {
    operation_id: Id,
    view_id: Id,
    commit_id: Id,
    tree_id: Id,
};

pub const Plan = struct {
    before: State,
    after: State,
    source_commit_id: Id,
    change_id: object.ChangeId,
    short_change_id: [12]u8,
    transaction: rewrite.Result,
    /// Present for a rewrite. These bytes and the replacement immutable
    /// objects borrow the plan. File state comes from materialization.
    checkout_bytes: ?[]const u8,
    /// Ordered existing global index positions for publishing the rewrite.
    parent_positions: []const index.Position,

    pub fn deinit(planned: *Plan) void {
        planned.transaction.deinit();
        planned.* = undefined;
    }
};

/// Uses the source tree while retaining the working commit's change ID,
/// parents, and description. The prior tree is the caller's checkout
/// preimage. The caller controls publication and physical checkout.
pub fn plan(allocator: Allocator, input: Input) Error!Plan {
    if (input.working.commit.root_trees.len != 1) return error.RequiresResolvedWorkingTree;
    if (input.source.commit.root_trees.len != 1) return error.RequiresResolvedSourceTree;
    const prior_tree = input.working.commit.root_trees[0];
    const target_tree = input.source.commit.root_trees[0];
    try verifySource(allocator, input.source);
    const old_row = try verifyIndexed(input.commit_index, input.working);
    _ = try verifyIndexed(input.commit_index, input.source);

    var transaction = try rewrite.planWithKind(allocator, .{
        .operation_id = input.operation_id,
        .operation = input.operation,
        .view = input.view,
        .operation_heads = input.operation_heads,
        .checkout = input.checkout,
        .working_commit_id = input.working.id,
        .working_commit = input.working.commit,
        .candidate_tree = target_tree,
        .metadata = input.metadata,
        .commit_index = .{ .context = input.commit_index, .contains = contains },
        .parent = input.parent,
    }, .restore);
    errdefer transaction.deinit();

    const before: State = .{
        .operation_id = input.operation_id,
        .view_id = input.operation.view_id,
        .commit_id = input.working.id,
        .tree_id = prior_tree,
    };
    var after = before;
    var checkout: ?[]const u8 = null;
    var parents: []const index.Position = &.{};
    switch (transaction) {
        .unchanged => {},
        .rewritten => |*changed| {
            const owner = changed.arena.allocator();
            const positions = try owner.alloc(index.Position, old_row.parents.count());
            for (positions, 0..) |*position, offset| {
                position.* = old_row.parents.at(@intCast(offset)) orelse return error.CommitIndexMismatch;
            }
            parents = positions;
            after = .{
                .operation_id = changed.operation.id,
                .view_id = changed.view.id,
                .commit_id = changed.commit.id,
                .tree_id = target_tree,
            };
            checkout = try working_copy_encode.encodeCheckout(owner, .{
                .operation_id = after.operation_id,
                .workspace_name = input.checkout.workspace_name,
            });
        },
    }
    return .{
        .before = before,
        .after = after,
        .source_commit_id = input.source.id,
        .change_id = input.working.commit.change_id,
        .short_change_id = input.working.commit.shortChangeId(),
        .transaction = transaction,
        .checkout_bytes = checkout,
        .parent_positions = parents,
    };
}

fn verifySource(allocator: Allocator, source: Commit) Error!void {
    const hash = try source.commit.contentHash(allocator);
    const expected = if (equal(source.id, object.root_commit)) try commits.Commit.root.contentHash(allocator) else source.id;
    if (!equal(hash, expected)) return error.ObjectIdentityMismatch;
}

fn verifyIndexed(graph: *const index.Segment, commit: Commit) Error!index.Entry {
    const row = graph.entryById(commit.id) orelse return error.CommitIndexMismatch;
    if (!std.mem.eql(u8, &row.change_id, &commit.commit.change_id) or row.parents.count() != commit.commit.parents.len)
        return error.CommitIndexMismatch;
    for (commit.commit.parents, 0..) |want, offset| {
        const position = row.parents.at(@intCast(offset)) orelse return error.CommitIndexMismatch;
        const parent = graph.entryByPosition(position) orelse return error.CommitIndexMismatch;
        if (!equal(want, parent.commit_id)) return error.CommitIndexMismatch;
    }
    return row;
}

fn contains(context: ?*const anyopaque, id: Id) bool {
    const graph: *const index.Segment = @ptrCast(@alignCast(context orelse return false));
    return graph.entryById(id) != null;
}

fn equal(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

test {
    _ = @import("restore_plan/conformance.zig");
}
