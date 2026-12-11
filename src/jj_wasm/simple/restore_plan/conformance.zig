// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const commit = @import("../commit.zig");
const index = @import("../commit_index.zig");
const compact = @import("../index_compact.zig");
const object = @import("../object.zig");
const op_store = @import("../op_store.zig");
const restore = @import("../restore_plan.zig");
const working = @import("../working_copy.zig");
const allocator = std.testing.allocator;

// Disposable workspace initialized with flows_jj.wasm at Smithers
// 22e35152356d. Save the initial revision, snapshot restore-notes.txt after
// writing "contents removed by restore\n", restore the initial commit by
// hex ID, then snapshot unchanged. A second restore is a no-op.
const Capture = struct {
    source: struct {
        commitId: []const u8,
        commit: []const u8,
    },
    before: Record,
    after: Record,

    const Record = struct {
        commitId: []const u8,
        changeId: []const u8,
        operationId: []const u8,
        viewId: []const u8,
        operation: []const u8,
        view: []const u8,
        commit: []const u8,
        checkout: []const u8,
        indexId: ?[]const u8 = null,
        index: ?[]const u8 = null,
    };
};

test "restore change plan matches pinned WASI commit, view, operation and checkout" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const fixture = try std.json.parseFromSlice(Capture, scratch, @embedFile("wasi-restore.json"), .{});
    defer fixture.deinit();
    const before = fixture.value.before;
    const after = fixture.value.after;
    const op_id = try object.parseId(before.operationId);
    const old_commit_id = try object.parseId(before.commitId);
    const source_id = try object.parseId(fixture.value.source.commitId);
    const target_op = try object.parseId(after.operationId);
    const target_commit = try object.parseId(after.commitId);
    const old_view_id = try object.parseId(before.viewId);
    const target_view = try object.parseId(after.viewId);
    var old_op = try op_store.decodeOperation(scratch, try bytes(scratch, before.operation));
    defer old_op.deinit();
    var old_view = try op_store.decodeView(scratch, try bytes(scratch, before.view), .{});
    defer old_view.deinit();
    var old_commit = try commit.readCommit(scratch, old_commit_id, try bytes(scratch, before.commit));
    defer old_commit.deinit();
    var source_commit = try commit.readCommit(scratch, source_id, try bytes(scratch, fixture.value.source.commit));
    defer source_commit.deinit();
    const op_bytes = try bytes(scratch, after.operation);
    const commit_bytes = try bytes(scratch, after.commit);
    const view_bytes = try bytes(scratch, after.view);
    const checkout_bytes = try bytes(scratch, after.checkout);
    var next_op = try op_store.decodeOperation(scratch, op_bytes);
    defer next_op.deinit();
    var next_commit = try commit.readCommit(scratch, target_commit, commit_bytes);
    defer next_commit.deinit();
    var current_checkout = try working.decodeCheckout(scratch, try bytes(scratch, before.checkout));
    defer current_checkout.deinit();
    const graph = try index.decode(try bytes(scratch, before.index.?), null, try object.parseId(before.indexId.?));

    var input: restore.Input = .{
        .operation_id = op_id,
        .operation = old_op.value,
        .view = old_view.value,
        .operation_heads = &.{op_id},
        .checkout = current_checkout.value,
        .working = .{ .id = old_commit_id, .commit = old_commit.value },
        .source = .{ .id = source_id, .commit = source_commit.value },
        .commit_index = &graph,
        .metadata = .{
            .committer = next_commit.value.committer,
            .start_time = next_op.value.metadata.start_time,
            .end_time = next_op.value.metadata.end_time,
            .hostname = next_op.value.metadata.hostname,
            .username = next_op.value.metadata.username,
        },
    };
    var planned = try restore.plan(allocator, input);
    defer planned.deinit();
    try std.testing.expectEqual(old_commit_id, planned.before.commit_id);
    try std.testing.expectEqual(old_view_id, planned.before.view_id);
    try std.testing.expectEqual(op_id, planned.before.operation_id);
    try std.testing.expectEqual(old_commit.value.root_trees[0], planned.before.tree_id);
    try std.testing.expectEqual(source_id, planned.source_commit_id);
    try std.testing.expectEqual(target_commit, planned.after.commit_id);
    try std.testing.expectEqual(target_view, planned.after.view_id);
    try std.testing.expectEqual(target_op, planned.after.operation_id);
    try std.testing.expectEqual(source_commit.value.root_trees[0], planned.after.tree_id);
    try std.testing.expectEqual(old_commit.value.change_id, planned.change_id);
    try std.testing.expectEqualStrings(after.changeId, &planned.short_change_id);
    try std.testing.expectEqualSlices(index.Position, &.{0}, planned.parent_positions);

    try std.testing.expect(!next_op.value.metadata.is_snapshot);
    try std.testing.expectEqualStrings(try std.fmt.allocPrint(scratch, "restore into commit {s}", .{before.commitId}), next_op.value.metadata.description);
    try std.testing.expectEqualSlices(object.Id, &.{old_commit_id}, next_commit.value.predecessors);
    const changed = planned.transaction.rewritten;
    try std.testing.expectEqualSlices(u8, op_bytes, changed.operation.bytes);
    try std.testing.expectEqualSlices(u8, view_bytes, changed.view.bytes);
    try std.testing.expectEqualSlices(u8, commit_bytes, changed.commit.bytes);
    try std.testing.expectEqualSlices(u8, checkout_bytes, planned.checkout_bytes.?);

    const reference = input.source;
    input.source = .{ .id = object.root_commit, .commit = commit.Commit.root };
    var from_root = try restore.plan(allocator, input);
    defer from_root.deinit();
    try std.testing.expectEqual(object.root_commit, from_root.source_commit_id);
    try std.testing.expectEqual(target_commit, from_root.after.commit_id);
    try std.testing.expectEqual(target_op, from_root.after.operation_id);

    input.source = input.working;
    var failing: std.testing.FailingAllocator = .init(allocator, .{ .fail_index = 0 });
    var unchanged = try restore.plan(failing.allocator(), input);
    defer unchanged.deinit();
    try std.testing.expectEqual(.unchanged, std.meta.activeTag(unchanged.transaction));
    try std.testing.expectEqual(unchanged.before, unchanged.after);
    try std.testing.expectEqual(null, unchanged.checkout_bytes);
    try std.testing.expectEqual(@as(usize, 0), unchanged.parent_positions.len);
    try std.testing.expect(!failing.has_induced_failure);
    input.source = reference;

    var invalid = input;
    invalid.source.commit.description = "forged object";
    try std.testing.expectError(error.ObjectIdentityMismatch, restore.plan(allocator, invalid));
    invalid = input;
    invalid.source.commit.root_trees = &.{ @splat(1), @splat(2), @splat(3) };
    try std.testing.expectError(error.RequiresResolvedSourceTree, restore.plan(allocator, invalid));
    invalid = input;
    invalid.working.commit.root_trees = &.{ @splat(1), @splat(2), @splat(3) };
    try std.testing.expectError(error.RequiresResolvedWorkingTree, restore.plan(allocator, invalid));
    invalid = input;
    invalid.checkout.operation_id = object.root_commit;
    try std.testing.expectError(error.CheckoutNeedsRefresh, restore.plan(allocator, invalid));
    invalid = input;
    invalid.operation_heads = &.{ op_id, object.root_commit };
    try std.testing.expectError(error.RequiresOperationReconciliation, restore.plan(allocator, invalid));
    invalid = input;
    invalid.view.head_ids = &.{ &old_commit_id, &source_id };
    invalid.operation.view_id = invalid.view.contentHash();
    invalid.operation_id = invalid.operation.contentHash();
    invalid.checkout.operation_id = invalid.operation_id;
    invalid.operation_heads = &.{invalid.operation_id};
    var separate_heads = try restore.plan(allocator, invalid);
    defer separate_heads.deinit();
    var restored_view = try op_store.decodeView(allocator, separate_heads.transaction.rewritten.view.bytes, .{});
    defer restored_view.deinit();
    try std.testing.expectEqual(@as(usize, 2), restored_view.value.head_ids.len);
    try std.testing.expectEqualSlices(u8, &separate_heads.after.commit_id, restored_view.value.workspaceCommit("default").?);
    try std.testing.expect(for (restored_view.value.head_ids) |id| {
        if (std.mem.eql(u8, id, &source_id)) break true;
    } else false);

    invalid.view.head_ids = &.{ &old_commit_id, &object.root_commit };
    invalid.operation.view_id = invalid.view.contentHash();
    invalid.operation_id = invalid.operation.contentHash();
    invalid.checkout.operation_id = invalid.operation_id;
    invalid.operation_heads = &.{invalid.operation_id};
    try std.testing.expectError(error.RequiresCommitHeadReconciliation, restore.plan(allocator, invalid));

    var source_index = try compact.initial(allocator, source_id, source_commit.value.change_id);
    defer source_index.deinit();
    const source_view = try index.decode(source_index.segment_bytes.?, null, source_index.segment_id);
    var wrong_graph = try compact.compactAppend(allocator, &source_view, old_commit_id, old_commit.value.change_id, &.{1});
    defer wrong_graph.deinit();
    const parent_mismatch = try index.decode(wrong_graph.segment_bytes.?, null, wrong_graph.segment_id);
    invalid = input;
    invalid.commit_index = &parent_mismatch;
    try std.testing.expectError(error.CommitIndexMismatch, restore.plan(allocator, invalid));
}

fn bytes(owner: std.mem.Allocator, hex: []const u8) ![]const u8 {
    const data = try owner.alloc(u8, hex.len / 2);
    errdefer owner.free(data);
    return std.fmt.hexToBytes(data, hex);
}
