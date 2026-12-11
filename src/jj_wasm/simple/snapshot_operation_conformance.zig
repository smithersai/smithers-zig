// SPDX-License-Identifier: Apache-2.0
//! Pinned WASI snapshot oracle and pure transaction admission fixtures.
const std = @import("std");
const snapshot = @import("snapshot_operation.zig");
const object = @import("object.zig");
const commit = @import("commit.zig");
const op_store = @import("op_store.zig");
const op_model = @import("op_store/model.zig");
const Allocator = std.mem.Allocator;
const Id = object.Id;
const allocator = std.testing.allocator;

const Oracle = struct {
    previous: [3][3][]const u8,
    next: [3][3][]const u8,
    snapshot: struct { commitId: []const u8, changeId: []const u8, operationId: []const u8 },

    fn load(owner: Allocator) !std.json.Parsed(Oracle) {
        return std.json.parseFromSlice(Oracle, owner, @embedFile("snapshot_operation_oracle.json"), .{});
    }

    fn objectBytes(row: [3][]const u8, owner: Allocator, kind: []const u8) !snapshot.EncodedObject {
        try std.testing.expectEqualStrings(kind, row[0]);
        const id = try object.parseId(row[1]);
        const bytes = try owner.alloc(u8, row[2].len / 2);
        errdefer owner.free(bytes);
        _ = try std.fmt.hexToBytes(bytes, row[2]);
        return .{ .id = id, .bytes = bytes };
    }
};

const Index = struct {
    ids: []const Id,

    fn provider(index: *const Index) snapshot.CommitIndex {
        return .{ .context = index, .contains = contains };
    }

    fn contains(context: ?*const anyopaque, id: Id) bool {
        const index: *const Index = @ptrCast(@alignCast(context.?));
        for (index.ids) |candidate| {
            if (std.mem.eql(u8, &candidate, &id)) return true;
        }
        return false;
    }
};

test "snapshot replacement matches all three pinned WASI objects and preserves the change identity" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const oracle = try Oracle.load(scratch);
    defer oracle.deinit();
    const prior_op = try Oracle.objectBytes(oracle.value.previous[0], scratch, "operations");
    const prior_view = try Oracle.objectBytes(oracle.value.previous[1], scratch, "views");
    const prior_commit = try Oracle.objectBytes(oracle.value.previous[2], scratch, "commits");
    const next_commit = try Oracle.objectBytes(oracle.value.next[0], scratch, "commits");
    const next_op = try Oracle.objectBytes(oracle.value.next[1], scratch, "operations");
    const next_view = try Oracle.objectBytes(oracle.value.next[2], scratch, "views");
    var current_operation = try op_store.decodeOperation(scratch, prior_op.bytes);
    defer current_operation.deinit();
    var current_view = try op_store.decodeView(scratch, prior_view.bytes, .{});
    defer current_view.deinit();
    var current_commit = try commit.readCommit(scratch, prior_commit.id, prior_commit.bytes);
    defer current_commit.deinit();
    var expected_operation = try op_store.decodeOperation(scratch, next_op.bytes);
    defer expected_operation.deinit();
    var expected_commit = try commit.readCommit(scratch, next_commit.id, next_commit.bytes);
    defer expected_commit.deinit();
    const checkout_bytes = try std.mem.concat(scratch, u8, &.{ "\x12\x40", &prior_op.id, "\x1a\x07default" });
    const working_copy = @import("working_copy.zig");
    var checkout = try working_copy.decodeCheckout(scratch, checkout_bytes);
    defer checkout.deinit();
    const index: Index = .{ .ids = &.{ object.root_commit, prior_commit.id } };
    const metadata = expected_operation.value.metadata;
    var input: snapshot.Input = .{
        .operation_id = prior_op.id,
        .operation = current_operation.value,
        .view = current_view.value,
        .operation_heads = &.{prior_op.id},
        .checkout = checkout.value,
        .working_commit_id = prior_commit.id,
        .working_commit = current_commit.value,
        .candidate_tree = expected_commit.value.root_trees[0],
        .metadata = .{
            .committer = expected_commit.value.committer,
            .start_time = metadata.start_time,
            .end_time = metadata.end_time,
            .hostname = metadata.hostname,
            .username = metadata.username,
        },
        .commit_index = index.provider(),
    };
    var result = try snapshot.plan(allocator, input);
    defer result.deinit();
    const rewritten = result.rewritten;
    try std.testing.expectEqual(next_commit.id, rewritten.commit.id);
    try std.testing.expectEqual(next_view.id, rewritten.view.id);
    try std.testing.expectEqual(next_op.id, rewritten.operation.id);
    try std.testing.expectEqualSlices(u8, next_commit.bytes, rewritten.commit.bytes);
    try std.testing.expectEqualSlices(u8, next_view.bytes, rewritten.view.bytes);
    try std.testing.expectEqualSlices(u8, next_op.bytes, rewritten.operation.bytes);
    try std.testing.expectEqualStrings(oracle.value.snapshot.changeId, &rewritten.short_change_id);

    const with_replacement: Index = .{ .ids = &.{ object.root_commit, prior_commit.id, next_commit.id } };
    input.commit_index = with_replacement.provider();
    var retry = try snapshot.plan(allocator, input);
    defer retry.deinit();
    try std.testing.expectEqual(next_commit.id, retry.rewritten.commit.id);
    try std.testing.expectEqualSlices(u8, next_op.bytes, retry.rewritten.operation.bytes);
    input.candidate_tree = current_commit.value.root_trees[0];
    var failing: std.testing.FailingAllocator = .init(allocator, .{ .fail_index = 0 });
    var unchanged = try snapshot.plan(failing.allocator(), input);
    defer unchanged.deinit();
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(prior_commit.id, unchanged.unchanged.commit_id);
    try std.testing.expectEqual(prior_op.id, unchanged.unchanged.operation_id);
    try std.testing.expectEqual(prior_view.id, unchanged.unchanged.view_id);
    try std.testing.expectEqualStrings(oracle.value.snapshot.changeId, &unchanged.unchanged.short_change_id);
}

const actor: commit.Signature = .{ .name = "Flows", .email = "flows@localhost", .timestamp = .{ .millis = 9876, .offset_minutes = -60 } };
const timing: snapshot.Metadata = .{
    .committer = actor,
    .start_time = .{ .millis_since_epoch = 9000 },
    .end_time = .{ .millis_since_epoch = 9600 },
    .hostname = "synthetic",
    .username = "flows",
};
const new_tree: Id = @splat(0xaa);
const other_tree: Id = @splat(0xbb);
const initial_commit: commit.Commit = .{
    .parents = &.{object.root_commit},
    .predecessors = &.{@as(Id, @splat(0xdd))},
    .root_trees = &.{object.empty_tree},
    .change_id = @splat(5),
    .author = .{ .name = "", .email = actor.email, .timestamp = .{ .millis = 42 } },
};

test "working-copy rewrite advances local bookmarks and keeps independent tag, remote and Git projections" {
    var old = initial_commit;
    old.secure_signature = "synthetic old signature";
    const old_id = try old.contentHash(allocator);
    const target: op_store.RefTarget = .{ .terms = &.{&old_id} };
    const negative: op_store.RefTarget = .{ .terms = &.{ &object.root_commit, &old_id, null } };
    const view: op_store.View = .{
        .head_ids = &.{&old_id},
        .wc_commit_ids = &.{.{ .name = "default", .value = &old_id }},
        .local_bookmarks = &.{
            .{ .name = "advanced", .value = target },
            .{ .name = "negative", .value = negative },
        },
        .local_tags = &.{.{ .name = "tag", .value = target }},
        .remote_views = &.{.{ .name = "origin", .value = .{
            .bookmarks = &.{.{ .name = "remote", .value = .{ .target = target, .state = .tracked } }},
            .tags = &.{.{ .name = "tag", .value = .{ .target = target } }},
        } }},
        .git_refs = &.{.{ .name = "refs/heads/main", .value = target }},
        .git_heads = &.{.{ .name = "default", .value = target }},
    };
    const operation: op_store.Operation = .{
        .view_id = view.contentHash(),
        .parents = &.{op_store.root_operation_id},
        .commit_predecessors = &.{.{ .name = &old_id, .value = &.{&old.predecessors[0]} }},
    };
    const op_id = operation.contentHash();
    const index: Index = .{ .ids = &.{ old_id, object.root_commit } };
    const input: snapshot.Input = .{
        .operation_id = op_id,
        .operation = operation,
        .view = view,
        .operation_heads = &.{op_id},
        .checkout = .{ .operation_id = op_id, .workspace_name = .default },
        .working_commit_id = old_id,
        .working_commit = old,
        .candidate_tree = new_tree,
        .metadata = timing,
        .commit_index = index.provider(),
    };
    var result = try snapshot.plan(allocator, input);
    defer result.deinit();
    const rewritten = result.rewritten;
    var next_view = try op_store.decodeView(allocator, rewritten.view.bytes, .{});
    defer next_view.deinit();
    var next_commit = try commit.readCommit(allocator, rewritten.commit.id, rewritten.commit.bytes);
    defer next_commit.deinit();
    var next_operation = try op_store.decodeOperation(allocator, rewritten.operation.bytes);
    defer next_operation.deinit();
    try std.testing.expectEqualSlices(u8, &rewritten.commit.id, next_view.value.local_bookmarks[0].value.normalId().?);
    try std.testing.expectEqualDeep(negative, next_view.value.local_bookmarks[1].value);
    try std.testing.expectEqualDeep(view.local_tags, next_view.value.local_tags);
    try std.testing.expectEqualDeep(view.remote_views, next_view.value.remote_views);
    try std.testing.expectEqualDeep(view.git_refs, next_view.value.git_refs);
    try std.testing.expectEqualDeep(view.git_heads, next_view.value.git_heads);
    try std.testing.expectEqualSlices(Id, &.{old_id}, next_commit.value.predecessors);
    try std.testing.expectEqualSlices(Id, old.parents, next_commit.value.parents);
    try std.testing.expectEqualDeep(actor, next_commit.value.author);
    try std.testing.expectEqual(null, next_commit.value.secure_signature);
    try std.testing.expectEqualSlices(Id, &.{op_id}, next_operation.value.parents);
    try std.testing.expect(next_operation.value.metadata.is_snapshot);
    try std.testing.expectEqual(null, next_operation.value.metadata.workspace_name);
    try std.testing.expectEqualSlices(u8, &rewritten.commit.id, next_operation.value.commit_predecessors.?[0].name);
    try std.testing.expectEqualSlices(u8, &old_id, next_operation.value.commit_predecessors.?[0].value[0]);
}

test "unsafe observation or rewrite scope returns specific typed refusals" {
    const old_id = try initial_commit.contentHash(allocator);
    const base: op_store.View = .{
        .head_ids = &.{&old_id},
        .wc_commit_ids = &.{.{ .name = "default", .value = &old_id }},
    };
    const operation: op_store.Operation = .{ .view_id = base.contentHash(), .parents = &.{op_store.root_operation_id} };
    const op_id = operation.contentHash();
    const index: Index = .{ .ids = &.{ object.root_commit, old_id } };
    var input: snapshot.Input = .{
        .operation_id = op_id,
        .operation = operation,
        .view = base,
        .operation_heads = &.{op_id},
        .checkout = .{ .operation_id = op_id, .workspace_name = .default },
        .working_commit_id = old_id,
        .working_commit = initial_commit,
        .candidate_tree = new_tree,
        .metadata = timing,
        .commit_index = index.provider(),
    };
    input.operation_heads = &.{ op_id, object.root_commit };
    try std.testing.expectError(error.RequiresOperationReconciliation, snapshot.plan(allocator, input));
    input.operation_heads = &.{object.root_commit};
    try std.testing.expectError(error.OperationHeadMismatch, snapshot.plan(allocator, input));
    input.operation_heads = &.{op_id};
    input.checkout.operation_id = object.root_commit;
    try std.testing.expectError(error.CheckoutNeedsRefresh, snapshot.plan(allocator, input));
    input.checkout.operation_id = op_id;
    input.checkout.workspace_name = .{ .value = "missing" };
    try std.testing.expectError(error.WorkspaceNotFound, snapshot.plan(allocator, input));
    input.checkout.workspace_name = .default;
    input.working_commit_id = other_tree;
    try std.testing.expectError(error.WorkspaceCommitMismatch, snapshot.plan(allocator, input));
    input.working_commit_id = old_id;
    input.operation.metadata.description = "different observed operation";
    try std.testing.expectError(error.ObjectIdentityMismatch, snapshot.plan(allocator, input));
    input.operation = operation;
    const incomplete: Index = .{ .ids = &.{old_id} };
    input.commit_index = incomplete.provider();
    try std.testing.expectError(error.CommitIndexMismatch, snapshot.plan(allocator, input));
    input.commit_index = index.provider();
    input.view.head_ids = &.{ &old_id, &other_tree };
    var current_head: [1]Id = undefined;
    pinView(&input, &current_head);
    try std.testing.expectError(error.RequiresCommitHeadReconciliation, snapshot.plan(allocator, input));
    input.view.head_ids = &.{&other_tree};
    pinView(&input, &current_head);
    try std.testing.expectError(error.WorkingCopyNotHead, snapshot.plan(allocator, input));
    input.view = base;
    input.view.wc_commit_ids = &.{ base.wc_commit_ids[0], .{ .name = "west", .value = &old_id } };
    pinView(&input, &current_head);
    try std.testing.expectError(error.RequiresMultiWorkspaceRewrite, snapshot.plan(allocator, input));
    input.view = base;
    input.view.local_bookmarks = &.{.{ .name = "conflict", .value = .{ .terms = &.{ &old_id, &object.root_commit, null } } }};
    pinView(&input, &current_head);
    try std.testing.expectError(error.RequiresBookmarkMerge, snapshot.plan(allocator, input));
}

fn pinView(input: *snapshot.Input, head: *[1]Id) void {
    input.operation.view_id = input.view.contentHash();
    input.operation_id = input.operation.contentHash();
    input.checkout.operation_id = input.operation_id;
    head[0] = input.operation_id;
    input.operation_heads = head;
}

test "author timestamp reset requires verified non-root parent and respects non-discardable descriptions" {
    var parent = initial_commit;
    parent.change_id = @splat(7);
    parent.root_trees = &.{other_tree};
    const parent_id = try parent.contentHash(allocator);
    var old = initial_commit;
    old.parents = &.{parent_id};
    old.root_trees = parent.root_trees;
    const old_id = try old.contentHash(allocator);
    const view: op_store.View = .{
        .head_ids = &.{&old_id},
        .wc_commit_ids = &.{.{ .name = "default", .value = &old_id }},
    };
    const operation: op_store.Operation = .{ .view_id = view.contentHash(), .parents = &.{op_store.root_operation_id} };
    const op_id = operation.contentHash();
    var index: Index = .{ .ids = &.{ object.root_commit, parent_id, old_id } };
    var input: snapshot.Input = .{
        .operation_id = op_id,
        .operation = operation,
        .view = view,
        .operation_heads = &.{op_id},
        .checkout = .{ .operation_id = op_id, .workspace_name = .default },
        .working_commit_id = old_id,
        .working_commit = old,
        .candidate_tree = new_tree,
        .metadata = timing,
        .commit_index = index.provider(),
    };
    try std.testing.expectError(error.ParentCommitRequired, snapshot.plan(allocator, input));
    input.parent = .{ .id = parent_id, .commit = initial_commit };
    try std.testing.expectError(error.ParentCommitMismatch, snapshot.plan(allocator, input));
    input.parent = .{ .id = parent_id, .commit = parent };
    var result = try snapshot.plan(allocator, input);
    defer result.deinit();
    var new = try commit.decode(allocator, result.rewritten.commit.bytes);
    defer new.deinit();
    try std.testing.expectEqualDeep(actor, new.value.author);
    try std.testing.expectEqualSlices(Id, &.{parent_id}, new.value.parents);
    const Sweep = struct {
        fn run(gpa: Allocator, observation: snapshot.Input) !void {
            var value = try snapshot.plan(gpa, observation);
            defer value.deinit();
            try std.testing.expect(value == .rewritten);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Sweep.run, .{input});

    old.description = "keep original authorship";
    const described_id = try old.contentHash(allocator);
    input.working_commit = old;
    input.working_commit_id = described_id;
    index.ids = &.{ object.root_commit, parent_id, old_id, described_id };
    input.view.head_ids = &.{&described_id};
    input.view.wc_commit_ids = &.{.{ .name = "default", .value = &described_id }};
    input.parent = null;
    var current_head: [1]Id = undefined;
    pinView(&input, &current_head);
    var described = try snapshot.plan(allocator, input);
    defer described.deinit();
    var persisted = try commit.decode(allocator, described.rewritten.commit.bytes);
    defer persisted.deinit();
    try std.testing.expectEqual(@as(i64, 42), persisted.value.author.timestamp.millis);
    try std.testing.expectEqualStrings(actor.name, persisted.value.author.name);
    try std.testing.expectEqualStrings(old.description, persisted.value.description);
}
