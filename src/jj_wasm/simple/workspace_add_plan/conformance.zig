// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const add = @import("../workspace_add_plan.zig");
const commits = @import("../commit.zig");
const compact = @import("../index_compact.zig");
const index = @import("../commit_index.zig");
const object = @import("../object.zig");
const op_store = @import("../op_store.zig");
const working = @import("../working_copy.zig");
const allocator = std.testing.allocator;

const Oracle = struct {
    before: Record,
    registration: Record,
    initial: Record,
    pointer: []const u8,
    workspaceIndex: []const u8,
    workspaceName: []const u8,

    const Record = struct {
        operationId: []const u8,
        viewId: []const u8,
        commitId: []const u8,
        operation: []const u8,
        view: []const u8,
        commit: []const u8,
        parent: []const u8,
        checkout: ?[]const u8 = null,
        indexId: ?[]const u8 = null,
        index: ?[]const u8 = null,
        workspaceIndex: ?[]const u8 = null,
        treeState: ?[]const u8 = null,
    };
};

// Disposable WASI repository from Smithers 22e35152356d, initialized at
// /repo. Snapshot source-notes.txt containing "source workspace content\n",
// then add /repo/lane with the workspace name lane-.
test "workspace add stages both pinned WASI operations byte for byte" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const expected = try std.json.parseFromSlice(Oracle, scratch, @embedFile("wasi-add.json"), .{});
    defer expected.deinit();
    const oracle = expected.value;
    const head = try object.parseId(oracle.before.operationId);
    const source_id = try object.parseId(oracle.before.commitId);
    var source = try commits.readCommit(scratch, source_id, try bytes(scratch, oracle.before.commit));
    defer source.deinit();
    var operation = try op_store.decodeOperation(scratch, try bytes(scratch, oracle.before.operation));
    defer operation.deinit();
    var view = try op_store.decodeView(scratch, try bytes(scratch, oracle.before.view), .{});
    defer view.deinit();
    var checkout = try working.decodeCheckout(scratch, try bytes(scratch, oracle.before.checkout.?));
    defer checkout.deinit();
    var registry = try working.decodeWorkspaceIndex(scratch, try bytes(scratch, oracle.before.workspaceIndex.?));
    defer registry.deinit();
    const graph = try index.decode(try bytes(scratch, oracle.before.index.?), null, try object.parseId(oracle.before.indexId.?));

    const input: add.Input = .{
        .operation_id = head,
        .operation = operation.value,
        .view = view.value,
        .operation_heads = &.{head},
        .source_checkout = checkout.value,
        .source_working = .{ .id = source_id, .commit = source.value },
        .commit_index = &graph,
        .workspace_index = registry.value,
        .name = .{ .value = oracle.workspaceName },
        .repo_path = "/repo/.jj/repo",
        .destination = "/repo/lane",
        .registration = try stepInput(scratch, oracle.registration),
        .initial = try stepInput(scratch, oracle.initial),
    };
    var plan = try add.plan(allocator, input);
    defer plan.deinit();
    try std.testing.expectEqual(head, plan.base_operation_id);
    try std.testing.expectEqual(source_id, plan.source_commit_id);
    try std.testing.expectEqualStrings("lane-", plan.workspace_name.value);
    try std.testing.expectEqualStrings(try bytes(scratch, oracle.pointer), plan.repo_pointer_bytes);
    try std.testing.expectEqualSlices(u8, try bytes(scratch, oracle.workspaceIndex), plan.workspace_index_bytes);
    try expectBoundary(scratch, oracle.registration, plan.registration);
    try expectBoundary(scratch, oracle.initial, plan.initial);
    try std.testing.expectEqualStrings(try bytes(scratch, oracle.initial.checkout.?), plan.initial.checkout_bytes);
    try std.testing.expectEqualStrings(try bytes(scratch, oracle.initial.treeState.?), plan.initial.tree_state_bytes.?);
    try std.testing.expectEqualStrings(plan.registration.tree_state_bytes.?, plan.initial.tree_state_bytes.?);
    try std.testing.expectEqual(object.empty_tree, plan.registration.tree_id);
    try std.testing.expectEqual(object.empty_tree, plan.initial.tree_id);
    try std.testing.expectEqual([1]index.Position{0}, plan.registration.parent_positions);
    try std.testing.expectEqual([1]index.Position{0}, plan.initial.parent_positions);

    var registered = try working.decodeCheckout(scratch, plan.registration.checkout_bytes);
    defer registered.deinit();
    try std.testing.expectEqual(plan.registration.operation.id, registered.value.operation_id);
    var stage_view = try op_store.decodeView(scratch, plan.initial.view.bytes, .{});
    defer stage_view.deinit();
    try std.testing.expectEqualSlices(u8, &source_id, stage_view.value.workspaceCommit("default").?);
    try std.testing.expectEqualSlices(u8, &plan.initial.commit.id, stage_view.value.workspaceCommit("lane-").?);
    for (stage_view.value.head_ids) |id| {
        try std.testing.expect(!std.mem.eql(u8, id, &plan.registration.commit.id));
    }

    try std.testing.checkAllAllocationFailures(allocator, allocationProbe, .{input});
}

test "workspace add uses the source parent tree and preserves normalized existing heads" {
    const root_id = object.root_commit;
    const parent_tree: object.Id = @splat(17);
    const working_tree: object.Id = @splat(18);
    const parent: commits.Commit = .{
        .parents = &.{root_id},
        .root_trees = &.{parent_tree},
        .change_id = @splat(1),
        .description = "parent",
    };
    const parent_id = try parent.contentHash(allocator);
    const source: commits.Commit = .{
        .parents = &.{parent_id},
        .root_trees = &.{working_tree},
        .change_id = @splat(2),
    };
    const source_id = try source.contentHash(allocator);
    const other: commits.Commit = .{
        .parents = &.{root_id},
        .root_trees = &.{object.empty_tree},
        .change_id = @splat(3),
    };
    const other_id = try other.contentHash(allocator);
    var one = try compact.initial(allocator, parent_id, parent.change_id);
    defer one.deinit();
    const parent_index = try index.decode(one.segment_bytes.?, null, one.segment_id);
    var two = try compact.compactAppend(allocator, &parent_index, source_id, source.change_id, &.{1});
    defer two.deinit();
    const source_index = try index.decode(two.segment_bytes.?, null, two.segment_id);
    var three = try compact.compactAppend(allocator, &source_index, other_id, other.change_id, &.{0});
    defer three.deinit();
    const graph = try index.decode(three.segment_bytes.?, null, three.segment_id);

    const heads: [2][]const u8 = if (std.mem.order(u8, &source_id, &other_id) == .lt)
        .{ &source_id, &other_id }
    else
        .{ &other_id, &source_id };
    const view: op_store.View = .{
        .head_ids = &heads,
        .wc_commit_ids = &.{
            .{ .name = "alt", .value = &other_id },
            .{ .name = "default", .value = &source_id },
        },
        .local_bookmarks = &.{.{ .name = "keep", .value = .{ .terms = &.{&parent_id} } }},
        .local_tags = &.{.{ .name = "persist", .value = .{ .terms = &.{&source_id} } }},
    };
    const operation: op_store.Operation = .{
        .view_id = view.contentHash(),
        .parents = &.{op_store.root_operation_id},
        .commit_predecessors = &.{},
    };
    const head = operation.contentHash();
    var input: add.Input = .{
        .operation_id = head,
        .operation = operation,
        .view = view,
        .operation_heads = &.{head},
        .source_checkout = .{ .operation_id = head, .workspace_name = .default },
        .source_working = .{ .id = source_id, .commit = source },
        .parent = .{ .id = parent_id, .commit = parent },
        .commit_index = &graph,
        .workspace_index = .{ .workspaces = &.{
            .{ .name = .default, .path = "../.." },
            .{ .name = .{ .value = "alt" }, .path = "../../old" },
        } },
        .name = .{ .value = "alpha" },
        .repo_path = "/workspace/.jj/repo",
        .destination = "/workspace/new",
        .registration = syntheticStep(4),
        .initial = syntheticStep(5),
    };

    var plan = try add.plan(allocator, input);
    defer plan.deinit();
    try std.testing.expectEqual(parent_tree, plan.initial.tree_id);
    try std.testing.expectEqual([1]index.Position{1}, plan.initial.parent_positions);
    try std.testing.expectEqual(null, plan.initial.tree_state_bytes);
    try std.testing.expectEqual(object.empty_tree, plan.registration.tree_id);
    try std.testing.expect(plan.registration.tree_state_bytes != null);
    var initial = try commits.readCommit(allocator, plan.initial.commit.id, plan.initial.commit.bytes);
    defer initial.deinit();
    try std.testing.expectEqualSlices(object.Id, &.{parent_id}, initial.value.parents);
    try std.testing.expectEqualSlices(object.Id, &.{parent_tree}, initial.value.root_trees);
    try std.testing.expectEqual(@as(usize, 0), initial.value.predecessors.len);
    var initial_view = try op_store.decodeView(allocator, plan.initial.view.bytes, .{});
    defer initial_view.deinit();
    try std.testing.expectEqual(@as(usize, 3), initial_view.value.head_ids.len);
    try std.testing.expectEqual(@as(usize, 3), initial_view.value.wc_commit_ids.len);
    try std.testing.expectEqualSlices(u8, &other_id, initial_view.value.workspaceCommit("alt").?);
    try std.testing.expectEqualSlices(u8, &source_id, initial_view.value.workspaceCommit("default").?);
    try std.testing.expectEqualSlices(u8, &plan.initial.commit.id, initial_view.value.workspaceCommit("alpha").?);
    try std.testing.expectEqualSlices(u8, &parent_id, initial_view.value.local_bookmarks[0].value.normalId().?);
    try std.testing.expectEqualSlices(u8, &source_id, initial_view.value.local_tags[0].value.normalId().?);
    var registry = try working.decodeWorkspaceIndex(allocator, plan.workspace_index_bytes);
    defer registry.deinit();
    try std.testing.expectEqualStrings("alpha", registry.value.workspaces[0].name.value);
    try std.testing.expectEqualStrings("../../new", registry.value.workspaces[0].path);

    input.parent = null;
    try std.testing.expectError(error.ParentCommitRequired, add.plan(allocator, input));
    input.parent = .{ .id = other_id, .commit = other };
    try std.testing.expectError(error.ParentCommitMismatch, add.plan(allocator, input));
    input.parent = .{ .id = parent_id, .commit = parent };
    input.parent.?.commit.root_trees = &.{ @splat(1), @splat(2), @splat(3) };
    try std.testing.expectError(error.RequiresResolvedParentTree, add.plan(allocator, input));
    input.parent = .{ .id = parent_id, .commit = parent };
    input.name = .{ .value = "alt" };
    try std.testing.expectError(error.WorkspaceAlreadyExists, add.plan(allocator, input));
    input.name = .{ .value = "alpha" };
    input.destination = "/workspace/old";
    try std.testing.expectError(error.DestinationAlreadyRegistered, add.plan(allocator, input));
    input.destination = "/workspace/.JJ/target";
    try std.testing.expectError(error.InvalidDestination, add.plan(allocator, input));
    input.destination = "/workspace/../target";
    try std.testing.expectError(error.InvalidDestination, add.plan(allocator, input));
    input.destination = "/workspace/new";
    input.registration = syntheticStep(2);
    try std.testing.expectError(error.ChangeIdCollision, add.plan(allocator, input));
    input.registration = syntheticStep(5);
    try std.testing.expectError(error.ChangeIdCollision, add.plan(allocator, input));
    input.registration = syntheticStep(4);
    input.source_checkout.operation_id = op_store.root_operation_id;
    try std.testing.expectError(error.CheckoutNeedsRefresh, add.plan(allocator, input));
    input.source_checkout.operation_id = head;
    input.operation_heads = &.{ head, op_store.root_operation_id };
    try std.testing.expectError(error.RequiresOperationReconciliation, add.plan(allocator, input));

    input.view.head_ids = &.{ &source_id, &parent_id, &other_id };
    input.operation.view_id = input.view.contentHash();
    input.operation_id = input.operation.contentHash();
    input.operation_heads = &.{input.operation_id};
    input.source_checkout.operation_id = input.operation_id;
    try std.testing.expectError(error.RequiresCommitHeadReconciliation, add.plan(allocator, input));
}

fn syntheticStep(marker: u8) add.StepInput {
    return .{
        .change_id = @splat(marker),
        .signature = .{ .name = "Flows", .email = "flows@localhost" },
        .timing = .{ .start_time = .{}, .end_time = .{}, .hostname = "flows", .username = "flows" },
    };
}

fn stepInput(owner: std.mem.Allocator, record: Oracle.Record) !add.StepInput {
    var commit = try commits.readCommit(owner, try object.parseId(record.commitId), try bytes(owner, record.commit));
    defer commit.deinit();
    var op = try op_store.decodeOperation(owner, try bytes(owner, record.operation));
    defer op.deinit();
    const metadata = op.value.metadata;
    const signature = commit.value.committer;
    const copy: commits.Signature = .{
        .name = try owner.dupe(u8, signature.name),
        .email = try owner.dupe(u8, signature.email),
        .timestamp = signature.timestamp,
    };
    const hostname = try owner.dupe(u8, metadata.hostname);
    const username = try owner.dupe(u8, metadata.username);
    return .{
        .change_id = commit.value.change_id,
        .signature = copy,
        .timing = .{
            .start_time = metadata.start_time,
            .end_time = metadata.end_time,
            .hostname = hostname,
            .username = username,
        },
    };
}

fn expectBoundary(owner: std.mem.Allocator, record: Oracle.Record, actual: add.Boundary) !void {
    try std.testing.expectEqual(try object.parseId(record.commitId), actual.commit.id);
    try std.testing.expectEqual(try object.parseId(record.viewId), actual.view.id);
    try std.testing.expectEqual(try object.parseId(record.operationId), actual.operation.id);
    try std.testing.expectEqualSlices(u8, try bytes(owner, record.commit), actual.commit.bytes);
    try std.testing.expectEqualSlices(u8, try bytes(owner, record.view), actual.view.bytes);
    try std.testing.expectEqualSlices(u8, try bytes(owner, record.operation), actual.operation.bytes);
}

fn allocationProbe(failing: std.mem.Allocator, input: add.Input) !void {
    var plan = try add.plan(failing, input);
    defer plan.deinit();
}

fn bytes(owner: std.mem.Allocator, hex: []const u8) ![]const u8 {
    const data = try owner.alloc(u8, hex.len / 2);
    errdefer owner.free(data);
    return std.fmt.hexToBytes(data, hex);
}
