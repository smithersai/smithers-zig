// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const op_model = @import("op_store/model.zig");
const commit = @import("commit.zig");
const index = @import("commit_index.zig");
const index_append = @import("index_append.zig");
const registry = @import("workspace_index_write.zig");
const working = @import("working_copy.zig");
const forget = @import("workspace_forget_plan.zig");
const testing = std.testing;
const allocator = testing.allocator;
const base_wire = @embedFile("commit_index/fixtures/wasi-snapshot.segment");
const empty_commit: commit.Commit = .{
    .parents = &.{object.root_commit},
    .root_trees = &.{object.empty_tree},
    .change_id = @splat(0x25),
};

fn parentOperation(view: op_store.View) op_store.Operation {
    return .{ .view_id = view.contentHash(), .parents = &.{op_store.root_operation_id} };
}

fn headsFor(left: *const object.Id, right: *const object.Id) [2][]const u8 {
    return if (std.mem.order(u8, left, right) == .lt) .{ left, right } else .{ right, left };
}

test "workspace forget refuses its selected workspace and treats absent view members as no-ops" {
    const view: op_store.View = .{};
    const operation = parentOperation(view);
    const operation_id = operation.contentHash();
    var input: forget.Input = .{
        .operation_id = operation_id,
        .operation = operation,
        .view = view,
        .operation_heads = &.{operation_id},
        .current_workspace = .default,
        .target = .default,
        .registry_bytes = "\xff",
    };
    try testing.expectError(error.CannotForgetCurrentWorkspace, forget.plan(allocator, input));
    const refusal = try forget.selfRefusalMessage(allocator, .default);
    defer allocator.free(refusal);
    try testing.expectEqualStrings(
        "workspace 'default' is the one at this root; forgetting it would leave no working copy for any operation",
        refusal,
    );
    input.target = .{ .value = "missing" };
    var unchanged = try forget.plan(allocator, input);
    defer unchanged.deinit();
    try testing.expect(unchanged == .unchanged);
    input.operation_heads = &.{};
    try testing.expectError(error.RequiresOperationReconciliation, forget.plan(allocator, input));
}

test "workspace forget abandons an unreferenced empty head and persists Some empty predecessors" {
    const base = try index.decode(base_wire, null, null);
    const retained = base.entryByPosition(2).?.commit_id;
    const target_id = try empty_commit.contentHash(allocator);
    var append = try index_append.build(allocator, &base, target_id, empty_commit.change_id, &.{0});
    defer append.deinit();
    const graph = try index.decode(append.segment_bytes.?, &base, append.segment_id);
    const fresh_heads = headsFor(&retained, &target_id);
    const target: working.WorkspaceName = .{ .value = "-scratch" };
    const workspaces: [2]op_model.Entry([]const u8) = .{
        .{ .name = target.value, .value = &target_id },
        .{ .name = "default", .value = &retained },
    };
    const view: op_store.View = .{
        .head_ids = &fresh_heads,
        .wc_commit_ids = &workspaces,
        .git_heads = &.{
            .{ .name = target.value, .value = .{ .terms = &.{&target_id} } },
            .{ .name = "default", .value = .{ .terms = &.{&retained} } },
        },
    };
    const operation = parentOperation(view);
    const operation_id = operation.contentHash();
    const bytes = try registry.encode(allocator, .{ .workspaces = &.{
        .{ .name = target, .path = "../../other" },
        .{ .name = .default, .path = "../raw\xff" },
    } });
    defer allocator.free(bytes);
    var result = try forget.plan(allocator, .{
        .operation_id = operation_id,
        .operation = operation,
        .view = view,
        .operation_heads = &.{operation_id},
        .current_workspace = .default,
        .target = target,
        .registry_bytes = bytes,
        .metadata = .{ .start_time = .{ .millis_since_epoch = 12 }, .end_time = .{ .millis_since_epoch = 34 }, .hostname = "fixture", .username = "smithers" },
        .evidence = .{ .index = &graph, .target_commit = empty_commit },
    });
    defer result.deinit();
    try testing.expectEqual(@as(?object.Id, target_id), result.changed.abandoned_commit);
    var next_view = try op_store.decodeView(allocator, result.changed.view.bytes, .{});
    defer next_view.deinit();
    try testing.expectEqual(result.changed.view.id, next_view.value.contentHash());
    try testing.expectEqual(@as(usize, 1), next_view.value.head_ids.len);
    try testing.expectEqualSlices(u8, &retained, next_view.value.head_ids[0]);
    try testing.expectEqualSlices(u8, &retained, next_view.value.workspaceCommit("default").?);
    try testing.expectEqual(null, next_view.value.workspaceCommit(target.value));
    try testing.expectEqual(@as(usize, 1), next_view.value.git_heads.len);
    try testing.expectEqualStrings("default", next_view.value.git_heads[0].name);
    var next = try op_store.decodeOperation(allocator, result.changed.operation.bytes);
    defer next.deinit();
    try testing.expectEqual(result.changed.operation.id, next.value.contentHash());
    try testing.expectEqual(result.changed.view.id, next.value.view_id);
    try testing.expectEqualSlices(object.Id, &.{operation_id}, next.value.parents);
    try testing.expectEqual(@as(usize, 0), next.value.commit_predecessors.?.len);
    try testing.expectEqualStrings("forget workspace \"-scratch\"", next.value.metadata.description);
    try testing.expectEqual(@as(i64, 12), next.value.metadata.start_time.millis_since_epoch);
    try testing.expectEqual(@as(i64, 34), next.value.metadata.end_time.millis_since_epoch);
    try testing.expectEqualStrings("fixture", next.value.metadata.hostname);
    try testing.expect(!next.value.metadata.is_snapshot);
    var remaining = try working.decodeWorkspaceIndex(allocator, result.changed.registry_bytes);
    defer remaining.deinit();
    try testing.expectEqual(@as(usize, 1), remaining.value.workspaces.len);
    try testing.expectEqualStrings("../raw\xff", remaining.value.find(.default).?.path);
}

test "workspace forget normalizes visible ancestors and preserves locally referenced heads" {
    const base = try index.decode(base_wire, null, null);
    const target_id = try empty_commit.contentHash(allocator);
    var append = try index_append.build(allocator, &base, target_id, empty_commit.change_id, &.{0});
    defer append.deinit();
    const graph = try index.decode(append.segment_bytes.?, &base, append.segment_id);
    const child_id: object.Id = @splat(0x54);
    var follow = try index_append.build(allocator, &graph, child_id, @splat(0x83), &.{append.position});
    defer follow.deinit();
    const descendants = try index.decode(follow.segment_bytes.?, &graph, follow.segment_id);
    const target: working.WorkspaceName = .{ .value = "west" };
    const workspaces: [2]op_model.Entry([]const u8) = .{
        .{ .name = "default", .value = &child_id },
        .{ .name = target.value, .value = &target_id },
    };
    const existing_heads = headsFor(&target_id, &child_id);
    var view: op_store.View = .{ .head_ids = &existing_heads, .wc_commit_ids = &workspaces };
    var operation = parentOperation(view);
    var operation_id = operation.contentHash();
    var input: forget.Input = .{
        .operation_id = operation_id,
        .operation = operation,
        .view = view,
        .operation_heads = &.{operation_id},
        .current_workspace = .default,
        .target = target,
        .registry_bytes = "",
        .evidence = .{ .index = &descendants, .target_commit = empty_commit },
    };
    var result = try forget.plan(allocator, input);
    defer result.deinit();
    try testing.expectEqual(null, result.changed.abandoned_commit);
    var after = try op_store.decodeView(allocator, result.changed.view.bytes, .{});
    defer after.deinit();
    try testing.expectEqual(@as(usize, 1), after.value.head_ids.len);
    try testing.expectEqualSlices(u8, &child_id, after.value.head_ids[0]);
    try testing.expectEqualStrings("", result.changed.registry_bytes);

    const tag = [_]op_model.Entry(op_store.RefTarget){.{ .name = "keep", .value = .{ .terms = &.{&target_id} } }};
    const retained = base.entryByPosition(2).?.commit_id;
    const heads = headsFor(&target_id, &retained);
    view.head_ids = &heads;
    view.local_tags = &tag;
    view.wc_commit_ids = &.{
        .{ .name = "default", .value = &retained },
        .{ .name = target.value, .value = &target_id },
    };
    operation = parentOperation(view);
    operation_id = operation.contentHash();
    input.operation_id = operation_id;
    input.operation_heads = &.{operation_id};
    input.operation = operation;
    input.view = view;
    var tagged = try forget.plan(allocator, input);
    defer tagged.deinit();
    var tagged_view = try op_store.decodeView(allocator, tagged.changed.view.bytes, .{});
    defer tagged_view.deinit();
    try testing.expectEqual(null, tagged.changed.abandoned_commit);
    try testing.expectEqual(@as(usize, 2), tagged_view.value.head_ids.len);
    try testing.expectEqualSlices(u8, &target_id, tagged_view.value.local_tags[0].value.normalId().?);

    view.local_tags = &.{};
    const other = [_]op_model.Entry([]const u8){
        .{ .name = "default", .value = &target_id },
        .{ .name = target.value, .value = &target_id },
    };
    // Exercise the same proof with each reference independently present.
    for ([_]struct {
        bookmarks: []const op_model.Entry(op_store.RefTarget),
        workspaces: []const op_model.Entry([]const u8),
    }{
        .{ .bookmarks = &tag, .workspaces = view.wc_commit_ids },
        .{ .bookmarks = &.{}, .workspaces = &other },
    }) |protection| {
        view.local_bookmarks = protection.bookmarks;
        view.wc_commit_ids = protection.workspaces;
        operation = parentOperation(view);
        operation_id = operation.contentHash();
        input.operation_id = operation_id;
        input.operation_heads = &.{operation_id};
        input.operation = operation;
        input.view = view;
        var protected = try forget.plan(allocator, input);
        defer protected.deinit();
        try testing.expectEqual(null, protected.changed.abandoned_commit);
        var protected_view = try op_store.decodeView(allocator, protected.changed.view.bytes, .{});
        defer protected_view.deinit();
        try testing.expectEqual(@as(usize, 2), protected_view.value.head_ids.len);
    }
}

test "workspace forget requires authenticated target and parent evidence before abandonment" {
    const base = try index.decode(base_wire, null, null);
    const parent_id = try empty_commit.contentHash(allocator);
    var append = try index_append.build(allocator, &base, parent_id, empty_commit.change_id, &.{0});
    defer append.deinit();
    const ancestor = try index.decode(append.segment_bytes.?, &base, append.segment_id);
    var target_commit = empty_commit;
    target_commit.parents = &.{parent_id};
    target_commit.change_id = @splat(0xa1);
    const target_id = try target_commit.contentHash(allocator);
    var follow = try index_append.build(allocator, &ancestor, target_id, target_commit.change_id, &.{append.position});
    defer follow.deinit();
    const graph = try index.decode(follow.segment_bytes.?, &ancestor, follow.segment_id);
    const view: op_store.View = .{
        .head_ids = &.{&target_id},
        .wc_commit_ids = &.{.{ .name = "west", .value = &target_id }},
    };
    const operation = parentOperation(view);
    const operation_id = operation.contentHash();
    var input: forget.Input = .{
        .operation_id = operation_id,
        .operation = operation,
        .view = view,
        .operation_heads = &.{operation_id},
        .current_workspace = .default,
        .target = .{ .value = "west" },
        .registry_bytes = "",
    };
    try testing.expectError(error.CommitEvidenceRequired, forget.plan(allocator, input));
    input.evidence = .{ .index = &graph, .target_commit = empty_commit };
    try testing.expectError(error.ObjectIdentityMismatch, forget.plan(allocator, input));
    input.evidence.?.target_commit = target_commit;
    try testing.expectError(error.ParentCommitRequired, forget.plan(allocator, input));
    input.evidence.?.parent_commit = .root;
    try testing.expectError(error.ParentCommitMismatch, forget.plan(allocator, input));
    input.evidence.?.has_changed_path_index = true;
    try testing.expectError(error.RequiresChangedPathEvidence, forget.plan(allocator, input));
    input.evidence.?.has_changed_path_index = false;
    input.evidence.?.parent_commit = empty_commit;
    input.head_walk_budget = 1;
    try testing.expectError(error.HeadNormalizationLimit, forget.plan(allocator, input));
    input.head_walk_budget = forget.max_head_walk;
    var result = try forget.plan(allocator, input);
    defer result.deinit();
    try testing.expectEqual(@as(?object.Id, target_id), result.changed.abandoned_commit);
    var after = try op_store.decodeView(allocator, result.changed.view.bytes, .{});
    defer after.deinit();
    try testing.expectEqual(@as(usize, 1), after.value.head_ids.len);
    try testing.expectEqualSlices(u8, &parent_id, after.value.head_ids[0]);
}
