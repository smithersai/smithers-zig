// SPDX-License-Identifier: Apache-2.0
//! Exact pinned WASI init objects and portable metadata fixtures.
const std = @import("std");
const init_plan = @import("init_plan.zig");
const commit = @import("commit.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const working_copy = @import("working_copy.zig");
const Allocator = std.mem.Allocator;
const allocator = std.testing.allocator;

const fixture_input: init_plan.Input = .{
    .change_id = @splat(99),
    .signature = .{ .name = "Flows", .email = "flows@localhost", .timestamp = .{ .millis = 1100, .offset_minutes = -90 } },
    .operation = .{
        .start_time = .{ .millis_since_epoch = 1000, .tz_offset = -90 },
        .end_time = .{ .millis_since_epoch = 1101, .tz_offset = -90 },
        .hostname = "flows",
        .username = "flows",
    },
};

test "embedded init emits byte-identical pinned WASI objects and working-copy metadata" {
    const Oracle = struct { previous: [3][3][]const u8 };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const oracle = try std.json.parseFromSlice(Oracle, scratch, @embedFile("snapshot_operation_oracle.json"), .{ .ignore_unknown_fields = true });
    defer oracle.deinit();
    const expected_operation = try readObject(scratch, oracle.value.previous[0], "operations");
    const expected_view = try readObject(scratch, oracle.value.previous[1], "views");
    const expected_commit = try readObject(scratch, oracle.value.previous[2], "commits");
    var initial_commit = try commit.readCommit(scratch, expected_commit.id, expected_commit.bytes);
    defer initial_commit.deinit();
    var initial_operation = try op_store.decodeOperation(scratch, expected_operation.bytes);
    defer initial_operation.deinit();
    const signature = initial_commit.value.author;
    try std.testing.expectEqualDeep(signature, initial_commit.value.committer);
    const timing = initial_operation.value.metadata;
    var result = try init_plan.plan(allocator, .{
        .change_id = initial_commit.value.change_id,
        .signature = signature,
        .operation = .{
            .start_time = timing.start_time,
            .end_time = timing.end_time,
            .hostname = timing.hostname,
            .username = timing.username,
        },
    });
    defer result.deinit();
    try std.testing.expectEqual(expected_commit.id, result.commit.id);
    try std.testing.expectEqual(expected_view.id, result.view.id);
    try std.testing.expectEqual(expected_operation.id, result.operation.id);
    try std.testing.expectEqualSlices(u8, expected_commit.bytes, result.commit.bytes);
    try std.testing.expectEqualSlices(u8, expected_view.bytes, result.view.bytes);
    try std.testing.expectEqualSlices(u8, expected_operation.bytes, result.operation.bytes);
    try std.testing.expectEqual(object.empty_tree, result.empty_tree.id);
    try std.testing.expectEqualSlices(u8, &.{}, result.empty_tree.bytes);
    const checkout = "\x12\x40".* ++ expected_operation.id ++ "\x1a\x07default".*;
    const tree_state = hexFixture(
        "1a020a002a40482ae5a29fbe856c7272f2071b8b0f0359ee2d89ff392b8a900643fbd0836eccd067b8bf41909e206c90d45d6e7d8b6686b93ecaee5fe1a9060d87b6721013103001",
    );
    const workspace_index = hexFixture("0a100a0764656661756c7412052e2e2f2e2e");
    try std.testing.expectEqualSlices(u8, &checkout, result.checkout);
    try std.testing.expectEqualSlices(u8, &tree_state, result.tree_state);
    try std.testing.expectEqualSlices(u8, &workspace_index, result.workspace_index);
    try std.testing.expectEqual(object.root_commit, result.root_commit_id);
    try std.testing.expectEqual(op_store.root_view_id, result.root_view_id);
    try std.testing.expectEqual(op_store.root_operation_id, result.root_operation_id);
    try std.testing.expect(!std.mem.eql(u8, &result.root_operation_id, &result.operation.id));
    try std.testing.expectEqual(result.operation.id, result.operation_head_id);
    try std.testing.expectEqualStrings("simple_workspace_store", result.layout.type_files[1].bytes);
}

fn readObject(owner: Allocator, row: [3][]const u8, kind: []const u8) !init_plan.EncodedObject {
    try std.testing.expectEqualStrings(kind, row[0]);
    const id = try object.parseId(row[1]);
    const bytes = try owner.alloc(u8, row[2].len / 2);
    errdefer owner.free(bytes);
    _ = try std.fmt.hexToBytes(bytes, row[2]);
    return .{ .id = id, .bytes = bytes };
}

fn hexFixture(comptime input: []const u8) [input.len / 2]u8 {
    return comptime fixture: {
        var bytes: [input.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&bytes, input) catch @compileError("invalid pinned hex fixture");
        break :fixture bytes;
    };
}

test "init wires a non-default workspace through checkout, view and relative workspace registration" {
    var input = fixture_input;
    input.workspace_name = .{ .value = "team--west" };
    var result = try init_plan.plan(allocator, input);
    defer result.deinit();
    var working = try working_copy.decodeSnapshot(allocator, result.checkout, result.tree_state);
    defer working.deinit();
    var workspace_index = try working_copy.decodeWorkspaceIndex(allocator, result.workspace_index);
    defer workspace_index.deinit();
    var view = try op_store.decodeView(allocator, result.view.bytes, .{});
    defer view.deinit();
    var operation = try op_store.decodeOperation(allocator, result.operation.bytes);
    defer operation.deinit();
    var initial = try commit.readCommit(allocator, result.commit.id, result.commit.bytes);
    defer initial.deinit();
    const workspace = input.workspace_name.value;
    try std.testing.expectEqualStrings(workspace, working.value.checkout.workspace_name.value);
    try std.testing.expectEqual(result.operation.id, working.value.checkout.operation_id);
    try std.testing.expectEqualSlices(object.Id, &.{result.empty_tree.id}, working.value.tree_state.root.tree_ids);
    try std.testing.expectEqual(@as(usize, 0), working.value.tree_state.file_states.len);
    try std.testing.expectEqualStrings("", working.value.tree_state.sparse_patterns[0].value);
    try std.testing.expectEqual(null, working.value.tree_state.watchman_clock);
    try std.testing.expectEqualStrings("../..", workspace_index.value.find(input.workspace_name).?.path);
    const root = (try workspace_index.value.resolvePosix(allocator, "/checkout/.jj/repo", input.workspace_name)).?;
    defer allocator.free(root);
    try std.testing.expectEqualStrings("/checkout", root);
    try std.testing.expectEqualSlices(u8, &result.commit.id, view.value.workspaceCommit(workspace).?);
    try std.testing.expectEqual(result.view.id, operation.value.view_id);
    try std.testing.expectEqualSlices(object.Id, &.{result.root_operation_id}, operation.value.readParents());
    try std.testing.expectEqualStrings("add workspace '\"team--west\"'", operation.value.metadata.description);
    try std.testing.expect(!operation.value.metadata.is_snapshot);
    try std.testing.expectEqual(null, operation.value.metadata.workspace_name);
    try std.testing.expectEqualSlices(u8, &result.commit.id, operation.value.commit_predecessors.?[0].name);
    try std.testing.expectEqual(@as(usize, 0), operation.value.commit_predecessors.?[0].value.len);
    try std.testing.expectEqualSlices(object.Id, &.{result.root_commit_id}, initial.value.parents);
    try std.testing.expectEqual(@as(usize, 0), initial.value.predecessors.len);
    try std.testing.expectEqualDeep(input.signature, initial.value.author);
    try std.testing.expectEqualDeep(initial.value.author, initial.value.committer);
    try std.testing.expectEqualStrings(&initial.value.shortChangeId(), &result.short_change_id);
}

test "init rejects workspace names outside the pinned adapter alphabet before allocation" {
    for ([_][]const u8{ "", ".hidden", "a/b", "with space", "bad\x00name", "s\xc3\xa3o" }) |name| {
        var input = fixture_input;
        input.workspace_name = .{ .value = name };
        var failing: std.testing.FailingAllocator = .init(allocator, .{ .fail_index = 0 });
        try std.testing.expectError(error.InvalidWorkspaceName, init_plan.plan(failing.allocator(), input));
        try std.testing.expect(!failing.has_induced_failure);
    }
}

test "init plan frees all object and metadata buffers under allocator failure" {
    const Harness = struct {
        fn run(gpa: Allocator) !void {
            var result = try init_plan.plan(gpa, fixture_input);
            defer result.deinit();
            try std.testing.expectEqual(result.operation.id, result.operation_head_id);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Harness.run, .{});
}
