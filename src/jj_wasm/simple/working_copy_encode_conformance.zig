// SPDX-License-Identifier: Apache-2.0
//! Pinned WASI metadata and independently constructed Prost wire fixtures.
const std = @import("std");
const encoder = @import("working_copy_encode.zig");
const working_copy = @import("working_copy.zig");
const object = @import("object.zig");
const allocator = std.testing.allocator;

const wasi_checkout = hexFixture(
    "1240a0e60ef0ffaa648646eefaf194bc62769b023c1aa5849b7d8eea0c6fe244d6a4f894c4a0e0539de22637be9efc23965619a1b2da5b0b368b40fc88f471aec3ee1a0764656661756c74",
);
const wasi_tree = hexFixture(
    "12160a096e6f7465732e747874120908f49db0b6a63410061a020a002a40288217051fe21670ab59ffc64cc4830cab56bc28ed04b04ccecdbbcc6e83e5f44b30a017a628e14707c5a40959c4c5232092b3f43b6ca417252d08c56660b9bf3001",
);

fn hexFixture(comptime input: []const u8) [input.len / 2]u8 {
    return comptime fixture: {
        var bytes: [input.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&bytes, input) catch @compileError("invalid pinned hex fixture");
        break :fixture bytes;
    };
}

test "pinned WASI workspace and single-file snapshot metadata re-encode byte for byte" {
    var snapshot = try working_copy.decodeSnapshot(allocator, &wasi_checkout, &wasi_tree);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("default", snapshot.value.checkout.workspace_name.value);
    try std.testing.expectEqual(@as(usize, 1), snapshot.value.tree_state.file_states.len);
    try std.testing.expectEqualStrings("notes.txt", snapshot.value.tree_state.file_states[0].path.value);
    try std.testing.expectEqual(@as(u64, 6), snapshot.value.tree_state.file_states[0].state.size);
    const checkout = try encoder.encodeCheckout(allocator, snapshot.value.checkout);
    defer allocator.free(checkout);
    const tree = try encoder.encodeTreeState(allocator, snapshot.value.tree_state);
    defer allocator.free(tree);
    try std.testing.expectEqualSlices(u8, &wasi_checkout, checkout);
    try std.testing.expectEqualSlices(u8, &wasi_tree, tree);
}

test "canonical resolved metadata materializes the legacy checkout and sparse defaults" {
    const operation: working_copy.OperationId = @splat(0);
    const old_checkout = "\x12\x40" ++ operation;
    const old_tree = "\x0a\x40" ++ object.empty_tree;
    var snapshot = try working_copy.decodeSnapshot(allocator, old_checkout, old_tree);
    defer snapshot.deinit();
    const checkout = try encoder.encodeCheckout(allocator, snapshot.value.checkout);
    defer allocator.free(checkout);
    const tree = try encoder.encodeTreeState(allocator, snapshot.value.tree_state);
    defer allocator.free(tree);
    try std.testing.expectEqualSlices(u8, old_checkout ++ "\x1a\x07default", checkout);
    try std.testing.expectEqualSlices(u8, "\x1a\x02\x0a\x00\x2a\x40" ++ object.empty_tree ++ "\x30\x01", tree);
    var reread = try working_copy.decodeSnapshot(allocator, checkout, tree);
    defer reread.deinit();
    try std.testing.expectEqualDeep(snapshot.value, reread.value);
}

test "conflicted current state preserves alternating roots, labels, file states and exact field presence" {
    const left: working_copy.TreeId = @splat(1);
    const ancestor: working_copy.TreeId = @splat(2);
    const right: working_copy.TreeId = @splat(3);
    const state: working_copy.TreeState = .{
        .root = .{ .tree_ids = &.{ left, ancestor, right }, .conflict_labels = &.{ "main", "", "feature" } },
        .file_states = &.{
            .{ .path = .{ .value = "dir/file" }, .state = .{
                .mtime_millis_since_epoch = -4,
                .size = std.math.maxInt(u64),
                .file_type = .{ .normal = .{ .executable = true } },
                .materialized_conflict_data = .{ .conflict_marker_len = 9 },
            } },
            .{ .path = .{ .value = "dir\x00FF" }, .state = .{
                .file_type = .git_submodule,
                .materialized_conflict_data = .{},
            } },
            .{ .path = .{ .value = "dir-x" }, .state = .{} },
            .{ .path = .{ .value = "link" }, .state = .{ .file_type = .symlink } },
        },
        .sparse_patterns = &.{ .root, .{ .value = "dir" }, .{ .value = "dir\x00FF" } },
        .watchman_clock = .{ .unix_timestamp = -2 },
    };
    const rows = hexFixture(
        "12280a086469722f66696c65121c08fcffffffffffffffff0110ffffffffffffffffff0118022a020809" ++
            "120e0a06646972004646120418042a0012090a056469722d781200120a0a046c696e6b12021801" ++
            "1a0f0a000a036469720a06646972004646220b10feffffffffffffffff01",
    );
    const expected = rows ++ "\x2a\x40".* ++ left ++ "\x2a\x40".* ++ ancestor ++ "\x2a\x40".* ++ right ++
        "\x30\x01\x3a\x04main\x3a\x00\x3a\x07feature".*;
    const tree = try encoder.encodeTreeState(allocator, state);
    defer allocator.free(tree);
    try std.testing.expectEqualSlices(u8, &expected, tree);
    var decoded = try working_copy.decodeTreeState(allocator, tree);
    defer decoded.deinit();
    try std.testing.expectEqualDeep(state, decoded.value);
}

test "empty sparse list and Watchman oneof defaults have distinct protobuf representations" {
    const cases = [_]struct { ?working_copy.WatchmanClock, []const u8 }{
        .{ null, "" },
        .{ .empty, "\x22\x00" },
        .{ .{ .string = "" }, "\x22\x02\x0a\x00" },
        .{ .{ .unix_timestamp = 0 }, "\x22\x02\x10\x00" },
        .{ .{ .string = "c:1" }, "\x22\x05\x0a\x03c:1" },
    };
    var state: working_copy.TreeState = .{
        .root = .{ .tree_ids = &.{object.empty_tree}, .conflict_labels = &.{} },
        .file_states = &.{},
        .sparse_patterns = &.{},
        .watchman_clock = null,
    };
    for (cases) |case| {
        state.watchman_clock = case[0];
        const tree = try encoder.encodeTreeState(allocator, state);
        defer allocator.free(tree);
        const expected = try std.mem.concat(allocator, u8, &.{ "\x1a\x00", case[1], "\x2a\x40", &object.empty_tree, "\x30\x01" });
        defer allocator.free(expected);
        try std.testing.expectEqualSlices(u8, expected, tree);
        var decoded = try working_copy.decodeTreeState(allocator, tree);
        defer decoded.deinit();
        try std.testing.expectEqualDeep(state, decoded.value);
    }
}

test "writer bounds and normalization reject metadata the decoder cannot preserve" {
    try std.testing.expectError(error.EncodeCheckout, encoder.encodeCheckout(allocator, .{
        .operation_id = @splat(0),
        .workspace_name = .{ .value = "" },
    }));
    try std.testing.expectError(error.EncodeCheckout, encoder.encodeCheckout(allocator, .{
        .operation_id = @splat(0),
        .workspace_name = .{ .value = "\xff" },
    }));
    var state: working_copy.TreeState = .{
        .root = .{ .tree_ids = &.{}, .conflict_labels = &.{} },
        .file_states = &.{},
        .sparse_patterns = &.{},
        .watchman_clock = null,
    };
    try std.testing.expectError(error.EncodeTreeState, encoder.encodeTreeState(allocator, state));
    state.root = .{ .tree_ids = &.{ object.empty_tree, object.empty_tree }, .conflict_labels = &.{} };
    try std.testing.expectError(error.EncodeTreeState, encoder.encodeTreeState(allocator, state));
    state.root = .{ .tree_ids = &.{ object.empty_tree, object.empty_tree, object.empty_tree }, .conflict_labels = &.{ "", "", "" } };
    try std.testing.expectError(error.EncodeTreeState, encoder.encodeTreeState(allocator, state));
    state.root = .{ .tree_ids = &.{object.empty_tree}, .conflict_labels = &.{"surplus"} };
    try std.testing.expectError(error.EncodeTreeState, encoder.encodeTreeState(allocator, state));
    state.root.conflict_labels = &.{};
    state.watchman_clock = .{ .string = "\xff" };
    try std.testing.expectError(error.EncodeTreeState, encoder.encodeTreeState(allocator, state));
    state.watchman_clock = null;
    state.sparse_patterns = &.{.{ .value = "../outside" }};
    try std.testing.expectError(error.InvalidRepoPath, encoder.encodeTreeState(allocator, state));
    state.sparse_patterns = &.{.{ .value = "invalid\x00ff" }};
    try std.testing.expectError(error.InvalidRepoPath, encoder.encodeTreeState(allocator, state));
    state.sparse_patterns = &.{};
    state.file_states = &.{.{ .path = .root, .state = .{} }};
    try std.testing.expectError(error.InvalidRepoPath, encoder.encodeTreeState(allocator, state));
    state.file_states = &.{
        .{ .path = .{ .value = "dir\x00FF" }, .state = .{} },
        .{ .path = .{ .value = "dir/file" }, .state = .{} },
    };
    try std.testing.expectError(error.EncodeTreeState, encoder.encodeTreeState(allocator, state));
    state.file_states = &.{ state.file_states[0], state.file_states[0] };
    try std.testing.expectError(error.EncodeTreeState, encoder.encodeTreeState(allocator, state));
    state.file_states = &.{};
    const many = try allocator.alloc(working_copy.TreeId, working_copy.max_merge_terms + 2);
    defer allocator.free(many);
    @memset(many, object.empty_tree);
    state.root.tree_ids = many;
    try std.testing.expectError(error.MetadataLimit, encoder.encodeTreeState(allocator, state));
}

test "working-copy encoder releases ownership on allocator failures" {
    const Harness = struct {
        fn run(gpa: std.mem.Allocator) !void {
            var fixture = try working_copy.decodeSnapshot(gpa, &wasi_checkout, &wasi_tree);
            defer fixture.deinit();
            const checkout = try encoder.encodeCheckout(gpa, fixture.value.checkout);
            defer gpa.free(checkout);
            const tree = try encoder.encodeTreeState(gpa, fixture.value.tree_state);
            defer gpa.free(tree);
            try std.testing.expectEqualSlices(u8, &wasi_checkout, checkout);
            try std.testing.expectEqualSlices(u8, &wasi_tree, tree);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Harness.run, .{});
}
