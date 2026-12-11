// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const object = @import("../object.zig");
const proto = @import("../proto.zig");
const codec = @import("../working_copy.zig");

test "Jujutsu working-copy legacy checkout, root tree ID and sparse defaults" {
    const allocator = std.testing.allocator;
    const operation: codec.OperationId = @splat(0);
    const checkout = "\x12\x40" ++ operation;
    const tree = "\x0a\x40" ++ object.empty_tree;
    var snapshot = try codec.decodeSnapshot(allocator, checkout, tree);
    defer snapshot.deinit();
    try std.testing.expectEqual(operation, snapshot.value.checkout.operation_id);
    try std.testing.expectEqualStrings("default", snapshot.value.checkout.workspace_name.value);
    try std.testing.expectEqualSlices(codec.TreeId, &.{object.empty_tree}, snapshot.value.tree_state.root.tree_ids);
    try std.testing.expectEqual(@as(usize, 0), snapshot.value.tree_state.root.conflict_labels.len);
    try std.testing.expectEqual(@as(usize, 0), snapshot.value.tree_state.file_states.len);
    try std.testing.expectEqual(@as(usize, 1), snapshot.value.tree_state.sparse_patterns.len);
    try std.testing.expectEqualStrings("", snapshot.value.tree_state.sparse_patterns[0].value);
    try std.testing.expectEqual(null, snapshot.value.tree_state.watchman_clock);

    var explicit = try codec.decodeTreeState(allocator, tree ++ "\x1a\x00\x22\x00");
    defer explicit.deinit();
    try std.testing.expectEqual(@as(usize, 0), explicit.value.sparse_patterns.len);
    try std.testing.expectEqual(codec.WatchmanClock.empty, explicit.value.watchman_clock.?);
}

test "Jujutsu working-copy merged roots, embedded message merging and path order" {
    const allocator = std.testing.allocator;
    const left: codec.TreeId = @splat(1);
    const base: codec.TreeId = @splat(2);
    const right: codec.TreeId = @splat(3);
    var tree = proto.Encoder.init(allocator);
    defer tree.deinit();
    try tree.bytes(1, "ignored legacy field");
    try tree.bytes(5, &left);
    try tree.bytes(5, &base);
    try tree.bytes(5, &right);
    try tree.bytes(7, "main");
    try tree.bytes(7, "");
    try tree.bytes(7, "feature");
    try tree.bytes(3, "\x0a\x03src");
    try tree.bytes(3, "\x0a\x04docs");
    // A duplicate message merges into the existing submessage. Oneof follows
    // the last populated member and a subsequent empty message preserves it.
    try tree.bytes(4, "\x10\x05");
    try tree.bytes(4, "\x0a\x03c:1");
    try tree.bytes(4, "");
    try tree.bytes(2, "\x0a\x05dir-x\x12\x02\x18\x03");
    try tree.bytes(2, "\x0a\x06dir\x00FF\x12\x02\x18\x04");
    var entry = proto.Encoder.init(allocator);
    defer entry.deinit();
    try entry.bytes(1, "dir/file");
    try entry.bytes(2, "\x18\x02\x2a\x02\x08\x09");
    var state = proto.Encoder.init(allocator);
    defer state.deinit();
    try state.varint(1, @bitCast(@as(i64, -4)));
    try state.varint(2, std.math.maxInt(u64));
    try state.bytes(5, "");
    try entry.bytes(2, state.buffer.items);
    try tree.bytes(2, entry.buffer.items);
    try tree.fixed32(50, 99);

    var parsed = try codec.decodeTreeState(allocator, tree.buffer.items);
    defer parsed.deinit();
    @memset(tree.buffer.items, 0);
    try std.testing.expectEqualSlices(codec.TreeId, &.{ left, base, right }, parsed.value.root.tree_ids);
    try std.testing.expectEqualStrings("main", parsed.value.root.conflict_labels[0]);
    try std.testing.expectEqualStrings("", parsed.value.root.conflict_labels[1]);
    try std.testing.expectEqualStrings("feature", parsed.value.root.conflict_labels[2]);
    try std.testing.expectEqualStrings("src", parsed.value.sparse_patterns[0].value);
    try std.testing.expectEqualStrings("docs", parsed.value.sparse_patterns[1].value);
    try std.testing.expectEqualStrings("c:1", parsed.value.watchman_clock.?.string);
    const files = parsed.value.file_states;
    try std.testing.expectEqual(@as(usize, 3), files.len);
    try std.testing.expectEqualStrings("dir/file", files[0].path.value);
    try std.testing.expect(files[0].state.file_type.normal.executable);
    try std.testing.expectEqual(@as(i64, -4), files[0].state.mtime_millis_since_epoch);
    try std.testing.expectEqual(std.math.maxInt(u64), files[0].state.size);
    try std.testing.expectEqual(@as(u32, 9), files[0].state.materialized_conflict_data.?.conflict_marker_len);
    try std.testing.expectEqualStrings("dir\x00FF", files[1].path.value);
    try std.testing.expectEqual(codec.FileType.git_submodule, files[1].state.file_type);
    try std.testing.expectEqualStrings("dir-x", files[2].path.value);
    try std.testing.expect(!files[2].state.file_type.normal.executable);
}

test "Jujutsu working-copy tree state rejects malformed roots, files and sparse paths" {
    const allocator = std.testing.allocator;
    const root = "\x2a\x40" ++ object.empty_tree;
    const row_a = "\x12\x05\x0a\x01a\x12\x00";
    const row_b = "\x12\x05\x0a\x01b\x12\x00";
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, ""));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, root ++ root));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, root ++ "\x3a\x00\x3a\x00"));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, root ++ row_a ++ row_a));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, root ++ row_b ++ row_a ++ "\x30\x01"));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, root ++ "\x12\x03\x0a\x01a"));
    try std.testing.expectError(error.InvalidRepoPath, codec.decodeTreeState(allocator, root ++ "\x1a\x07\x0a\x05a//bb"));
    try std.testing.expectError(error.InvalidRepoPath, codec.decodeTreeState(allocator, root ++ "\x1a\x07\x0a\x05../bb"));
    try std.testing.expectError(error.InvalidRepoPath, codec.decodeTreeState(allocator, root ++ "\x1a\x06\x0a\x04a\x00ff"));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, root ++ "\x22\x03\x0a\x01\xff"));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeTreeState(allocator, root ++ "\x10\x01"));
    try std.testing.expectError(error.UnexpectedEnd, codec.decodeTreeState(allocator, root ++ "\x22\x01"));

    var resolved = try codec.decodeTreeState(allocator, root ++ "\x3a\x07ignored\x12\x07\x0a\x01s\x12\x02\x18\x01");
    defer resolved.deinit();
    try std.testing.expectEqual(@as(usize, 0), resolved.value.root.conflict_labels.len);
    try std.testing.expectEqual(codec.FileType.symlink, resolved.value.file_states[0].state.file_type);

    var unlabeled = try codec.decodeTreeState(allocator, root ++ root ++ root ++ "\x3a\x00\x3a\x00\x3a\x00");
    defer unlabeled.deinit();
    try std.testing.expectEqual(@as(usize, 3), unlabeled.value.root.tree_ids.len);
    try std.testing.expectEqual(@as(usize, 0), unlabeled.value.root.conflict_labels.len);
}

test "Jujutsu working-copy checkout wire and ownership" {
    const allocator = std.testing.allocator;
    const operation: codec.OperationId = @splat(7);
    const base = "\x12\x40" ++ operation;
    var bytes = (base ++ "\x1a\x04west").*;
    var checkout = try codec.decodeCheckout(allocator, &bytes);
    defer checkout.deinit();
    @memset(&bytes, 0);
    try std.testing.expectEqual(operation, checkout.value.operation_id);
    try std.testing.expectEqualStrings("west", checkout.value.workspace_name.value);
    try std.testing.expectError(error.DecodeCheckout, codec.decodeCheckout(allocator, base ++ "\x1a\x01\xff"));
    try std.testing.expectError(error.DecodeCheckout, codec.decodeCheckout(allocator, "\x12\x01?"));
    try std.testing.expectError(error.DecodeCheckout, codec.decodeCheckout(allocator, "\x10\x00"));
    try std.testing.expectError(error.DecodeTreeState, codec.decodeSnapshot(allocator, base, ""));
}

test "Jujutsu workspace index first match and lexical raw POSIX paths" {
    const allocator = std.testing.allocator;
    var encoder = proto.Encoder.init(allocator);
    defer encoder.deinit();
    try encoder.bytes(1, "\x0a\x04west\x12\x0c../../w/./\xffx");
    try encoder.bytes(1, "\x0a\x04west\x12\x06second");
    try encoder.bytes(1, "\x0a\x04east\x12\x0a/../a/b/..");
    try encoder.bytes(1, "\x0a\x05empty");
    var index = try codec.decodeWorkspaceIndex(allocator, encoder.buffer.items);
    defer index.deinit();
    @memset(encoder.buffer.items, 0);
    try std.testing.expectEqual(@as(usize, 4), index.value.workspaces.len);
    try std.testing.expectEqualStrings("../../w/./\xffx", index.value.find(.{ .value = "west" }).?.path);
    const west = (try index.value.resolvePosix(allocator, "/checkout/.jj/repo", .{ .value = "west" })).?;
    defer allocator.free(west);
    try std.testing.expectEqualStrings("/checkout/w/\xffx", west);
    const east = (try index.value.resolvePosix(allocator, "/checkout/.jj/repo", .{ .value = "east" })).?;
    defer allocator.free(east);
    try std.testing.expectEqualStrings("/../a", east);
    const empty = (try index.value.resolvePosix(allocator, "/checkout/.jj/repo", .{ .value = "empty" })).?;
    defer allocator.free(empty);
    try std.testing.expectEqualStrings("/checkout/.jj/repo", empty);
    try std.testing.expectEqual(null, try index.value.resolvePosix(allocator, "/checkout/.jj/repo", .{ .value = "missing" }));
    try std.testing.expectError(error.BadPathEncoding, index.value.resolvePosix(allocator, "relative", .{ .value = "west" }));
    try std.testing.expectError(error.BadPathEncoding, codec.decodeWorkspaceIndex(allocator, "\x0a\x03\x12\x01\x00"));
    try std.testing.expectError(error.DecodeWorkspaceIndex, codec.decodeWorkspaceIndex(allocator, "\x0a\x03\x0a\x01\xff"));
    try std.testing.expectError(error.DecodeWorkspaceIndex, codec.decodeWorkspaceIndex(allocator, "\x08\x00"));

    var old = try codec.decodeWorkspaceIndex(allocator, "");
    defer old.deinit();
    try std.testing.expectEqual(@as(usize, 0), old.value.workspaces.len);
}

test "Jujutsu working-copy collection limits are enforced after wire admission" {
    const allocator = std.testing.allocator;
    var tree = proto.Encoder.init(allocator);
    defer tree.deinit();
    for (0..codec.max_merge_terms + 1) |_| try tree.bytes(5, &object.empty_tree);
    try std.testing.expectError(error.MetadataLimit, codec.decodeTreeState(allocator, tree.buffer.items));
}
