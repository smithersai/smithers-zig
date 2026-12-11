// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const manifest = @import("snapshot_intent.zig");
const object = @import("object.zig");
const wc = @import("working_copy.zig");
const encode = @import("working_copy_encode.zig");

test "Jujutsu snapshot intent resumes every native metadata publication point" {
    const allocator = std.testing.allocator;
    const before: object.Id = @splat(1);
    const after: object.Id = @splat(2);
    const tree: object.Id = @splat(3);
    const old_checkout = try encode.encodeCheckout(allocator, .{ .operation_id = before, .workspace_name = .default });
    defer allocator.free(old_checkout);
    const new_checkout = try encode.encodeCheckout(allocator, .{ .operation_id = after, .workspace_name = .default });
    defer allocator.free(new_checkout);
    var state: wc.TreeState = .{
        .root = .{ .tree_ids = &.{object.empty_tree}, .conflict_labels = &.{} },
        .file_states = &.{},
        .sparse_patterns = &.{.root},
        .watchman_clock = null,
    };
    const old_tree = try encode.encodeTreeState(allocator, state);
    defer allocator.free(old_tree);
    state.root.tree_ids = &.{tree};
    const new_tree = try encode.encodeTreeState(allocator, state);
    defer allocator.free(new_tree);

    const base: manifest.Base = .{ .head = before, .metadata = .{ .checkout = old_checkout, .tree = old_tree } };
    const target: manifest.Target = .{ .head = after, .metadata = .{ .checkout = new_checkout, .tree = new_tree } };
    const intent = try manifest.Intent.prepare(allocator, .standard, base, target);
    const bytes = try intent.encode(allocator);
    defer allocator.free(bytes);
    const decoded = try manifest.Intent.decode(allocator, .standard, bytes);
    try std.testing.expectError(error.InvalidSnapshotIntent, manifest.Intent.decode(allocator, .standard, bytes[0 .. bytes.len - 1]));
    try std.testing.expectEqual(.publish_head, try manifest.next(decoded, .standard, &.{before}, base.metadata));
    try std.testing.expectEqual(.retire_head, try manifest.next(decoded, .standard, &.{ after, before }, base.metadata));
    try std.testing.expectEqual(.replace_tree_state, try manifest.next(decoded, .standard, &.{after}, base.metadata));
    try std.testing.expectEqual(.replace_checkout, try manifest.next(decoded, .standard, &.{after}, .{ .checkout = old_checkout, .tree = new_tree }));
    try std.testing.expectEqual(.clear_intent, try manifest.next(decoded, .standard, &.{after}, target.metadata));

    try std.testing.expectError(error.SnapshotDiverged, manifest.next(decoded, .standard, &.{ before, tree }, base.metadata));
    try std.testing.expectError(error.SnapshotDiverged, manifest.next(decoded, .standard, &.{before}, target.metadata));
    try std.testing.expectError(error.SnapshotDiverged, manifest.next(decoded, .standard, &.{after}, .{ .checkout = new_checkout, .tree = old_tree }));
    try std.testing.expectError(error.SnapshotDiverged, manifest.next(decoded, .standard, &.{after}, .{ .checkout = old_checkout, .tree = "foreign" }));
    try std.testing.expectError(error.InvalidSnapshotIntent, manifest.Intent.prepare(allocator, .standard, base, .{ .head = before, .metadata = target.metadata }));
}
