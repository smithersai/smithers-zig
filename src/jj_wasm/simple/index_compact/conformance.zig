// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const index = @import("../commit_index.zig");
const append = @import("../index_append.zig");
const compact = @import("../index_compact.zig");
const object = @import("../object.zig");
const allocator = std.testing.allocator;

// Disposable WASI workspace initialized by the flows_jj.wasm artifact at
// Smithers 22e35152356d. The second fixture uses its captured initial commit
// and change IDs, so timestamps and workspace randomness need not be replayed.
const root_segment = @embedFile("fixtures/wasi-root.segment");
const root_association = @embedFile("fixtures/wasi-root.association");
const init_segment = @embedFile("fixtures/wasi-init.segment");
const init_association = @embedFile("fixtures/wasi-init.association");
const snapshot_segment = @embedFile("../commit_index/fixtures/wasi-snapshot.segment");
const snapshot_association = @embedFile("../commit_index/fixtures/wasi-snapshot.association");
const initial_commit_hex = "84db97f1ed821cc5c8849c795668388b68b60d7e992e6239aad26b7895d6471c980c702ca4ada6d328cab7dbac7f82736700b65eec640d5a4e952ce0557c3c70";
const snapshot_commit_hex = "93e6830ff26981a586fb630ed6f48e5205288216529330d4ec5b65e731f9582415daff2112373234e678353af3eaf51f8faeb78d0d4c2a09214d5b1d0e625b42";

test "v6 root and workspace initial segments and links match pinned WASI bytes" {
    const initial_commit = try object.parseId(initial_commit_hex);
    var change: index.ChangeId = undefined;
    _ = try std.fmt.hexToBytes(&change, "a4fe76e5c0aa8b80149e85d90e67233f");

    var virtual = try compact.root(allocator);
    defer virtual.deinit();
    try std.testing.expectEqual(@as(index.Position, 0), virtual.position);
    try std.testing.expectEqualSlices(u8, root_segment, virtual.segment_bytes.?);
    try std.testing.expectEqualSlices(u8, root_association, &virtual.association_bytes);
    const root = try index.decode(virtual.segment_bytes.?, null, virtual.segment_id);
    try std.testing.expectEqual(@as(u32, 1), root.numCommits());
    try std.testing.expectEqual(object.root_commit, root.entryByPosition(0).?.commit_id);

    var initial = try compact.initial(allocator, initial_commit, change);
    defer initial.deinit();
    try std.testing.expectEqual(@as(index.Position, 1), initial.position);
    try std.testing.expectEqualSlices(u8, init_segment, initial.segment_bytes.?);
    try std.testing.expectEqualSlices(u8, init_association, &initial.association_bytes);
    const view = try index.decode(initial.segment_bytes.?, null, initial.segment_id);
    const entry = view.entryByPosition(1).?;
    try std.testing.expectEqual(initial_commit, entry.commit_id);
    try std.testing.expectEqual(change, entry.change_id);
    try std.testing.expectEqual(@as(u32, 1), entry.generation);
    try std.testing.expectEqual(@as(u32, 0), entry.parents.at(0).?);

    var snap = try compact.compactAppend(allocator, &view, try object.parseId(snapshot_commit_hex), change, &.{0});
    defer snap.deinit();
    try std.testing.expectEqualSlices(u8, snapshot_segment, snap.segment_bytes.?);
    try std.testing.expectEqualSlices(u8, snapshot_association, &snap.association_bytes);
    const snapshot = try index.decode(snap.segment_bytes.?, null, snap.segment_id);
    var positions = (try snapshot.resolveChangePrefix("pvklstlunzpp", .reverse_hex)).single_match.positions();
    try std.testing.expectEqual(@as(u32, 2), positions.next().?);
    try std.testing.expectEqual(@as(u32, 1), positions.next().?);
    try std.testing.expectEqual(null, positions.next());
}

test "v6 compaction preserves a large linked index and octopus parent order" {
    const initial_rows: u32 = 256;
    const linked: usize = 8;
    var owned = try compact.initial(allocator, testCommit(1), testChange(1));
    defer owned.deinit();
    for (2..initial_rows) |number| {
        const position: u32 = @intCast(number);
        const current = try index.decode(owned.segment_bytes.?, null, owned.segment_id);
        var next = try compact.compactAppend(allocator, &current, testCommit(position), testChange(position), &.{position - 1});
        std.mem.swap(compact.Owned, &owned, &next);
        next.deinit();
    }

    var segments: [linked + 1]index.Segment = undefined;
    segments[0] = try index.decode(owned.segment_bytes.?, null, owned.segment_id);
    var existing: [linked]compact.Owned = undefined;
    var initialized: usize = 0;
    defer for (existing[0..initialized]) |*segment| segment.deinit();
    for (0..linked) |i| {
        const position = initial_rows + @as(u32, @intCast(i));
        existing[i] = try append.build(allocator, &segments[i], testCommit(position), testChange(position), &.{ position - 1, 2, 0 });
        initialized += 1;
        segments[i + 1] = try index.decode(existing[i].segment_bytes.?, &segments[i], existing[i].segment_id);
    }

    const old = &segments[linked];
    const tail = old.numCommits();
    const expected_parents: []const u32 = &.{ 7, tail - 1, 3, 0 };
    var flattened = try compact.compactAppend(allocator, old, testCommit(tail), testChange(tail), expected_parents);
    defer flattened.deinit();
    try std.testing.expectEqual(null, try index.readParentId(flattened.segment_bytes.?));
    const view = try index.decode(flattened.segment_bytes.?, null, flattened.segment_id);
    try std.testing.expectEqual(tail + 1, view.numCommits());
    try std.testing.expectEqual(tail, flattened.position);
    for (0..tail) |offset| {
        const position: u32 = @intCast(offset);
        const before = old.entryByPosition(position).?;
        const after = view.entryById(before.commit_id).?;
        try std.testing.expectEqual(before.position, after.position);
        try std.testing.expectEqual(before.commit_id, after.commit_id);
        try std.testing.expectEqual(before.change_id, after.change_id);
        try std.testing.expectEqual(before.generation, after.generation);
        try std.testing.expectEqual(before.parents.count(), after.parents.count());
        for (0..before.parents.count()) |parent| {
            try std.testing.expectEqual(before.parents.at(@intCast(parent)), after.parents.at(@intCast(parent)));
        }
    }
    const last = view.entryByPosition(tail).?;
    try std.testing.expectEqual(testCommit(tail), last.commit_id);
    try std.testing.expectEqual(testChange(tail), last.change_id);
    try std.testing.expectEqual(old.entryByPosition(tail - 1).?.generation + 1, last.generation);
    try std.testing.expectEqual(expected_parents.len, last.parents.count());
    for (expected_parents, 0..) |expected, i| try std.testing.expectEqual(expected, last.parents.at(@intCast(i)).?);

    var association = try index.decodeAssociation(allocator, &flattened.association_bytes);
    defer association.deinit(allocator);
    try std.testing.expectEqual(flattened.segment_id, association.commit_segment_id);
    try std.testing.expectEqual(null, association.changed_path_start_commit_pos);
}

test "v6 compaction retry reuses the graph and rejects conflicting inputs" {
    const commit_id = testCommit(1);
    const change_id = testChange(1);
    var initial = try compact.initial(allocator, commit_id, change_id);
    defer initial.deinit();
    const view = try index.decode(initial.segment_bytes.?, null, initial.segment_id);
    var retry = try compact.compactAppend(allocator, &view, commit_id, change_id, &.{0});
    defer retry.deinit();
    try std.testing.expectEqual(view.id, retry.segment_id);
    try std.testing.expectEqual(@as(u32, 1), retry.position);
    try std.testing.expectEqual(null, retry.segment_bytes);
    try std.testing.expectEqual(initial.association_bytes, retry.association_bytes);
    try std.testing.expectError(error.InvalidIndex, compact.compactAppend(allocator, &view, commit_id, testChange(2), &.{0}));
    try std.testing.expectError(error.InvalidIndex, compact.compactAppend(allocator, &view, commit_id, change_id, &.{1}));
    try std.testing.expectError(error.InvalidIndex, compact.compactAppend(allocator, &view, testCommit(2), change_id, &.{}));
    try std.testing.expectError(error.InvalidIndex, compact.compactAppend(allocator, &view, testCommit(2), change_id, &.{2}));
    try std.testing.expectError(error.InvalidIndex, compact.initial(allocator, object.root_commit, change_id));
}

test "v6 initial writer frees partial work after allocation failure" {
    try std.testing.checkAllAllocationFailures(allocator, allocationProbe, .{});
}

fn allocationProbe(failing: std.mem.Allocator) !void {
    var owned = try compact.initial(failing, testCommit(1), testChange(1));
    defer owned.deinit();
}

fn testCommit(position: u32) index.CommitId {
    var id: index.CommitId = @splat(0);
    std.mem.writeInt(u32, id[0..4], position, .little);
    return id;
}

fn testChange(position: u32) index.ChangeId {
    return @splat(@intCast(position % 7));
}
