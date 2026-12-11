// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const object = @import("object.zig");
const index = @import("commit_index.zig");
const append = @import("index_append.zig");
const testing = std.testing;
const allocator = testing.allocator;
const parent_wire = @embedFile("commit_index/fixtures/wasi-snapshot.segment");

// Copied the disposable WASI snapshot fixture, replaced notes.txt with
// "append index fixture\n", then called snapshot via Smithers 22e35152356d's
// flows_jj_call. The runtime emitted a single-row v6 segment and SegmentControl.
const oracle_commit = "85b04835a434207730422aa7796567710b1ef298b2e7a8a20c94498c73e4aa671328473cd54eb4e132df2d89f864169412" ++
    "710ffedf00c0f6f4be63741e0ac64f";
const oracle_change = "a4fe76e5c0aa8b80149e85d90e67233f";
const oracle_segment = "06000000800000003565646566626166623131386133336437393732376339616166363562643030656137616665356262" ++
    "626236386163383665313232386635316261366436373831343262363938656361346430636639323133393435333261" ++
    "3334333264373538343464643233343039613233656537643331333564383439396233633736610100000001000000" ++
    "00000000000000000100000000000000ffffffff00000000" ++ oracle_commit ++ "00000000" ++ oracle_change ++ "00000000";
const oracle_association = "0a40a72a07afeb48d466f15e12a6def3e5172c5ec288d441068fd4dae1281783651c8cc2496d46a34ec77dd180dfa9c0c" ++
    "e413388ff160a0763c3d6555cde149e1431";

test "DefaultIndexStore index_append matches a pinned WASI snapshot byte for byte" {
    const parent = try index.decode(parent_wire, null, null);
    const commit_id = try object.parseId(oracle_commit);
    var change_id: object.ChangeId = undefined;
    _ = try std.fmt.hexToBytes(&change_id, oracle_change);
    var created = try append.build(allocator, &parent, commit_id, change_id, &.{0});
    defer created.deinit();
    var expected_segment: [oracle_segment.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_segment, oracle_segment);
    try testing.expectEqualSlices(u8, &expected_segment, created.segment_bytes.?);
    var expected_association: [oracle_association.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_association, oracle_association);
    try testing.expectEqual(expected_association, created.association_bytes);

    var association = try index.decodeAssociation(allocator, &created.association_bytes);
    defer association.deinit(allocator);
    try testing.expectEqual(created.segment_id, association.commit_segment_id);
    try testing.expectEqual(null, association.changed_path_start_commit_pos);
    try testing.expectEqual(@as(usize, 0), association.changed_path_segment_ids.len);
    try testing.expectEqual(parent.id, (try index.readParentId(created.segment_bytes.?)).?);
    const verified = try index.decode(created.segment_bytes.?, &parent, association.commit_segment_id);
    try testing.expectEqual(@as(u32, 4), verified.numCommits());
    const entry = verified.entryById(commit_id).?;
    try testing.expectEqual(created.position, entry.position);
    try testing.expectEqual(change_id, entry.change_id);
    try testing.expectEqual(@as(u32, 1), entry.generation);
    try testing.expectEqual(@as(?u32, 0), entry.parents.at(0));
}

test "DefaultIndexStore index_append uses checked generations and preserves global merge order" {
    const parent = try index.decode(parent_wire, null, null);
    const change_id = parent.entryByPosition(2).?.change_id;
    for ([_][]const index.Position{ &.{ 2, 0 }, &.{ 2, 0, 1 } }) |positions| {
        var created = try append.build(allocator, &parent, @splat(0x11), change_id, positions);
        defer created.deinit();
        const bytes = created.segment_bytes.?;
        const expected_overflow: u32 = if (positions.len == 3) 3 else 0;
        try testing.expectEqual(expected_overflow, std.mem.readInt(u32, bytes[144..148], .little));
        const verified = try index.decode(bytes, &parent, created.segment_id);
        const merge = verified.entryByPosition(3).?;
        try testing.expectEqual(@as(u32, 2), merge.generation);
        try testing.expectEqual(@as(u32, @intCast(positions.len)), merge.parents.count());
        for (positions, 0..) |position, offset| {
            try testing.expectEqual(@as(?u32, position), merge.parents.at(@intCast(offset)));
        }
        const changes = try verified.resolveChangePrefix("", .hex);
        try testing.expectEqual(.ambiguous_match, std.meta.activeTag(changes));
        var matching = (try verified.resolveChangePrefix("a4fe", .hex)).single_match.positions();
        try testing.expectEqual(@as(?u32, 3), matching.next());
        try testing.expectEqual(@as(?u32, 2), matching.next());
    }
}

test "DefaultIndexStore index_append retries preserve a single graph entry and reject mismatches" {
    const parent = try index.decode(parent_wire, null, null);
    const commit_id: object.Id = @splat(0xa5);
    const change_id: object.ChangeId = @splat(0x91);
    var created = try append.build(allocator, &parent, commit_id, change_id, &.{ 1, 0 });
    defer created.deinit();
    var repeated = try append.build(allocator, &parent, commit_id, change_id, &.{ 1, 0 });
    defer repeated.deinit();
    try testing.expectEqual(created.segment_id, repeated.segment_id);
    try testing.expectEqualSlices(u8, created.segment_bytes.?, repeated.segment_bytes.?);

    const current = try index.decode(created.segment_bytes.?, &parent, created.segment_id);
    var retry = try append.build(allocator, &current, commit_id, change_id, &.{ 1, 0 });
    defer retry.deinit();
    try testing.expectEqual(created.segment_id, retry.segment_id);
    try testing.expectEqual(null, retry.segment_bytes);
    try testing.expectEqual(created.association_bytes, retry.association_bytes);
    try testing.expectEqual(created.position, retry.position);
    try testing.expectError(error.InvalidIndex, append.build(allocator, &current, commit_id, change_id, &.{ 0, 1 }));
    try testing.expectError(error.InvalidIndex, append.build(allocator, &current, commit_id, @splat(0x00), &.{ 1, 0 }));
    try testing.expectError(error.InvalidIndex, append.build(allocator, &parent, commit_id, change_id, &.{3}));
    try testing.expectError(error.InvalidIndex, append.build(allocator, &parent, commit_id, change_id, &.{}));
    try testing.expectError(error.InvalidIndex, append.build(allocator, &parent, object.root_commit, change_id, &.{0}));
    var failing = testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, append.build(failing.allocator(), &parent, commit_id, change_id, &.{0}));
}

test "DefaultIndexStore index_append preserves the reader's chain limit and allows identical reuse at the limit" {
    var levels: [index.max_chain_depth]index.Segment = undefined;
    levels[0] = try index.decode(parent_wire, null, null);
    var allocations: [index.max_chain_depth - 1]append.OwnedAppend = undefined;
    var initialized: usize = 0;
    defer for (allocations[0..initialized]) |*owned| owned.deinit();
    const change_id: object.ChangeId = @splat(0x91);
    for (1..levels.len) |level| {
        const current = &levels[level - 1];
        const commit_id: object.Id = @splat(@intCast(level));
        allocations[initialized] = try append.build(allocator, current, commit_id, change_id, &.{0});
        initialized += 1;
        const owned = &allocations[initialized - 1];
        levels[level] = try index.decode(owned.segment_bytes.?, current, owned.segment_id);
    }
    const current = &levels[levels.len - 1];
    try testing.expectEqual(index.max_chain_depth, current.depth);
    try testing.expectError(error.IndexLimit, append.build(allocator, current, @splat(0xf1), change_id, &.{0}));
    var retry = try append.build(allocator, current, @splat(levels.len - 1), change_id, &.{0});
    defer retry.deinit();
    try testing.expectEqual(current.id, retry.segment_id);
    try testing.expectEqual(null, retry.segment_bytes);
}
