// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const index = @import("../commit_index.zig");
const object = @import("../object.zig");
const proto = @import("../proto.zig");

// Captured by running `init` and `snapshot` against a disposable WASI repo
// using Smithers 22e35152356d's bundled flows_jj.wasm. The sole file contained
// `hello index fixture\n` and the message was `Synthetic index fixture`.
const real_segment = @embedFile("fixtures/wasi-snapshot.segment");
const real_assoc = @embedFile("fixtures/wasi-snapshot.association");
const real_segment_id = "5edefbafb118a33d79727c9aaf65bd00ea7afe5bbbb68ac86e1228f51ba6d678142b698eca4d0cf921394532a3432d75844dd23409a23ee7d3135d8499b3c76a";
const real_commit_id = "93e6830ff26981a586fb630ed6f48e5205288216529330d4ec5b65e731f9582415daff2112373234e678353af3eaf51f8faeb78d0d4c2a09214d5b1d0e625b42";

test "pinned WASI v6 DefaultIndexStore segment and operation link" {
    const allocator = std.testing.allocator;
    var association = try index.decodeAssociation(allocator, real_assoc);
    defer association.deinit(allocator);
    try std.testing.expectEqual(try object.parseId(real_segment_id), association.commit_segment_id);
    try std.testing.expectEqual(null, association.changed_path_start_commit_pos);
    try std.testing.expectEqual(@as(usize, 0), association.changed_path_segment_ids.len);
    try std.testing.expectEqual(null, try index.readParentId(real_segment));

    const segment = try index.decode(real_segment, null, association.commit_segment_id);
    try std.testing.expectEqual(@as(u32, 3), segment.numCommits());
    const root = segment.entryByPosition(0).?;
    try std.testing.expectEqual(object.root_commit, root.commit_id);
    try std.testing.expectEqual(@as(u32, 0), root.generation);
    try std.testing.expectEqual(@as(u32, 0), root.parents.count());
    try std.testing.expectEqual(null, root.parents.at(0));
    const commit = segment.entryById(try object.parseId(real_commit_id)).?;
    try std.testing.expectEqual(@as(u32, 2), commit.position);
    try std.testing.expectEqual(@as(u32, 1), commit.generation);
    try std.testing.expectEqual(@as(u32, 1), commit.parents.count());
    try std.testing.expectEqual(@as(u32, 0), commit.parents.at(0).?);
    try std.testing.expectEqual(null, segment.entryByPosition(3));

    const resolved = (try segment.resolveCommitPrefix("93E")).single_match;
    try std.testing.expectEqual(commit.commit_id, resolved.commit_id);
    try std.testing.expect((try segment.resolveCommitPrefix("")) == .ambiguous_match);
    try std.testing.expect((try segment.resolveCommitPrefix("9c")) == .no_match);
    try std.testing.expectError(error.InvalidPrefix, segment.resolveCommitPrefix("-93e"));
    const change = (try segment.resolveChangePrefix("PVKLSTLUNZPP", .reverse_hex)).single_match;
    try std.testing.expectEqual(commit.change_id, change.change_id);
    var positions = change.positions();
    try std.testing.expectEqual(@as(u32, 2), positions.next().?);
    try std.testing.expectEqual(@as(u32, 1), positions.next().?);
    try std.testing.expectEqual(null, positions.next());
    try std.testing.expect((try segment.resolveChangePrefix("a4f", .hex)) == .single_match);
    try std.testing.expectError(error.InvalidPrefix, segment.resolveChangePrefix("abc", .reverse_hex));
}

test "Jujutsu v6 linked parent positions and change resolution across segments" {
    const allocator = std.testing.allocator;
    var root: Fixture = .{ .allocator = allocator };
    defer root.deinit();
    try root.header(null, .{ 4, 2, 0, 4 });
    try root.graph(0, absent, absent, 0, 0x10);
    try root.graph(1, 0, absent, 1, 0x11);
    try root.graph(2, 1, 0, 1, 0x20);
    try root.graph(2, 1, absent, 0, 0x30);
    try root.ints(&.{ 0, 1, 2, 3 });
    try root.change(0x10);
    try root.change(0x20);
    try root.ints(&.{ ~@as(u32, 0), ~@as(u32, 2) });
    try root.ints(&.{ 0, 3, 1, 2 });
    const parent = try index.decode(root.bytes.items, null, null);
    const merge = parent.entryByPosition(2).?;
    try std.testing.expectEqual(@as(u32, 2), merge.parents.count());
    try std.testing.expectEqual(@as(u32, 1), merge.parents.at(0).?);
    try std.testing.expectEqual(@as(u32, 0), merge.parents.at(1).?);

    var child: Fixture = .{ .allocator = allocator };
    defer child.deinit();
    try child.header(parent.id, .{ 2, 2, 3, 0 });
    try child.graph(3, ~@as(u32, 0), ~@as(u32, 3), 0, 0x31);
    try child.graph(4, 4, absent, 1, 0x21);
    try child.ints(&.{ 1, 0 });
    try child.change(0x20);
    try child.change(0x21);
    try child.ints(&.{ 0, 1 });
    try child.ints(&.{ 2, 0, 3 });
    try std.testing.expectEqual(parent.id, (try index.readParentId(child.bytes.items)).?);
    try std.testing.expectError(error.IndexParentMismatch, index.decode(child.bytes.items, null, null));
    try std.testing.expectError(error.IndexParentMismatch, index.decode(real_segment, &parent, null));
    const head = try index.decode(child.bytes.items, &parent, null);
    try std.testing.expectEqual(@as(u32, 6), head.numCommits());
    try std.testing.expectEqual(parent.entryByPosition(3).?.commit_id, head.entryByPosition(3).?.commit_id);
    const octopus = head.entryByPosition(4).?;
    try std.testing.expectEqual(@as(u32, 3), octopus.generation);
    try std.testing.expectEqual(@as(u32, 3), octopus.parents.count());
    try std.testing.expectEqual(@as(u32, 2), octopus.parents.at(0).?);
    try std.testing.expectEqual(@as(u32, 0), octopus.parents.at(1).?);
    try std.testing.expectEqual(@as(u32, 3), octopus.parents.at(2).?);
    try std.testing.expectEqual(null, octopus.parents.at(3));
    try std.testing.expectEqual(@as(u32, 5), head.entryByPosition(5).?.position);
    try std.testing.expect((try head.resolveCommitPrefix("3")) == .ambiguous_match);
    try std.testing.expectEqual(@as(u32, 3), (try head.resolveCommitPrefix("30")).single_match.position);
    try std.testing.expect((try head.resolveChangePrefix("2", .hex)) == .ambiguous_match);
    var positions = (try head.resolveChangePrefix("20", .hex)).single_match.positions();
    try std.testing.expectEqual(@as(u32, 4), positions.next().?);
    try std.testing.expectEqual(@as(u32, 2), positions.next().?);
    try std.testing.expectEqual(@as(u32, 1), positions.next().?);
    try std.testing.expectEqual(null, positions.next());

    // Across segments, the generation and identity still refer to the full
    // graph even when the local section is otherwise self-consistent.
    std.mem.writeInt(u32, child.bytes.items[152..156], 2, .little);
    try std.testing.expectError(error.InvalidIndex, index.decode(child.bytes.items, &parent, null));
    std.mem.writeInt(u32, child.bytes.items[152..156], 3, .little);
    @memset(child.bytes.items[248..312], 0x20);
    try std.testing.expectError(error.InvalidIndex, index.decode(child.bytes.items, &parent, null));
}

test "Jujutsu v6 strict bounds, hash, topology and lookup invariants" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.IndexIdentityMismatch, index.decode(real_segment, null, @splat(0)));
    for (0..real_segment.len) |len| {
        try std.testing.expectError(error.InvalidIndex, index.decode(real_segment[0..len], null, null));
    }

    const corruption = [_]struct { offset: usize, value: u32, expected: index.ReadonlyIndexLoadError }{
        .{ .offset = 0, .value = 5, .expected = error.UnexpectedVersion },
        .{ .offset = 4, .value = 0xffff_ffff, .expected = error.InvalidIndex },
        .{ .offset = 8, .value = 0xffff_ffff, .expected = error.InvalidIndex },
        .{ .offset = 16, .value = 0xffff_ffff, .expected = error.InvalidIndex },
        .{ .offset = 20, .value = 0xffff_ffff, .expected = error.InvalidIndex },
        .{ .offset = 28, .value = 0x8000_0000, .expected = error.InvalidIndex },
        .{ .offset = 108, .value = 1, .expected = error.InvalidIndex },
        .{ .offset = 112, .value = 0x8000_0000, .expected = error.InvalidIndex },
        .{ .offset = 116, .value = 3, .expected = error.InvalidIndex },
        .{ .offset = 264, .value = 3, .expected = error.InvalidIndex },
        .{ .offset = 264, .value = 1, .expected = error.InvalidIndex },
        .{ .offset = 308, .value = 1, .expected = error.InvalidIndex },
        .{ .offset = 312, .value = 0xffff_fffe, .expected = error.InvalidIndex },
        .{ .offset = 316, .value = 2, .expected = error.InvalidIndex },
    };
    for (corruption) |case| {
        var bytes = real_segment.*;
        std.mem.writeInt(u32, bytes[case.offset..][0..4], case.value, .little);
        try std.testing.expectError(case.expected, index.decode(&bytes, null, null));
    }
    var trailing = try allocator.alloc(u8, real_segment.len + 1);
    defer allocator.free(trailing);
    @memcpy(trailing[0..real_segment.len], real_segment);
    trailing[real_segment.len] = 0;
    try std.testing.expectError(error.InvalidIndex, index.decode(trailing, null, null));
}

test "Jujutsu v6 operation association preserves optional zero and typed path IDs" {
    const allocator = std.testing.allocator;
    const commit: index.SegmentId = @splat(1);
    const paths: index.SegmentId = @splat(2);
    var wire = proto.Encoder.init(allocator);
    defer wire.deinit();
    try wire.bytes(1, &commit);
    try wire.bytes(3, &paths);
    try std.testing.expectError(error.LoadAssociation, index.decodeAssociation(allocator, wire.buffer.items));
    try wire.varint(2, 0);
    try wire.fixed64(12, 17);
    var association = try index.decodeAssociation(allocator, wire.buffer.items);
    defer association.deinit(allocator);
    try std.testing.expectEqual(commit, association.commit_segment_id);
    try std.testing.expectEqual(@as(?u32, 0), association.changed_path_start_commit_pos);
    try std.testing.expectEqualSlices(index.SegmentId, &.{paths}, association.changed_path_segment_ids);

    try std.testing.expectError(error.LoadAssociation, index.decodeAssociation(allocator, ""));
    try std.testing.expectError(error.LoadAssociation, index.decodeAssociation(allocator, "\x0a\x01\x00"));
    try wire.varint(2, @as(u64, std.math.maxInt(u32)) + 1);
    try std.testing.expectError(error.LoadAssociation, index.decodeAssociation(allocator, wire.buffer.items));
}

const absent = std.math.maxInt(u32);

const Fixture = struct {
    allocator: std.mem.Allocator,
    bytes: std.ArrayList(u8) = .empty,

    fn deinit(fixture: *Fixture) void {
        fixture.bytes.deinit(fixture.allocator);
    }

    fn ints(fixture: *Fixture, values: []const u32) !void {
        for (values) |value| {
            var word: [4]u8 = undefined;
            std.mem.writeInt(u32, &word, value, .little);
            try fixture.bytes.appendSlice(fixture.allocator, &word);
        }
    }

    fn header(fixture: *Fixture, parent: ?index.SegmentId, counts: [4]u32) !void {
        try fixture.ints(&.{ index.version, if (parent == null) 0 else 128 });
        if (parent) |id| {
            const hex = object.hex(id);
            try fixture.bytes.appendSlice(fixture.allocator, &hex);
        }
        try fixture.ints(&counts);
    }

    fn graph(fixture: *Fixture, generation: u32, first: u32, second: u32, change_pos: u32, marker: u8) !void {
        try fixture.ints(&.{ generation, first, second, change_pos });
        const commit: index.CommitId = @splat(marker);
        try fixture.bytes.appendSlice(fixture.allocator, &commit);
    }

    fn change(fixture: *Fixture, marker: u8) !void {
        const id: index.ChangeId = @splat(marker);
        try fixture.bytes.appendSlice(fixture.allocator, &id);
    }
};
