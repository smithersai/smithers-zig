//! Model-based coverage for public journal reads, retries and compaction.
const std = @import("std");
const journal = @import("smithers").journal;

test {
    _ = @import("policy.zig");
}

const commands = 128;
const owners = [_]journal.OwnerId{
    .{ .host_id = "host", .pid = 1, .nonce = "first" },
    .{ .host_id = "host", .pid = 2, .nonce = "second" },
};
const types = [_][]const u8{ "left", "right" };

const Model = struct {
    kinds: [commands]u1 = undefined,
    count: usize = 0,
    floor: ?usize = null,
    owner: u1 = 0,

    fn read(expected: *const Model, log: journal.Journal, arg: u8, cursor: u8) !void {
        const after: ?usize = if (cursor & 1 == 0) null else cursor >> 1;
        const order: journal.EntriesOrder = if (arg & 1 == 0) .asc else .desc;
        const limit = 1 + @as(usize, (arg >> 1) & 7);
        const mask: u2 = @truncate(arg >> 4);
        const query: journal.EntriesOptions = .{
            .run_id = "run",
            .after = after,
            .order = order,
            .limit = limit,
            .event_types = switch (mask) {
                1 => types[0..1],
                2 => types[1..2],
                3 => &types,
                else => null,
            },
        };
        var selected: [commands]usize = undefined;
        var count: usize = 0;
        var missing = false;
        for (0..expected.count) |at| {
            const seq = if (order == .asc) at else expected.count - at - 1;
            if (after) |exclusive| if (seq <= exclusive) continue;
            // Any missing prefix requires resync regardless of event filter.
            if (seq < (expected.floor orelse 0)) {
                missing = true;
                continue;
            }
            const bit = @as(u2, 1) << expected.kinds[seq];
            if (mask != 0 and mask & bit == 0) continue;
            selected[count] = seq;
            count += 1;
        }
        const more = count > limit;
        var detail: journal.ErrorDetail = .{};
        const actual = log.entriesWithDetail(std.testing.allocator, query, &detail);
        if (missing and (order == .asc or !more)) {
            try std.testing.expectError(error.Compacted, actual);
            try std.testing.expectEqual(expected.floor, detail.checkpoint_seq);
            return;
        }
        var page = try actual;
        defer page.deinit();
        try std.testing.expectEqual(more, page.has_more);
        try std.testing.expectEqual(@min(count, limit), page.entries.len);
        for (page.entries, selected[0..page.entries.len]) |row, seq| {
            try std.testing.expectEqual(seq, row.seq);
            try std.testing.expectEqual(seq, row.source_seq);
            try std.testing.expectEqualStrings(types[expected.kinds[seq]], row.event_type);
        }
    }
};

fn trace(bytes: []const u8) !void {
    const allocator = std.testing.allocator;
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const log: journal.Journal = .{
        .io = std.testing.io,
        .store = memory.store(),
        .redactor = .noop,
        .digest = .standard,
    };
    var expected: Model = .{};
    try memory.setOwner(log.io, "run", owners[0]);
    var cursor: u8 = 0;
    for (bytes[0..@min(bytes.len, commands)]) |command| {
        const data = command >> 3;
        var event: journal.Input = .{
            .run_id = "run",
            .source_id = "producer",
            .event_type = types[0],
            .payload = .null,
        };
        switch (@as(u3, @truncate(command))) {
            0, 1, 2 => {
                const kind: u1 = @truncate(data);
                event.event_type = types[kind];
                const receipt = try log.emitDurable(allocator, event, owners[expected.owner]);
                try std.testing.expectEqual(journal.DurableReceipt{
                    .accepted = .{ .seq = expected.count, .source_seq = expected.count },
                }, receipt);
                expected.kinds[expected.count] = kind;
                expected.count += 1;
            },
            3 => if (expected.count != 0) {
                const seq = @as(usize, data) % expected.count;
                event.event_type = types[expected.kinds[seq]];
                event.source_seq = seq;
                const receipt = try log.emitDurable(allocator, event, owners[expected.owner]);
                try std.testing.expectEqual(journal.DurableReceipt{
                    .duplicate = .{ .seq = seq, .source_seq = seq },
                }, receipt);
                event.payload = .{ .bool = true };
                try std.testing.expectError(error.IdempotencyConflict, log.emitDurable(allocator, event, owners[expected.owner]));
            },
            4 => if (expected.count != 0) {
                const seq = @as(usize, data) % expected.count;
                const checkpoint: journal.CheckpointOptions = .{ .run_id = "run", .seq = seq, .state_json = "null" };
                if (expected.floor != null and seq <= expected.floor.?) {
                    try std.testing.expectError(error.CheckpointInvalid, log.checkpoint(allocator, checkpoint, owners[expected.owner], null));
                } else {
                    var saved = try log.checkpoint(allocator, checkpoint, owners[expected.owner], null);
                    defer saved.deinit();
                    const compacted = try log.compact(.{ .run_id = "run", .up_to = seq }, owners[expected.owner], null);
                    try std.testing.expectEqual(journal.Compacted{
                        .checkpoint_seq = seq,
                        .deleted = seq - (expected.floor orelse 0),
                    }, compacted);
                    expected.floor = seq;
                }
            },
            5 => {
                const prior = expected.owner;
                expected.owner ^= 1;
                try memory.setOwner(log.io, "run", owners[expected.owner]);
                event.source_seq = 0;
                try std.testing.expectError(error.FenceLost, log.emitDurable(allocator, event, owners[prior]));
            },
            6 => cursor = command,
            7 => try expected.read(log, command ^ (cursor *% 17), cursor),
        }
    }
    try expected.read(log, 0, 0);
    try expected.read(log, 1, cursor);
}

fn generated(_: void, smith: *std.testing.Smith) !void {
    if (smith.in) |seed| return trace(seed);
    var bytes: [commands]u8 = undefined;
    const len = smith.slice(&bytes);
    try trace(bytes[0..len]);
}

test "journal traces agree with an independent replay model" {
    const seeds: []const []const u8 = &.{
        "",
        "\x00\x08\x10\x14\x03\x05\x03\x07",
        "\x10\x11\x12\x1a\x14\x0e\x77\x07\xff",
    };
    try std.testing.fuzz({}, generated, .{ .corpus = seeds });
}

test "journal replay traces exercise fixed seeded operation mixes in CI" {
    var seed = std.Random.DefaultPrng.init(0x20261217);
    var bytes: [commands]u8 = undefined;
    for (0..256) |_| {
        seed.random().bytes(&bytes);
        try trace(&bytes);
    }
}
