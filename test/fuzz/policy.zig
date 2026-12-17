//! Exercise policy settlement, cursor protection, and ownership through the public journal.
const std = @import("std");
const journal = @import("smithers").journal;

const owners = [_]journal.OwnerId{
    .{ .host_id = "fuzz", .pid = 1, .nonce = "first" },
    .{ .host_id = "fuzz", .pid = 2, .nonce = "second" },
};
const ids = [_][]const u8{ "policy-left", "policy-right" };
const threshold = 3;
const retirement_limit = 2;

const Observation = struct {
    bad_snapshot: bool = false,
    failure: ?journal.CompactionPolicyError = null,
    captures: usize = 0,

    fn capture(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: journal.RunId, _: journal.Seq, _: std.Io.Clock.Timestamp) journal.CompactionPolicyError![]const u8 {
        const state: *Observation = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
        state.captures += 1;
        return if (state.bad_snapshot) "invalid json" else "null";
    }

    fn failed(context: ?*anyopaque, _: journal.RunId, cause: journal.CompactionPolicyError) void {
        const state: *Observation = @ptrCast(@alignCast(context orelse return));
        state.failure = cause;
    }
};

const Model = struct {
    length: u64 = 0,
    floor: ?u64 = null,
    owner: u1 = 0,
    retry_at: u64 = 0,
    follower: ?journal.Follower = null,
    cursor: ?u64 = null,

    fn predict(model: *Model, unfenced: bool, bad_snapshot: bool, expected: *Observation) void {
        model.length += 1;
        if (unfenced or model.length < model.retry_at) return;
        for (0..2) |_| {
            const base = model.floor orelse 0;
            if (model.length - base < threshold) return;
            const target = @min(model.length - 1, base + retirement_limit);
            if (model.follower != null and (if (model.cursor) |seq| seq + 1 else 0) < target) {
                expected.failure = error.ReaderBehind;
                model.retry_at = model.length + threshold;
                return;
            }
            expected.captures += 1;
            if (bad_snapshot) {
                expected.failure = error.CheckpointInvalid;
                model.retry_at = model.length + threshold;
                return;
            }
            model.floor = target;
        }
    }

    fn confirm(model: *Model, log: journal.Journal, id: []const u8) !void {
        const allocator = std.testing.allocator;
        const head = try log.head(id);
        try std.testing.expectEqual(if (model.length != 0) model.length - 1 else null, head.max_seq);
        try std.testing.expectEqual(if ((model.floor orelse 0) != 0) model.floor.? - 1 else null, head.after_seq);
        if (try log.latestCheckpoint(allocator, id)) |checkpoint| {
            var owned = checkpoint;
            defer owned.deinit();
            try std.testing.expectEqual(model.floor, @as(?u64, owned.seq));
            try std.testing.expect(owned.compacted_at_ms != null);
            try std.testing.expectEqualStrings("null", owned.state_json);
        } else try std.testing.expect(model.floor == null);
    }
};

fn trace(io: std.Io, bytes: []const u8) !void {
    const allocator = std.testing.allocator;
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    var actual: Observation = .{};
    var policy = try journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = threshold,
        .max_retired_rows = retirement_limit,
        .capture = .{ .context = &actual, .run = Observation.capture },
        .observer = .{ .context = &actual, .failure = Observation.failed },
    });
    defer policy.deinit();
    const log: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .noop, .digest = .standard, .compaction = &policy };
    var models: [ids.len]Model = @splat(.{});
    defer for (&models) |*model| {
        if (model.follower) |*follower| follower.deinit();
    };
    for (ids) |id| try memory.setOwner(io, id, owners[0]);
    for (bytes[0..@min(bytes.len, 64)]) |command| {
        const which: u1 = @truncate(command >> 3);
        const id = ids[which];
        const model = &models[which];
        var event: journal.Input = .{ .run_id = id, .source_id = "producer", .event_type = "progress", .payload = .null };
        switch (@as(u3, @truncate(command))) {
            0, 1, 2 => |verb| {
                const unfenced = verb == 2;
                const seq = model.length;
                actual = .{ .bad_snapshot = command & 16 != 0 };
                var expected: Observation = .{};
                model.predict(unfenced, actual.bad_snapshot, &expected);
                const receipt = if (unfenced) try log.emitDurableUnfenced(allocator, event) else try log.emitDurable(allocator, event, owners[model.owner]);
                try std.testing.expectEqual(journal.DurableReceipt{ .accepted = .{ .seq = seq, .source_seq = seq } }, receipt);
                try std.testing.expectEqual(expected.captures, actual.captures);
                try std.testing.expectEqual(expected.failure, actual.failure);
            },
            3 => if (model.length > 0) {
                event.source_seq = (command >> 4) % model.length;
                const receipt = try log.emitDurable(allocator, event, owners[model.owner]);
                try std.testing.expectEqual(journal.DurableReceipt{ .duplicate = .{ .seq = event.source_seq.?, .source_seq = event.source_seq.? } }, receipt);
            },
            4 => {
                const previous = model.owner;
                model.owner ^= 1;
                try memory.setOwner(io, id, owners[model.owner]);
                try std.testing.expectError(error.FenceLost, log.emitDurable(allocator, event, owners[previous]));
            },
            5 => {
                if (model.follower) |*follower| {
                    follower.deinit();
                    model.follower = null;
                } else {
                    model.cursor = model.floor;
                    model.follower = try log.stream(.{ .run_id = id, .after_sequence = model.cursor, .limit = 1 }, null);
                }
            },
            6 => if (model.follower) |*follower| {
                const next = if (model.cursor) |after| after + 1 else 0;
                const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .zero } };
                if (try follower.next(allocator, timeout, null)) |received| {
                    var page = received;
                    defer page.deinit();
                    try std.testing.expect(next < model.length);
                    try std.testing.expectEqual(1, page.entries.len);
                    try std.testing.expectEqual(next, page.entries[0].seq);
                    model.cursor = next;
                } else try std.testing.expect(next == model.length);
            },
            7 => try model.confirm(log, id),
        }
    }
    for (&models, ids) |*model, id| try model.confirm(log, id);
}

fn generated(io: std.Io, smith: *std.testing.Smith) !void {
    if (smith.in) |seed| return trace(io, seed);
    var bytes: [64]u8 = undefined;
    const len = smith.slice(&bytes);
    try trace(io, bytes[0..len]);
}

test "policy-enabled journal traces retain committed fences and protect followers" {
    const seeds: []const []const u8 = &.{
        "\x05\x00\x01\x00\x03\x07\x06\x04\x00\x00\x00\x05\x00\x00\x00",
        "\x0a\x0a\x19\x0b\x0c\x0a\x0a\x08\x0f\x00\x01\x00\x01\x07",
    };
    // Threaded may free a finished task's envelope after its group joins.
    // The task allocator outlives the test allocator reset after each input.
    var runtime: std.Io.Threaded = .init(std.heap.smp_allocator, .{});
    defer runtime.deinit();
    try std.testing.fuzz(runtime.io(), generated, .{ .corpus = seeds });
}

test "journal policy mixes ownership, followers and capture refusals across fixed seeds" {
    var seed = std.Random.DefaultPrng.init(0x20261218);
    var bytes: [64]u8 = undefined;
    for (0..64) |_| {
        seed.random().bytes(&bytes);
        try trace(std.testing.io, &bytes);
    }
}
