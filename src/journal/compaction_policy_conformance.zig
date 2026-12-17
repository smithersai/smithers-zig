const std = @import("std");
const journal = @import("../journal.zig");
const compaction = @import("compaction_policy.zig");

test "automatic compaction seeds from durable history and cannot compact after losing custody" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const owner: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "writer" };
    const successor: journal.OwnerId = .{ .host_id = "host", .pid = 2, .nonce = "successor" };
    const Fixture = struct {
        memory: *journal.MemoryStore,
        successor: journal.OwnerId,
        captures: usize = 0,
        failed: usize = 0,
        last_failure: ?compaction.Error = null,
        steal: bool = false,

        fn capture(context: ?*anyopaque, scratch: std.mem.Allocator, runtime: std.Io, id: journal.RunId, seq: journal.Seq, _: std.Io.Clock.Timestamp) compaction.Error![]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
            fixture.captures += 1;
            if (fixture.steal) try fixture.memory.setOwner(runtime, id, fixture.successor);
            return try std.fmt.allocPrint(scratch, "{d}", .{7 * seq + 1});
        }

        fn failedCapture(context: ?*anyopaque, _: journal.RunId, err: compaction.Error) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.failed += 1;
            fixture.last_failure = err;
        }
    };
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    var fixture: Fixture = .{ .memory = &memory, .successor = successor };
    var policy = try journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 3,
        .capture = .{ .context = &fixture, .run = Fixture.capture },
        .observer = .{ .context = &fixture, .failure = Fixture.failedCapture },
    });
    defer policy.deinit();

    var log: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .noop, .digest = .standard };
    var event: journal.Input = .{ .run_id = "run", .source_id = "producer", .event_type = "state", .payload = .null };
    try memory.setOwner(io, event.run_id, owner);
    _ = try log.emitDurableUnfenced(allocator, event);
    _ = try log.emitDurableUnfenced(allocator, event);

    log.compaction = &policy;
    _ = try log.emitDurableUnfenced(allocator, event);
    try std.testing.expectEqual(0, fixture.captures);
    try std.testing.expect((try log.emitDurable(allocator, event, owner)) == .accepted);
    try std.testing.expectEqual(1, fixture.captures);
    var first = (try log.latestCheckpoint(allocator, event.run_id)).?;
    defer first.deinit();
    try std.testing.expectEqual(3, first.seq);
    try std.testing.expectEqualStrings("22", first.state_json);
    try std.testing.expect(first.compacted_at_ms != null);

    fixture.steal = true;
    _ = try log.emitDurable(allocator, event, owner);
    const accepted = try log.emitDurable(allocator, event, owner);
    try std.testing.expectEqual(5, accepted.accepted.seq);
    try std.testing.expectEqual(2, fixture.captures);
    try std.testing.expectEqual(1, fixture.failed);
    try std.testing.expectEqual(error.FenceLost, fixture.last_failure.?);
    try std.testing.expectEqual(@as(?journal.Seq, 2), (try log.head(event.run_id)).after_seq);

    fixture.steal = false;
    event.source_seq = accepted.accepted.source_seq;
    try std.testing.expect((try log.emitDurable(allocator, event, successor)) == .duplicate);
    event.source_seq = null;
    _ = try log.emitDurable(allocator, event, successor);
    _ = try log.emitDurable(allocator, event, successor);
    try std.testing.expectEqual(2, fixture.captures);
    _ = try log.emitDurable(allocator, event, successor);
    try std.testing.expectEqual(3, fixture.captures);
    var latest = (try log.latestCheckpoint(allocator, event.run_id)).?;
    defer latest.deinit();
    try std.testing.expectEqual(8, latest.seq);
    try std.testing.expectEqualStrings("57", latest.state_json);
    try std.testing.expect(latest.compacted_at_ms != null);
}

test "a capture deadline cancels maintenance while the committed receipt stays usable" {
    const Fixture = struct {
        failure: ?compaction.Error = null,

        fn capture(_: ?*anyopaque, _: std.mem.Allocator, io: std.Io, _: journal.RunId, _: journal.Seq, _: std.Io.Clock.Timestamp) compaction.Error![]const u8 {
            try io.sleep(.fromSeconds(1), .awake);
            return "null";
        }

        fn failedCapture(context: ?*anyopaque, _: journal.RunId, err: compaction.Error) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.failure = err;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    var policy = try journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 1,
        .capture_timeout_ms = 10,
        .capture = .{ .context = null, .run = Fixture.capture },
        .observer = .{ .context = &fixture, .failure = Fixture.failedCapture },
    });
    defer policy.deinit();
    const log: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .noop, .digest = .standard, .compaction = &policy };
    const owner: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "owner" };
    const event: journal.Input = .{ .run_id = "run", .source_id = "producer", .event_type = "state", .payload = .null };
    try memory.setOwner(io, event.run_id, owner);
    try std.testing.expect((try log.emitDurable(allocator, event, owner)) == .accepted);
    try std.testing.expectEqual(error.CaptureTimedOut, fixture.failure.?);
    try std.testing.expectEqual(@as(?journal.Seq, 0), (try log.head(event.run_id)).max_seq);
    try std.testing.expect(try log.latestCheckpoint(allocator, event.run_id) == null);
}

test "a canceled writer retains its commit and sees cancellation again" {
    const Fixture = struct {
        entered: std.Io.Event = .unset,
        failure: ?compaction.Error = null,

        fn capture(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, _: journal.RunId, _: journal.Seq, _: std.Io.Clock.Timestamp) compaction.Error![]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
            fixture.entered.set(io);
            try io.sleep(.fromSeconds(5), .awake);
            return "null";
        }

        fn failedCapture(context: ?*anyopaque, _: journal.RunId, err: compaction.Error) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.failure = err;
        }

        fn append(log: journal.Journal, allocator: std.mem.Allocator, event: journal.Input, owner: journal.OwnerId) journal.JournalError!bool {
            if (try log.emitDurable(allocator, event, owner) != .accepted) return false;
            log.io.checkCancel() catch return true;
            return false;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    var policy = try journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 1,
        .capture = .{ .context = &fixture, .run = Fixture.capture },
        .observer = .{ .context = &fixture, .failure = Fixture.failedCapture },
    });
    defer policy.deinit();
    const log: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .noop, .digest = .standard, .compaction = &policy };
    const owner: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "owner" };
    const event: journal.Input = .{ .run_id = "run", .source_id = "producer", .event_type = "state", .payload = .null };
    try memory.setOwner(io, event.run_id, owner);
    var task = try io.concurrent(Fixture.append, .{ log, allocator, event, owner });
    errdefer _ = task.cancel(io) catch |err| std.log.warn("journal cancellation fixture stopped ({t})", .{err});
    try fixture.entered.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(1) } });
    const canceled = try task.cancel(io);
    try std.testing.expectEqual(@as(?compaction.Error, null), fixture.failure);
    try std.testing.expectEqual(@as(?journal.Seq, 0), (try log.head(event.run_id)).max_seq);
    try std.testing.expect(try log.latestCheckpoint(allocator, event.run_id) == null);
    try std.testing.expect(canceled);
}

test "a slow capture releases journal admission and a second commit can settle" {
    const Fixture = struct {
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        failures: std.atomic.Value(usize) = .init(0),

        fn capture(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, _: journal.RunId, _: journal.Seq, _: std.Io.Clock.Timestamp) compaction.Error![]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
            fixture.entered.set(io);
            try fixture.release.wait(io);
            return "null";
        }

        fn failedCapture(context: ?*anyopaque, _: journal.RunId, _: compaction.Error) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            _ = fixture.failures.fetchAdd(1, .monotonic);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    var policy = try journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 1,
        .capture_timeout_ms = 2000,
        .capture = .{ .context = &fixture, .run = Fixture.capture },
        .observer = .{ .context = &fixture, .failure = Fixture.failedCapture },
    });
    defer policy.deinit();
    const log: journal.Journal = .{ .io = io, .store = memory.store(), .redactor = .noop, .digest = .standard, .compaction = &policy };
    const owner: journal.OwnerId = .{ .host_id = "host", .pid = 1, .nonce = "owner" };
    const event: journal.Input = .{ .run_id = "run", .source_id = "producer", .event_type = "state", .payload = .null };
    try memory.setOwner(io, event.run_id, owner);
    var first = try io.concurrent(journal.Journal.emitDurable, .{ log, allocator, event, owner });
    defer {
        fixture.release.set(io);
        if (first.await(io)) |_| {} else |err| std.log.warn("journal fixture completion failed ({t})", .{err});
    }
    try fixture.entered.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(1) } });
    const second = try log.emitDurable(allocator, event, owner);
    try std.testing.expectEqual(1, second.accepted.seq);
    try std.testing.expect(!fixture.release.isSet());
    fixture.release.set(io);
    try std.testing.expectEqual(0, (try first.await(io)).accepted.seq);
    try std.testing.expectEqual(0, fixture.failures.load(.monotonic));
    var saved = (try log.latestCheckpoint(allocator, event.run_id)).?;
    defer saved.deinit();
    try std.testing.expectEqual(1, saved.seq);
    try std.testing.expect(saved.compacted_at_ms != null);
}

test "a blocked retained count leaves another run's maintenance admission available" {
    const Fixture = struct {
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        fast_done: std.Io.Event = .unset,
        failures: std.atomic.Value(usize) = .init(0),
        io: std.Io,

        fn count(context: *const anyopaque, run: journal.RunId) journal.JournalError!u64 {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context)));
            if (std.mem.eql(u8, "slow", run)) {
                fixture.entered.set(fixture.io);
                try fixture.release.wait(fixture.io);
            }
            return 1;
        }

        fn capture(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: journal.RunId, _: journal.Seq, _: std.Io.Clock.Timestamp) compaction.Error![]const u8 {
            return error.InvalidEvent;
        }

        fn target(_: *const anyopaque, _: journal.RunId, _: u32) journal.JournalError!?journal.Seq {
            return error.InvalidEvent;
        }

        fn commit(_: *const anyopaque, _: std.mem.Allocator, _: journal.CheckpointOptions, _: journal.OwnerId) journal.JournalError!void {
            return error.InvalidEvent;
        }

        fn failure(context: ?*anyopaque, _: journal.RunId, _: compaction.Error) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            _ = fixture.failures.fetchAdd(1, .monotonic);
        }

        fn note(fixture: *@This(), policy: *journal.CompactionPolicy, id: journal.RunId, done: bool) void {
            policy.noteThrough(.{ .context = fixture, .io = fixture.io, .count = count, .candidate = target, .commit = commit }, id, 1, .unfenced);
            if (done) fixture.fast_done.set(fixture.io);
        }
    };
    const io = std.testing.io;
    var fixture: Fixture = .{ .io = io };
    var policy = try journal.CompactionPolicy.init(std.testing.allocator, .{
        .entry_threshold = 2,
        .capture = .{ .context = null, .run = Fixture.capture },
        .observer = .{ .context = &fixture, .failure = Fixture.failure },
    });
    defer policy.deinit();
    var slow = try io.concurrent(Fixture.note, .{ &fixture, &policy, @as(journal.RunId, "slow"), false });
    defer {
        fixture.release.set(io);
        slow.await(io);
    }
    const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } };
    try fixture.entered.waitTimeout(io, timeout);
    var fast = try io.concurrent(Fixture.note, .{ &fixture, &policy, @as(journal.RunId, "fast"), true });
    defer {
        fixture.release.set(io);
        fast.cancel(io);
    }
    try fixture.fast_done.waitTimeout(io, timeout);
    try std.testing.expectEqual(0, fixture.failures.load(.monotonic));
}
