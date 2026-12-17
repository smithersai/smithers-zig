//! Native SQL journal behavior over independent connections and a durable run fence.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const states = @import("../engine_store_sql.zig");
const runs = @import("../run_store.zig");
const journal = @import("../journal.zig");
const notifications = @import("../notifications.zig");

pub fn conformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Observer = struct {
        fn record(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 60;
        }
    };
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var path: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/journal.sqlite", .{path[0..length]}, 0);
    defer allocator.free(filename);
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, filename, .{});
    defer first.close() catch |err| std.log.err("closing first journal connection: {t}", .{err});
    var second = try sqlite.Connection.open(&library, io, filename, .{});
    defer second.close() catch |err| std.log.err("closing second journal connection: {t}", .{err});
    const observer: db.WriteObserver = .{ .context = null, .event = Observer.record };
    var left: db.DurableWriter = .{ .client = first.service(), .io = io, .allocator = allocator, .observer = observer };
    var right: db.DurableWriter = .{ .client = second.service(), .io = io, .allocator = allocator, .observer = observer };
    const state: states.SqlStore = .{ .writer = &left };
    try state.initialize();
    var consensus: journal.NativeConsensus = .{ .digest = .standard };
    var writer: journal.SqliteStore = .{ .writer = &left, .consensus = consensus.service(), .poll_interval_ms = 5 };
    defer writer.deinit() catch |err| std.log.err("closing journal writer: {t}", .{err});
    var reader: journal.SqliteStore = .{ .writer = &right, .consensus = consensus.service(), .poll_interval_ms = 5 };
    defer reader.deinit() catch |err| std.log.err("closing journal reader: {t}", .{err});
    try writer.initialize();
    try reader.initialize();

    const run_store: runs.RunStore = .{ .allocator = allocator, .io = io, .backend = state.service(), .digest = .standard, .clock = .{ .context = null, .now_ms = Observer.now } };
    const runtime: journal.Journal = .{ .io = io, .store = writer.service(), .redactor = .structural, .digest = .standard };
    const remote: journal.Journal = .{ .io = io, .store = reader.service(), .redactor = .structural, .digest = .standard };
    const id = "journal-fixture";
    const owner: journal.OwnerId = .{ .host_id = "fixture", .pid = 2, .nonce = "active" };
    const expired: journal.OwnerId = .{ .host_id = "fixture", .pid = 2, .nonce = "expired" };
    const event: journal.Input = .{ .run_id = id, .source_id = "test", .source_seq = 4, .event_type = "fixture.created", .payload = .{ .integer = 7 } };
    try std.testing.expectError(error.FenceLost, runtime.emitDurable(allocator, event, owner));
    try run_store.create(id, "{}");
    try std.testing.expectEqual(.activated, try run_store.claimAndOwn(id, .{}, .{ .host_id = owner.host_id, .pid = owner.pid, .nonce = owner.nonce }, 60, null));
    try std.testing.expectEqual(@as(u64, 0), (try runtime.emitDurable(allocator, event, owner)).accepted.seq);
    try std.testing.expectEqual(@as(u64, 4), (try remote.emitDurable(allocator, event, owner)).duplicate.source_seq);
    try std.testing.expectError(error.FenceLost, remote.emitDurable(allocator, event, expired));
    var diverged = event;
    diverged.payload = .{ .integer = 8 };
    try std.testing.expectError(error.IdempotencyConflict, remote.emitDurable(allocator, diverged, owner));
    var next = event;
    next.source_seq = null;
    next.event_type = "fixture.progress";
    try std.testing.expectEqual(@as(u64, 5), (try remote.emitDurable(allocator, next, owner)).accepted.source_seq);
    try std.testing.expectEqual(@as(u64, 6), (try runtime.emitDurable(allocator, next, owner)).accepted.source_seq);

    var filtered = try remote.entries(allocator, .{ .run_id = id, .order = .desc, .limit = 1, .event_types = &.{ "missing.one", "missing.two", "fixture.progress" } });
    defer filtered.deinit();
    try std.testing.expectEqual(@as(u64, 2), filtered.entries[0].seq);
    try std.testing.expect(filtered.has_more);
    var saved = try runtime.checkpoint(allocator, .{ .run_id = id, .seq = 2, .state_json = "{\"stage\":2}" }, owner, null);
    defer saved.deinit();
    try std.testing.expectEqualStrings("{\"stage\":2}", saved.state_json);
    var cross = try remote.stream(.{ .run_id = id, .limit = 1 }, null);
    defer cross.deinit();
    {
        var local = try runtime.stream(.{ .run_id = id, .limit = 1 }, null);
        defer local.deinit();
        var detail: journal.ErrorDetail = .{};
        try std.testing.expectError(error.ReaderBehind, runtime.compact(.{ .run_id = id }, owner, &detail));
        try std.testing.expectEqual(@as(?u64, 2), detail.checkpoint_seq);
        var page = (try local.next(allocator, .none, null)).?;
        defer page.deinit();
        try std.testing.expectEqual(@as(u64, 0), page.entries[0].seq);
    }
    const retired = try runtime.compact(.{ .run_id = id }, owner, null);
    try std.testing.expectEqual(@as(usize, 2), retired.deleted);
    try std.testing.expectEqual(@as(usize, 0), (try remote.compact(.{ .run_id = id }, owner, null)).deleted);
    var detail: journal.ErrorDetail = .{};
    try std.testing.expectError(error.Compacted, cross.next(allocator, .none, &detail));
    try std.testing.expectEqual(@as(?u64, 2), detail.checkpoint_seq);
    try std.testing.expectError(error.Compacted, remote.entries(allocator, .{ .run_id = id, .limit = 4 }));
    try std.testing.expectEqual(@as(u64, 0), (try remote.emitDurable(allocator, event, owner)).duplicate.seq);
    try std.testing.expectError(error.IdempotencyConflict, remote.emitDurable(allocator, diverged, owner));
    const after = try remote.head(id);
    try std.testing.expectEqual(@as(?u64, 1), after.after_seq);
    try std.testing.expectEqual(@as(?u64, 2), after.max_seq);

    var tail = try remote.stream(.{ .run_id = id, .after_sequence = 2 }, null);
    defer tail.deinit();
    const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(1) } };
    try std.testing.expect(try tail.next(allocator, timeout, null) == null);
    const receipt = try runtime.emitDurable(allocator, next, owner);
    try std.testing.expectEqual(@as(u64, 3), receipt.accepted.seq);
    try std.testing.expectEqual(@as(u64, 7), receipt.accepted.source_seq);
    var followed = (try tail.next(allocator, .none, null)).?;
    defer followed.deinit();
    try std.testing.expectEqual(@as(u64, 3), followed.entries[0].seq);
    var newest = try remote.entries(allocator, .{ .run_id = id, .order = .desc, .limit = 1 });
    defer newest.deinit();
    try std.testing.expectEqual(@as(u64, 3), newest.entries[0].seq);
    try std.testing.expect(newest.has_more);
    try std.testing.expectError(error.Compacted, remote.entries(allocator, .{ .run_id = id, .order = .desc, .limit = 2 }));

    var read_connection = try sqlite.Connection.open(&library, io, filename, .{ .read_only = true });
    defer read_connection.close() catch |err| std.log.err("closing read-only journal connection: {t}", .{err});
    var read_writer: db.DurableWriter = .{ .client = read_connection.service(), .io = io, .allocator = allocator, .observer = observer };
    var read_adapter: journal.SqliteStore = .{ .writer = &read_writer, .consensus = consensus.service(), .poll_interval_ms = 5 };
    defer read_adapter.deinit() catch |err| std.log.err("closing read-only journal service: {t}", .{err});
    const view: journal.Journal = .{ .io = io, .store = read_adapter.service(), .redactor = .structural, .digest = .standard };
    try std.testing.expectEqual(@as(?u64, 3), (try view.head(id)).max_seq);
    var viewed = try view.stream(.{ .run_id = id, .after_sequence = 2 }, null);
    defer viewed.deinit();
    var item = (try viewed.next(allocator, .none, null)).?;
    defer item.deinit();
    try std.testing.expectEqual(receipt.accepted.seq, item.entries[0].seq);
    try std.testing.expectError(error.SinkFailed, view.emitDurable(allocator, next, owner));

    const notify_sql: notifications.SqliteJournalStore = .{ .writer = &left, .redactor = .structural, .clock = .{ .context = null, .now_ms = Observer.now } };
    const queue: notifications.DurableQueue = .{ .backend = notify_sql.backend(), .digest = .standard };
    var queued = try queue.service().admit(allocator, "steering-fixture", .humanSteer("steering-fixture", "note", "person:test", .{ .string = "continue" }, null), null);
    defer queued.deinit();
    try std.testing.expectEqual(notifications.AdmissionDecision.admitted, queued.decision);
    var queued_events = try remote.entries(allocator, .{ .run_id = "steering-fixture", .limit = 10, .event_types = &.{notifications.admitted_event_type} });
    defer queued_events.deinit();
    try std.testing.expectEqual(@as(usize, 1), queued_events.entries.len);
    try std.testing.expectEqualStrings(notifications.admitted_event_type, queued_events.entries[0].event_type);

    const Maintenance = struct {
        log: journal.Journal,
        follower: ?journal.Follower = null,
        attach: bool = false,
        captures: usize = 0,
        failure: ?@import("compaction_policy.zig").Error = null,

        fn capture(context: ?*anyopaque, scratch: std.mem.Allocator, _: std.Io, run: journal.RunId, seq: journal.Seq, _: std.Io.Clock.Timestamp) @import("compaction_policy.zig").Error![]const u8 {
            const check: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
            check.captures += 1;
            if (check.attach) check.follower = try check.log.stream(.{ .run_id = run }, null);
            return try std.fmt.allocPrint(scratch, "{d}", .{seq});
        }

        fn failed(context: ?*anyopaque, _: journal.RunId, err: @import("compaction_policy.zig").Error) void {
            const check: *@This() = @ptrCast(@alignCast(context orelse return));
            check.failure = err;
        }
    };
    const maintained = "journal-maintenance-fixture";
    try run_store.create(maintained, "{}");
    try std.testing.expectEqual(.activated, try run_store.claimAndOwn(maintained, .{}, .{ .host_id = owner.host_id, .pid = owner.pid, .nonce = owner.nonce }, 60, null));
    const recorded: journal.Input = .{ .run_id = maintained, .source_id = "test", .event_type = "fixture.progress", .payload = .null };
    _ = try remote.emitDurableUnfenced(allocator, recorded);
    _ = try remote.emitDurableUnfenced(allocator, recorded);
    var maintenance: Maintenance = .{ .log = runtime };
    defer if (maintenance.follower) |*active| active.deinit();
    var policy = try journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 3,
        .capture = .{ .context = &maintenance, .run = Maintenance.capture },
        .observer = .{ .context = &maintenance, .failure = Maintenance.failed },
    });
    defer policy.deinit();
    var automatic = runtime;
    automatic.compaction = &policy;
    const committed = try automatic.emitDurable(allocator, recorded, owner);
    try std.testing.expectEqual(2, committed.accepted.seq);
    try std.testing.expectEqual(null, maintenance.failure);
    var replay = (try remote.latestCheckpoint(allocator, maintained)).?;
    defer replay.deinit();
    try std.testing.expectEqualStrings("2", replay.state_json);
    try std.testing.expect(replay.compacted_at_ms != null);
    try std.testing.expectError(error.Compacted, remote.entries(allocator, .{ .run_id = maintained, .limit = 1 }));

    // A follower admitted during capture still blocks the atomic retirement.
    const raced = "journal-maintenance-reader-fixture";
    try run_store.create(raced, "{}");
    try std.testing.expectEqual(.activated, try run_store.claimAndOwn(raced, .{}, .{ .host_id = owner.host_id, .pid = owner.pid, .nonce = owner.nonce }, 60, null));
    var candidate = recorded;
    candidate.run_id = raced;
    _ = try remote.emitDurableUnfenced(allocator, candidate);
    _ = try remote.emitDurableUnfenced(allocator, candidate);
    maintenance.attach = true;
    const durable = try automatic.emitDurable(allocator, candidate, owner);
    try std.testing.expectEqual(2, durable.accepted.seq);
    try std.testing.expectEqual(error.ReaderBehind, maintenance.failure.?);
    try std.testing.expect(try remote.latestCheckpoint(allocator, raced) == null);
    try std.testing.expectEqual(2, maintenance.captures);

    // While the same reader lags, the next attempt stops before capture.
    maintenance.attach = false;
    for (0..3) |_| _ = try automatic.emitDurable(allocator, candidate, owner);
    try std.testing.expectEqual(2, maintenance.captures);
    try std.testing.expect(try remote.latestCheckpoint(allocator, raced) == null);
    if (maintenance.follower) |*active| active.deinit();
    maintenance.follower = null;
    for (0..3) |_| _ = try automatic.emitDurable(allocator, candidate, owner);
    try std.testing.expectEqual(3, maintenance.captures);
    var recovered = (try remote.latestCheckpoint(allocator, raced)).?;
    defer recovered.deinit();
    try std.testing.expectEqualStrings("8", recovered.state_json);
    try std.testing.expect(recovered.compacted_at_ms != null);
}
