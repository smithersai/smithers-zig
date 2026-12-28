//! Native queued writes share producer floors with a caller-owned transaction.
const std = @import("std");
const database = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
const journal = @import("../journal.zig");
const model = @import("../journal/model.zig");
const native = @import("../journal_upstream_store.zig");

const Allocator = std.mem.Allocator;
const Error = database.DatabaseError;
const Tx = database.Transaction;
const testing = std.testing;
const id = "lossy-transaction";
const services: native.AppendServices = .{ .clock = .{ .context = null, .now = timestamp }, .redactor = .structural, .digest = .standard };

pub fn run(base: native.Store, allocator: Allocator) !void {
    var reservations = try native.Reservations.init(allocator, .{});
    defer reservations.deinit();
    var observed: Observation = .{};
    var store = base;
    store.reservations = &reservations;
    var queue = try native.LossyQueue.init(allocator, store, services, .{
        .capacity = 1,
        .batch_size = 1,
        .bytes = 320,
        .overflow = .drop_newest,
        .observer = .{ .context = &observed, .lost = Observation.report },
    });
    defer queue.deinit() catch |err| std.log.err("lossy fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("lossy fixture closed with {d} loss reports ({t})", .{ loss.count, loss.code });

    var fixture: Fixture = .{ .store = store, .queue = &queue, .allocator = allocator };
    try store.writer.write(.{ .context = &fixture, .run = Fixture.stage });
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    try testing.expectEqual(0, observed.count);
    const indexed = try queue.emitLossy(allocator, event("queued", 1));
    try testing.expectEqual(native.LossyReceipt{ .duplicate = .{ .seq = 4, .source_seq = 1, .status = .committed } }, indexed);
    {
        var page = try store.entries(allocator, .{ .run_id = id, .limit = 10 }, null);
        defer page.deinit();
        try testing.expectEqual(3, page.entries.len);
        for (page.entries, [_]u64{ 0, 3, 4 }, [_]u64{ 0, 0, 1 }) |row, seq, producer| {
            try testing.expectEqual(seq, row.seq);
            try testing.expectEqual(producer, row.source_seq);
        }
        try testing.expectEqualStrings("queued", page.entries[2].event_type);
    }

    const external = try store.append(allocator, event("external", 8), .unfenced, services);
    try testing.expectEqual(5, external.accepted.seq);
    const conflicting = try queue.emitLossy(allocator, event("different", 8));
    try testing.expectEqual(native.LossyReceipt{ .accepted = .{ .seq = 6, .source_seq = 8 } }, conflicting);
    try testing.expectEqualDeep(@as(?native.LossyLoss, .{ .code = .idempotency_conflict, .count = 1 }), try queue.flush());
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    try testing.expectEqual(1, observed.count);

    try testing.expectEqual(native.LossyReceipt{ .accepted = .{ .seq = 7, .source_seq = 9 } }, try queue.emitLossy(allocator, event("recovered", null)));
    try testing.expectEqual(@as(?native.LossyLoss, null), queue.close());
    try testing.expectError(error.JournalClosed, queue.emitLossy(allocator, event("closed", null)));
    var recovered = try store.entries(allocator, .{ .run_id = id, .after = 5, .limit = 10 }, null);
    defer recovered.deinit();
    try testing.expectEqual(1, recovered.entries.len);
    try testing.expectEqual(7, recovered.entries[0].seq);
    try testing.expectEqualStrings("recovered", recovered.entries[0].event_type);
    try coldProducerFloor(base, store, allocator);
    try compactDrainsRun(base, store, allocator);
    try interruptManualDrain(store, allocator);
    try compactInsideWriter(base, store, allocator, "lossy-compact-rolled-back", .rollback);
    try compactInsideWriter(base, store, allocator, "lossy-compact-parent-rollback", .rollback_savepoint);
    try compactInsideWriter(base, store, allocator, "lossy-compact-committed", .commit);
    try compactAutomatically(base, store, allocator, "lossy-compact-automatic", .complete);
    try compactAutomatically(base, store, allocator, "lossy-compact-drain-timeout", .timeout);
    try compactAutomatically(base, store, allocator, "lossy-compact-drain-cancel", .cancel);
    try compactAutomatically(base, store, allocator, "lossy-compact-drain-close", .close);
    try compactAutomatically(base, store, allocator, "lossy-compact-live-notice", .live_notice);
    try reportExternalCompaction(base, store, allocator);
    try dropOldest(store, allocator);
    try rollbackBatch(store, allocator);
    try preserveInlineReceipt(base, store, allocator);
}

fn reportExternalCompaction(base: native.Store, store: native.Store, allocator: Allocator) !void {
    const run_id = "lossy-external-compaction";
    const owner: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "lease" };
    const Lease = struct {
        fn seed(_: ?*anyopaque, tx: *Tx) Error!void {
            _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('lossy-external-compaction','host',42,'lease')", &.{}, null);
        }
    };
    try base.writer.write(.{ .context = null, .run = Lease.seed });
    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{ .observer = .{ .context = &observed, .lost = Observation.report } });
    defer queue.deinit() catch |err| std.log.err("external compaction fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("external compaction fixture closed with {d} losses", .{loss.count});
    var row = event("prime allocation", 0);
    row.run_id = run_id;
    _ = try queue.emitLossy(allocator, row);
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    for (1..4) |sequence| {
        row.source_seq = sequence;
        _ = try base.append(allocator, row, .unfenced, services);
    }
    var checkpoint = try base.checkpoint(allocator, .{ .run_id = run_id, .seq = 3, .state_json = "{}" }, owner, services.clock, null);
    defer checkpoint.deinit();
    _ = try base.compact(allocator, .{ .run_id = run_id }, owner, .{ .clock = services.clock, .readers = .none, .digest = .standard }, null);

    row.source_seq = 11;
    try testing.expectEqual(1, (try queue.emitLossy(allocator, row)).accepted.seq);
    const loss = (try queue.flush()) orelse return error.MissingCompactionLoss;
    try testing.expectEqualDeep(native.LossyLoss{ .code = .compacted, .checkpoint_seq = 3, .count = 1 }, loss);
    row.source_seq = 12;
    try testing.expectEqual(4, (try queue.emitLossy(allocator, row)).accepted.seq);
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    try testing.expectEqual(1, observed.count);
}

fn compactDrainsRun(base: native.Store, store: native.Store, allocator: Allocator) !void {
    const io = store.writer.io;
    const run_id = "lossy-compaction-fixture";
    const owner: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "lease" };
    const Harness = struct {
        queue: *native.LossyQueue,
        allocator: Allocator,
        services: native.CompactServices,
        task: ?std.Io.Future(native.LossyCompactionError!model.Compacted) = null,

        fn seed(_: ?*anyopaque, tx: *Tx) Error!void {
            _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('lossy-compaction-fixture','host',42,'lease')", &.{}, null);
        }

        fn stage(context: ?*anyopaque, tx: *Tx) Error!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            var payload = event("overlapping reservation", 19);
            payload.run_id = run_id;
            const receipt = fixture.queue.emitLossyInTransaction(tx, fixture.allocator, payload) catch |err| return asDatabase(err);
            if (receipt != .accepted or receipt.accepted.seq != 1) return error.InvalidTransaction;
            native.LossyQueue.testing.waitForBatch(fixture.queue, 1) catch |err| return if (err == error.Canceled) error.Canceled else error.Busy;
            fixture.task = tx.writer.io.concurrent(compact, .{fixture}) catch return error.DatabaseIo;
        }

        fn compact(fixture: *const @This()) native.LossyCompactionError!model.Compacted {
            return fixture.queue.compact(fixture.allocator, .{ .run_id = run_id }, owner, fixture.services, null);
        }

        fn behind(_: ?*anyopaque, _: std.Io, _: model.RunId, _: model.Seq) Error!bool {
            return false;
        }
    };
    try store.writer.write(.{ .context = null, .run = Harness.seed });
    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{ .observer = .{ .context = &observed, .lost = Observation.report } });
    defer queue.deinit() catch |err| std.log.err("lossy compaction fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("lossy compaction fixture closed with {d} losses", .{loss.count});

    var row = event("prime allocation", 0);
    row.run_id = run_id;
    _ = try queue.emitLossy(allocator, row);
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    for (1..4) |sequence| {
        row.source_seq = sequence;
        _ = try base.append(allocator, row, .unfenced, services);
    }
    var checkpoint = try base.checkpoint(allocator, .{ .run_id = run_id, .seq = 3, .state_json = "{}" }, owner, services.clock, null);
    defer checkpoint.deinit();
    var fixture: Harness = .{ .queue = &queue, .allocator = allocator, .services = .{ .clock = services.clock, .digest = .standard, .readers = .none } };
    defer if (fixture.task) |*task| {
        _ = task.cancel(io) catch |err| if (err != error.Canceled) std.log.err("lossy compaction fixture: {t}", .{err});
    };
    fixture.services.readers = .{ .context = null, .check = Harness.behind };
    try testing.expectError(error.ReaderBehind, fixture.compact());
    fixture.services.readers = .none;
    try store.writer.write(.{ .context = &fixture, .run = Harness.stage });
    var running = fixture.task orelse return error.CompactionNotStarted;
    fixture.task = null;
    try testing.expectEqualDeep(model.Compacted{ .checkpoint_seq = 3, .deleted = 3 }, try running.await(io));
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    var entries = try store.entries(allocator, .{ .run_id = run_id, .after = 3, .limit = 4 }, null);
    defer entries.deinit();
    try testing.expectEqual(1, entries.entries.len);
    try testing.expectEqual(4, entries.entries[0].seq);
    try testing.expectEqual(19, entries.entries[0].source_seq);
}

fn compactInsideWriter(base: native.Store, store: native.Store, allocator: Allocator, run_id: model.RunId, stop: enum { commit, rollback, rollback_savepoint }) !void {
    const owner: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "lease" };
    const rollback = stop != .commit;
    const Harness = struct {
        queue: *native.LossyQueue,
        allocator: Allocator,
        run_id: model.RunId,
        rollback: bool,

        fn seed(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            _ = try tx.execute(database.bindSql("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES (?1,'host',42,'lease')", tx.writer.client.dialect), &.{.{ .text = state.run_id }}, null);
        }

        fn stage(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            for ([_]u64{ 11, 12 }, 1..) |producer, seq| {
                var input = event("scoped reservation", producer);
                input.run_id = state.run_id;
                const receipt = state.queue.emitLossyInTransaction(tx, state.allocator, input) catch |err| return asDatabase(err);
                if (receipt != .accepted or receipt.accepted.seq != seq) return error.InvalidTransaction;
                if (seq == 1) native.LossyQueue.testing.waitForBatch(state.queue, 1) catch |err| return if (err == error.Canceled) error.Canceled else error.Busy;
            }
            const deps: native.CompactServices = .{ .clock = services.clock, .readers = .none, .digest = .standard };
            const compacted = state.queue.compactInTransaction(tx, state.allocator, .{ .run_id = state.run_id }, owner, deps, null) catch |err| return asDatabase(err);
            if (compacted.checkpoint_seq != 3 or compacted.deleted != 3) return error.InvalidTransaction;
            if (state.rollback) {
                var overflow = event("another run", null);
                overflow.run_id = "lossy-compact-overflow";
                const refused = state.queue.emitLossyInTransaction(tx, state.allocator, overflow) catch |err| return asDatabase(err);
                if (refused != .dropped) return error.InvalidTransaction;
                return error.Canceled;
            }
            var after = event("admitted after inline retirement", 13);
            after.run_id = state.run_id;
            const queued = state.queue.emitLossyInTransaction(tx, state.allocator, after) catch |err| return asDatabase(err);
            if (queued != .accepted or queued.accepted.seq != 6) return error.InvalidTransaction;
            if (tx.savepoint(.{ .context = context, .run = compactAndRollback })) |_| {
                return error.InvalidTransaction;
            } else |err| if (err != error.Canceled) return err;
        }

        fn compactAndRollback(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            const deps: native.CompactServices = .{ .clock = services.clock, .readers = .none, .digest = .standard };
            const result = state.queue.compactInTransaction(tx, state.allocator, .{ .run_id = state.run_id }, owner, deps, null) catch |err| return asDatabase(err);
            if (result.checkpoint_seq != 3 or result.deleted != 0) return error.InvalidTransaction;
            return error.Canceled;
        }

        fn parent(context: ?*anyopaque, tx: *Tx) Error!void {
            if (tx.savepoint(.{ .context = context, .run = stage })) |_| {
                return error.InvalidTransaction;
            } else |err| if (err != error.Canceled) return err;
        }
    };
    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{
        .capacity = if (rollback) 1 else 2,
        .batch_size = 1,
        .overflow = .drop_oldest,
        .observer = .{ .context = &observed, .lost = Observation.report },
    });
    defer queue.deinit() catch |err| std.log.err("scoped compaction fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("scoped compaction fixture closed with {d} losses", .{loss.count});
    var state: Harness = .{ .queue = &queue, .allocator = allocator, .run_id = run_id, .rollback = rollback };
    try store.writer.write(.{ .context = &state, .run = Harness.seed });

    var row = event("prime allocation", 0);
    row.run_id = run_id;
    _ = try queue.emitLossy(allocator, row);
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    for (1..4) |sequence| {
        row.source_seq = sequence;
        _ = try base.append(allocator, row, .unfenced, services);
    }
    var checkpoint = try base.checkpoint(allocator, .{ .run_id = run_id, .seq = 3, .state_json = "{}" }, owner, services.clock, null);
    defer checkpoint.deinit();
    const body: database.Body = .{ .context = &state, .run = if (stop == .rollback_savepoint) Harness.parent else Harness.stage };
    const result = store.writer.writeWithOptions(body, .{ .partition = run_id });
    if (stop == .rollback) try testing.expectError(error.Canceled, result) else try result;
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    var latest = (try store.latestCheckpoint(allocator, run_id)) orelse return error.MissingCheckpoint;
    defer latest.deinit();
    try testing.expectEqual(rollback, latest.compacted_at_ms == null);
    var rows = try store.entries(allocator, .{ .run_id = run_id, .after = 3, .limit = 5 }, null);
    defer rows.deinit();
    try testing.expectEqual(if (rollback) 2 else @as(usize, 3), rows.entries.len);
    for (rows.entries, 0..) |entry, index| {
        try testing.expectEqual(4 + index, entry.seq);
        try testing.expectEqual(11 + index, entry.source_seq);
    }
}

fn interruptManualDrain(store: native.Store, allocator: Allocator) !void {
    const run_id = "lossy-manual-drain-interrupted";
    const Task = struct {
        fn run(queue: *native.LossyQueue, memory: Allocator) native.LossyCompactionError!model.Compacted {
            return queue.compact(memory, .{ .run_id = run_id }, .{ .host_id = "host", .pid = 42, .nonce = "lease" }, .{
                .clock = services.clock,
                .readers = .none,
                .digest = .standard,
            }, null);
        }

        fn finish(task: *std.Io.Future(native.LossyCompactionError!model.Compacted), io: std.Io) void {
            _ = task.cancel(io) catch |err| switch (err) {
                error.Canceled, error.CompactionDrainTimedOut, error.JournalClosed => {},
                else => std.log.err("manual compaction fixture failed: {t}", .{err}),
            };
        }
    };
    const io = store.writer.io;
    const guard: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };
    var sync: native.LossyQueue.testing.Sync = .{};
    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{
        .drain_timeout_ms = 500,
        .observer = .{ .context = &observed, .lost = Observation.report },
    });
    defer queue.deinit() catch |err| std.log.err("manual compaction fixture cleanup failed: {t}", .{err});
    native.LossyQueue.testing.coordinate(&queue, &sync);
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("manual compaction fixture closed with {d} losses", .{loss.count});
    defer sync.write.set(io);
    var row = event("parked during manual drain", 0);
    row.run_id = run_id;
    _ = try queue.emitLossy(allocator, row);
    try native.LossyQueue.testing.waitForBatch(&queue, 1);

    try testing.expectError(error.CompactionDrainTimedOut, Task.run(&queue, allocator));
    try testing.expect(sync.draining.isSet());
    sync.draining.reset();
    {
        var task = try io.concurrent(Task.run, .{ &queue, allocator });
        defer Task.finish(&task, io);
        try sync.draining.waitTimeout(io, guard);
        try testing.expectError(error.Canceled, task.cancel(io));
    }
    sync.draining.reset();
    var task = try io.concurrent(Task.run, .{ &queue, allocator });
    defer Task.finish(&task, io);
    try sync.draining.waitTimeout(io, guard);
    var closing = try io.concurrent(native.LossyQueue.close, .{&queue});
    defer {
        sync.write.set(io);
        _ = closing.await(io);
    }
    try testing.expectError(error.JournalClosed, task.await(io));
    sync.write.set(io);
    try testing.expectEqual(@as(?native.LossyLoss, null), closing.await(io));
    try testing.expectEqual(0, observed.count);
    var rows = try store.entries(allocator, .{ .run_id = run_id, .limit = 1 }, null);
    defer rows.deinit();
    try testing.expectEqual(1, rows.entries.len);
    try testing.expectEqualStrings(row.event_type, rows.entries[0].event_type);
}

fn compactAutomatically(base: native.Store, store: native.Store, allocator: Allocator, run_id: model.RunId, completion: enum { complete, timeout, cancel, close, live_notice }) !void {
    const owner: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "lease" };
    const Harness = struct {
        coordinated: native.Store,
        queue: *native.LossyQueue,
        allocator: Allocator,
        run_id: model.RunId,
        captures: usize = 0,
        failure: ?journal.CompactionPolicyError = null,

        fn seed(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            _ = try tx.execute(database.bindSql("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES (?1,'host',42,'lease')", tx.writer.client.dialect), &.{.{ .text = state.run_id }}, null);
        }

        fn trigger(state: *@This()) Error!void {
            try state.coordinated.writer.writeWithOptions(.{ .context = state, .run = commitTrigger }, .{ .partition = state.run_id });
            try state.coordinated.writer.io.checkCancel();
        }

        fn closeWithNotice(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            var row = event("recorded before the queue closed", 12);
            row.run_id = state.run_id;
            const receipt = state.coordinated.appendInTransaction(tx, state.allocator, row, .{ .owned = owner }, services) catch |err| return asDatabase(err);
            if (receipt != .accepted or receipt.accepted.seq != 5) return error.InvalidTransaction;
            if (state.queue.close() != null) return error.InvalidTransaction;
            if (state.queue.deinit()) |_| {
                return error.InvalidTransaction;
            } else |err| if (err != error.ReaderBehind) return asDatabase(err);
        }

        fn commitTrigger(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            var row = event("queued before automatic capture", 11);
            row.run_id = state.run_id;
            const receipt = state.queue.emitLossyInTransaction(tx, state.allocator, row) catch |err| return asDatabase(err);
            if (receipt != .accepted or receipt.accepted.seq != 2) return error.InvalidTransaction;
            native.LossyQueue.testing.waitForBatch(state.queue, 1) catch |err| return if (err == error.Canceled) error.Canceled else error.Busy;
            row.source_seq = 12;
            row.event_type = "automatic capture trigger";
            const durable = state.coordinated.appendInTransaction(tx, state.allocator, row, .{ .owned = owner }, services) catch |err| return asDatabase(err);
            if (durable != .accepted or durable.accepted.seq != 5) return error.InvalidTransaction;
        }

        fn capture(context: ?*anyopaque, _: Allocator, _: std.Io, id_read: model.RunId, seq: model.Seq, _: std.Io.Clock.Timestamp) journal.CompactionPolicyError![]const u8 {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
            if (!std.mem.eql(u8, state.run_id, id_read) or seq != 5) return error.CheckpointInvalid;
            state.captures += 1;
            return "{\"automatic\":true}";
        }

        fn failed(context: ?*anyopaque, id_read: model.RunId, err: journal.CompactionPolicyError) void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return));
            state.failure = if (std.mem.eql(u8, state.run_id, id_read)) err else error.InvalidEvent;
        }
    };
    const io = store.writer.io;
    var registry = try native.ReaderRegistry.init(allocator, io, 4);
    defer registry.deinit() catch |err| std.log.err("automatic compaction fixture reader cleanup failed: {t}", .{err});
    var fixture: Harness = undefined;
    var policy = try journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 3,
        .capture = .{ .context = &fixture, .run = Harness.capture },
        .observer = .{ .context = &fixture, .failure = Harness.failed },
    });
    defer policy.deinit();
    var configured = store;
    configured.compaction = .{ .policy = &policy, .readers = &registry, .clock = services.clock, .digest = .standard };
    var observed: Observation = .{};
    var sync: native.LossyQueue.testing.Sync = .{};
    var queue = try native.LossyQueue.init(allocator, configured, services, .{
        .observer = .{ .context = &observed, .lost = Observation.report },
        .drain_timeout_ms = if (completion == .timeout) 500 else 5_000,
    });
    defer queue.deinit() catch |err| std.log.err("automatic compaction fixture cleanup failed: {t}", .{err});
    fixture = .{ .coordinated = queue.coordinatedStore(), .queue = &queue, .allocator = allocator, .run_id = run_id };
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("automatic compaction fixture closed with {d} losses", .{loss.count});
    defer sync.write.set(io);
    try store.writer.write(.{ .context = &fixture, .run = Harness.seed });

    var row = event("prime allocation", 0);
    row.run_id = run_id;
    for (0..2) |sequence| {
        row.source_seq = sequence;
        _ = try queue.emitLossy(allocator, row);
    }
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    for (2..5) |sequence| {
        row.source_seq = sequence;
        _ = try base.append(allocator, row, .unfenced, services);
    }
    if (completion == .live_notice) {
        try store.writer.write(.{ .context = &fixture, .run = Harness.closeWithNotice });
        try queue.deinit();
        try testing.expectEqual(0, fixture.captures);
        try testing.expectEqual(@as(?journal.CompactionPolicyError, null), fixture.failure);
        var saved = try base.entries(allocator, .{ .run_id = run_id, .after = 4, .limit = 1 }, null);
        defer saved.deinit();
        try testing.expectEqual(1, saved.entries.len);
        try testing.expectEqual(12, saved.entries[0].source_seq);
        return;
    }
    native.LossyQueue.testing.coordinate(&queue, &sync);
    var trigger = try io.concurrent(Harness.trigger, .{&fixture});
    defer {
        sync.write.set(io);
        _ = trigger.cancel(io) catch |err| if (err != error.Canceled) std.log.err("automatic compaction fixture writer failed: {t}", .{err});
    }
    try sync.draining.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    var lease = try registry.guardCompaction(run_id);
    lease.close();
    try testing.expectEqual(@as(?model.Checkpoint, null), try base.latestCheckpoint(allocator, run_id));
    switch (completion) {
        .complete => {
            sync.write.set(io);
            try trigger.await(io);
        },
        .timeout => {
            try trigger.await(io);
            sync.write.set(io);
        },
        .cancel => {
            try testing.expectError(error.Canceled, trigger.cancel(io));
            sync.write.set(io);
        },
        .close => {
            var closing = try io.concurrent(native.LossyQueue.close, .{&queue});
            defer {
                sync.write.set(io);
                _ = closing.await(io);
            }
            try trigger.await(io);
            sync.write.set(io);
            try testing.expectEqual(@as(?native.LossyLoss, null), closing.await(io));
        },
        .live_notice => return error.InvalidTestCase,
    }
    const failure: ?journal.CompactionPolicyError = switch (completion) {
        .timeout => error.CompactionDrainTimedOut,
        .close => error.JournalClosed,
        .complete, .cancel, .live_notice => null,
    };
    try testing.expectEqual(failure, fixture.failure);
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    try testing.expectEqual(1, fixture.captures);
    if (try base.latestCheckpoint(allocator, run_id)) |checkpoint| {
        var latest = checkpoint;
        defer latest.deinit();
        try testing.expect(completion == .complete);
        try testing.expectEqual(5, latest.seq);
        try testing.expect(latest.compacted_at_ms != null);
        try testing.expectEqualStrings("{\"automatic\":true}", latest.state_json);
    } else try testing.expect(completion != .complete);
    var remaining = try base.entries(allocator, .{ .run_id = run_id, .after = 4, .limit = 3 }, null);
    defer remaining.deinit();
    try testing.expectEqual(2, remaining.entries.len);
    try testing.expectEqual(12, remaining.entries[0].source_seq);
    try testing.expectEqual(11, remaining.entries[1].source_seq);
    row.source_seq = 11;
    row.event_type = "queued before automatic capture";
    const saved = try base.append(allocator, row, .unfenced, services);
    try testing.expect(saved == .duplicate);
}

fn coldProducerFloor(base: native.Store, store: native.Store, allocator: Allocator) !void {
    var original = event("earlier durable identity", 3);
    original.run_id = "lossy-cold-producer";
    _ = try base.append(allocator, original, .unfenced, services);
    var latest = original;
    latest.source_seq = 49;
    _ = try base.append(allocator, latest, .unfenced, services);
    try testing.expectEqual(model.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 3 } }, try store.append(allocator, original, .unfenced, services));

    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{ .observer = .{ .context = &observed, .lost = Observation.report } });
    defer queue.deinit() catch |err| std.log.err("cold producer fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("cold producer fixture closed with {d} losses", .{loss.count});
    var next = original;
    next.source_seq = null;
    next.event_type = "new cold producer event";
    try testing.expectEqual(native.LossyReceipt{ .accepted = .{ .seq = 3, .source_seq = 50 } }, try queue.emitLossy(allocator, next));
    try testing.expectEqual(@as(?native.LossyLoss, null), queue.flush());
    var saved = try store.entries(allocator, .{ .run_id = original.run_id, .after = 2, .limit = 4 }, null);
    defer saved.deinit();
    try testing.expectEqual(1, saved.entries.len);
    try testing.expectEqualStrings(next.event_type, saved.entries[0].event_type);
    try testing.expectEqual(50, saved.entries[0].source_seq);
}

fn dropOldest(store: native.Store, allocator: Allocator) !void {
    const run_id = "lossy-overflow";
    const Harness = struct {
        queue: *native.LossyQueue,
        allocator: Allocator,

        fn stage(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            for ([_][]const u8{ "held", "evicted", "latest" }, 0..) |label, seq| {
                var row = event(label, null);
                row.run_id = run_id;
                const receipt = state.queue.emitLossyInTransaction(tx, state.allocator, row) catch |err| return asDatabase(err);
                if (receipt != .accepted or receipt.accepted.seq != seq or receipt.accepted.evicted != (seq == 2)) return error.InvalidStatement;
                if (seq == 0) native.LossyQueue.testing.waitForBatch(state.queue, 1) catch |err| return if (err == error.Canceled) error.Canceled else error.Busy;
            }
            return error.Canceled;
        }
    };
    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{
        .capacity = 1,
        .batch_size = 1,
        .overflow = .drop_oldest,
        .observer = .{ .context = &observed, .lost = Observation.report },
    });
    defer queue.deinit() catch |err| std.log.err("lossy overflow fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("lossy overflow fixture closed with {d} losses", .{loss.count});
    var state: Harness = .{ .queue = &queue, .allocator = allocator };
    try testing.expectError(error.Canceled, store.writer.write(.{ .context = &state, .run = Harness.stage }));
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    // An idle queue owns no bytes, so the eviction returned its whole cost.
    try testing.expectEqual(0, queue.pending_bytes);
    try testing.expectEqual(0, observed.count);
    var rows = try store.entries(allocator, .{ .run_id = run_id, .limit = 8 }, null);
    defer rows.deinit();
    try testing.expectEqual(2, rows.entries.len);
    for (rows.entries, [_]u64{ 0, 2 }, [_][]const u8{ "held", "latest" }) |row, seq, label| {
        try testing.expectEqual(seq, row.seq);
        try testing.expectEqualStrings(label, row.event_type);
    }
}

fn rollbackBatch(store: native.Store, allocator: Allocator) !void {
    const run_id = "lossy-batch-rollback";
    const owner: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "lease" };
    const Harness = struct {
        queue: *native.LossyQueue,
        allocator: Allocator,
        store: native.Store,

        fn trigger(_: ?*anyopaque, tx: *Tx) Error!void {
            try dialect.trigger(tx, .{
                .name = "lossy_fixture_reject",
                .table = "flows_journal_events",
                .timing = .before,
                .event = .insert,
                .condition = dialect.TrustedSql.both("NEW.run_id = 'lossy-batch-rollback' AND NEW.event_type = 'reject batch'"),
                .action = .{ .reject = "lossy fixture aborted a batch" },
            });
            _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('lossy-batch-rollback','host',42,'lease')", &.{}, null);
        }

        fn stage(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            for ([_][]const u8{ "prior batch", "same batch", "reject batch" }, 0..) |label, seq| {
                var row = event(label, null);
                row.run_id = run_id;
                const receipt = state.queue.emitLossyInTransaction(tx, state.allocator, row) catch |err| return asDatabase(err);
                if (receipt != .accepted or receipt.accepted.seq != seq) return error.InvalidStatement;
                if (seq == 0) native.LossyQueue.testing.waitForBatch(state.queue, 1) catch |err| return if (err == error.Canceled) error.Canceled else error.Busy;
            }
            var overflow = event("overflow", null);
            overflow.run_id = run_id;
            if (state.queue.emitLossyInTransaction(tx, state.allocator, overflow)) |_| {
                return error.InvalidStatement;
            } else |err| if (err != error.QueueOverflow) return asDatabase(err);
        }

        fn compactDuringSettlement(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            try dialect.dropTrigger(tx, "lossy_fixture_reject", "flows_journal_events");
            var checkpoint = state.store.checkpointInTransaction(tx, state.allocator, .{ .run_id = run_id, .seq = 0, .state_json = "{}" }, owner, services.clock, null) catch |err| return asDatabase(err);
            defer checkpoint.deinit();
            const result = state.queue.compactInTransaction(tx, state.allocator, .{ .run_id = run_id }, owner, .{ .clock = services.clock, .readers = .none, .digest = .standard }, null) catch |err| return asDatabase(err);
            if (result.checkpoint_seq != 0 or result.deleted != 0) return error.InvalidTransaction;
        }
    };
    const Hold = struct {
        io: std.Io,
        reported: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        observed: usize = 0,
        expired: bool = false,

        fn report(context: ?*anyopaque, loss: native.LossyLoss) void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return));
            state.observed += loss.count;
            state.reported.set(state.io);
            state.release.waitTimeout(state.io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(10) } }) catch {
                state.expired = true;
            };
        }
    };
    const io = store.writer.io;
    var observed: Hold = .{ .io = io };
    var queue = try native.LossyQueue.init(allocator, store, services, .{
        .capacity = 2,
        .batch_size = 2,
        .observer = .{ .context = &observed, .lost = Hold.report },
    });
    defer queue.deinit() catch |err| std.log.err("lossy rollback fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("lossy rollback fixture closed with {d} losses", .{loss.count});
    defer observed.release.set(io);
    try store.writer.write(.{ .context = null, .run = Harness.trigger });
    var state: Harness = .{ .queue = &queue, .allocator = allocator, .store = store };
    try store.writer.write(.{ .context = &state, .run = Harness.stage });
    try observed.reported.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(10) } });
    try store.writer.write(.{ .context = &state, .run = Harness.compactDuringSettlement });
    observed.release.set(io);
    try testing.expectEqualDeep(@as(?native.LossyLoss, .{ .code = .sink_failed, .count = 2 }), try queue.flush());
    try testing.expectEqual(2, observed.observed);
    try testing.expect(!observed.expired);
    var recovered = event("recovered batch", null);
    recovered.run_id = run_id;
    try testing.expectEqual(native.LossyReceipt{ .accepted = .{ .seq = 4, .source_seq = 4 } }, try queue.emitLossy(allocator, recovered));
    try testing.expectEqual(@as(?native.LossyLoss, null), queue.close());
    var rows = try store.entries(allocator, .{ .run_id = run_id, .limit = 8 }, null);
    defer rows.deinit();
    try testing.expectEqual(2, rows.entries.len);
    for (rows.entries, [_]u64{ 0, 4 }, [_][]const u8{ "prior batch", "recovered batch" }) |row, seq, label| {
        try testing.expectEqual(seq, row.seq);
        try testing.expectEqualStrings(label, row.event_type);
    }
}

fn preserveInlineReceipt(base: native.Store, store: native.Store, allocator: Allocator) !void {
    const run_id = "lossy-inline-receipt";
    const owner: model.OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "lease" };
    const Harness = struct {
        queue: *native.LossyQueue,
        allocator: Allocator,

        fn seed(_: ?*anyopaque, tx: *Tx) Error!void {
            try dialect.trigger(tx, .{
                .name = "lossy_fixture_reject_peer",
                .table = "flows_journal_events",
                .timing = .before,
                .event = .insert,
                .condition = dialect.TrustedSql.both("NEW.run_id = 'lossy-inline-reject'"),
                .action = .{ .reject = "lossy fixture refused a peer" },
            });
            _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('lossy-inline-receipt','host',42,'lease')", &.{}, null);
        }

        fn compact(context: ?*anyopaque, tx: *Tx) Error!void {
            const fixture: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            const result = fixture.queue.compactInTransaction(tx, fixture.allocator, .{ .run_id = run_id }, owner, .{ .clock = services.clock, .readers = .none, .digest = .standard }, null) catch |err| return asDatabase(err);
            if (result.checkpoint_seq != 3 or result.deleted != 3) return error.InvalidTransaction;
        }
    };
    const io = store.writer.io;
    var sync: native.LossyQueue.testing.Sync = .{};
    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{
        .capacity = 2,
        .batch_size = 2,
        .observer = .{ .context = &observed, .lost = Observation.report },
    });
    defer queue.deinit() catch |err| std.log.err("inline receipt fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("inline receipt fixture closed with {d} losses", .{loss.count});
    defer sync.write.set(io);
    try store.writer.write(.{ .context = null, .run = Harness.seed });

    var row = event("prime allocation", 0);
    row.run_id = run_id;
    _ = try queue.emitLossy(allocator, row);
    try testing.expectEqual(@as(?native.LossyLoss, null), try queue.flush());
    for (1..4) |sequence| {
        row.source_seq = sequence;
        _ = try base.append(allocator, row, .unfenced, services);
    }
    var checkpoint = try base.checkpoint(allocator, .{ .run_id = run_id, .seq = 3, .state_json = "{}" }, owner, services.clock, null);
    defer checkpoint.deinit();

    native.LossyQueue.testing.coordinate(&queue, &sync);
    var blocker = event("park worker", 0);
    blocker.run_id = "lossy-inline-blocker";
    _ = try queue.emitLossy(allocator, blocker);
    try native.LossyQueue.testing.waitForBatch(&queue, 1);
    row.source_seq = 11;
    const staged = try queue.emitLossy(allocator, row);
    try testing.expectEqual(1, staged.accepted.seq);
    var reject = event("trigger fails", 0);
    reject.run_id = "lossy-inline-reject";
    _ = try queue.emitLossy(allocator, reject);
    var fixture: Harness = .{ .queue = &queue, .allocator = allocator };
    try store.writer.write(.{ .context = &fixture, .run = Harness.compact });
    const committed: native.LossyReceipt = .{ .duplicate = .{ .seq = 4, .source_seq = 11, .status = .committed } };
    try testing.expectEqual(committed, try queue.emitLossy(allocator, row));
    sync.write.set(io);
    try testing.expectEqualDeep(@as(?native.LossyLoss, .{ .code = .sink_failed, .count = 1 }), try queue.flush());
    try testing.expectEqual(1, observed.count);
    try testing.expectEqual(committed, try queue.emitLossy(allocator, row));
    var entries = try base.entries(allocator, .{ .run_id = run_id, .after = 3, .limit = 4 }, null);
    defer entries.deinit();
    try testing.expectEqual(1, entries.entries.len);
    try testing.expectEqual(4, entries.entries[0].seq);
    try testing.expectEqual(11, entries.entries[0].source_seq);
}

const Fixture = struct {
    store: native.Store,
    queue: *native.LossyQueue,
    allocator: Allocator,

    fn stage(context: ?*anyopaque, tx: *Tx) Error!void {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        const allocator = fixture.allocator;
        const first = fixture.store.appendInTransaction(tx, allocator, event("durable", null), .unfenced, services) catch |err| return asDatabase(err);
        if (first != .accepted or first.accepted.seq != 0 or first.accepted.source_seq != 0) return error.InvalidStatement;
        var label = "queued".*;
        const admitted = fixture.queue.emitLossyInTransaction(tx, allocator, event(&label, null)) catch |err| return asDatabase(err);
        if (admitted != .accepted or admitted.accepted.seq != 1 or admitted.accepted.source_seq != 1) return error.InvalidStatement;
        @memset(&label, 'x');
        const cached = fixture.queue.emitLossyInTransaction(tx, allocator, event("queued", 1)) catch |err| return asDatabase(err);
        if (cached != .duplicate or cached.duplicate.status != .pending or cached.duplicate.seq != 1) return error.InvalidStatement;
        if (fixture.queue.emitLossyInTransaction(tx, allocator, event("different", 1))) |_| {
            return error.InvalidStatement;
        } else |err| if (err != error.IdempotencyConflict) return asDatabase(err);
        const dropped = fixture.queue.emitLossyInTransaction(tx, allocator, event("dropped deliberately", null)) catch |err| return asDatabase(err);
        if (dropped != .dropped or dropped.dropped.seq != 2 or dropped.dropped.source_seq != 2) return error.InvalidStatement;
        var overtook = event("overtook", null);
        overtook.source_id = "another producer";
        const peer = fixture.store.appendInTransaction(tx, allocator, overtook, .unfenced, services) catch |err| return asDatabase(err);
        if (peer != .accepted or peer.accepted.seq != 3 or peer.accepted.source_seq != 0) return error.InvalidStatement;
    }
};

const Observation = struct {
    count: usize = 0,

    fn report(context: ?*anyopaque, loss: native.LossyLoss) void {
        const state: *Observation = @ptrCast(@alignCast(context orelse return));
        state.count += loss.count;
    }
};

fn event(event_type: []const u8, seq: ?model.SourceSeq) model.Input {
    return .{ .run_id = id, .source_id = "producer", .source_seq = seq, .event_type = event_type, .payload = .null };
}

fn timestamp(_: ?*anyopaque, io: std.Io) model.JournalError!u64 {
    try io.checkCancel();
    return 39;
}

fn asDatabase(err: native.TransactionError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| cause,
        else => error.InvalidStatement,
    };
}
