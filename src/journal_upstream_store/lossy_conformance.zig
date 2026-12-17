//! Native queued writes share producer floors with a caller-owned transaction.
const std = @import("std");
const database = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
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
    try dropOldest(store, allocator);
    try rollbackBatch(store, allocator);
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
    const Harness = struct {
        queue: *native.LossyQueue,
        allocator: Allocator,

        fn trigger(_: ?*anyopaque, tx: *Tx) Error!void {
            try dialect.trigger(tx, .{
                .name = "lossy_fixture_reject",
                .table = "flows_journal_events",
                .timing = .before,
                .event = .insert,
                .condition = dialect.TrustedSql.both("NEW.run_id = 'lossy-batch-rollback' AND NEW.event_type = 'reject batch'"),
                .action = .{ .reject = "lossy fixture aborted a batch" },
            });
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
    };
    var observed: Observation = .{};
    var queue = try native.LossyQueue.init(allocator, store, services, .{
        .capacity = 2,
        .batch_size = 2,
        .observer = .{ .context = &observed, .lost = Observation.report },
    });
    defer queue.deinit() catch |err| std.log.err("lossy rollback fixture cleanup failed: {t}", .{err});
    try queue.start();
    defer if (queue.close()) |loss| std.log.warn("lossy rollback fixture closed with {d} losses", .{loss.count});
    try store.writer.write(.{ .context = null, .run = Harness.trigger });
    var state: Harness = .{ .queue = &queue, .allocator = allocator };
    try store.writer.write(.{ .context = &state, .run = Harness.stage });
    try testing.expectEqualDeep(@as(?native.LossyLoss, .{ .code = .sink_failed, .count = 2 }), try queue.flush());
    try testing.expectEqual(2, observed.count);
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
