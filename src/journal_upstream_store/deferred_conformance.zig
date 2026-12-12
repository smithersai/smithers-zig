//! Deferred settlement across real SQLite and PostgreSQL transactions.
const std = @import("std");
const db = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const journal = @import("../journal_upstream_sql.zig");
const native = @import("../journal_upstream_store.zig");
const model = @import("../journal/model.zig");
const deferred = @import("deferred.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = db.DatabaseError;
const Tx = db.Transaction;
const testing = std.testing;
const owner: model.OwnerId = .{ .host_id = "fixture-host", .pid = 7, .nonce = "lease" };
const stale: model.OwnerId = .{ .host_id = "fixture-host", .pid = 7, .nonce = "stale" };
const services: native.AppendServices = .{ .clock = .{ .context = null, .now = timestamp }, .redactor = .structural, .digest = .standard };
const noop: db.Body = .{ .context = null, .run = nothing };
const run_a = "deferred-a";
const run_b = "deferred-b";
const run_sql = "deferred-sql";

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try sqlite.Library.open(sqlite_path);
    defer library.close();
    var memory = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("fixture SQLite close failed: {s}", .{@errorName(err)});
    try contract(allocator, io, memory.service());

    var pg_library = try postgres.Library.open(postgres_path);
    defer pg_library.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA journal_deferred_fixture", &.{}, null);
    }
    options.schema = "journal_deferred_fixture";
    var connection = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer connection.close();
    try contract(allocator, io, connection.service());
}

fn contract(allocator: Allocator, io: Io, client: db.SqlClient) !void {
    var writer: db.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var migrated = try journal.run(allocator, &writer);
    defer migrated.deinit();
    try writer.write(.{ .context = null, .run = seed });
    const store: native.Store = .{ .writer = &writer, .consensus = .sql };
    var queue = try native.DeferredQueue.init(allocator, store, services, .{ .events = 4, .bytes = 2048 });
    defer queue.deinit() catch |err| std.log.err("fixture queue cleanup failed: {s}", .{@errorName(err)});
    var state: Harness = .{ .queue = &queue, .allocator = allocator, .store = store };

    try writer.write(.{ .context = null, .run = hideEvents });
    // Detached admission neither reads SQL nor spends a sequence.
    var word = "first queued".*;
    const ticket = try queue.emitDeferred(allocator, input(run_a, &word, null), owner);
    try testing.expectEqual(@as(u64, 1), ticket);
    @memset(&word, 'x');
    _ = try queue.emitDeferred(allocator, input(run_a, "stale", null), stale);
    _ = try queue.emitDeferred(allocator, input(run_a, "second queued", null), owner);
    _ = try queue.emitDeferred(allocator, input(run_b, "unrelated", null), owner);
    try testing.expectError(error.QueueOverflow, queue.emitDeferred(allocator, input(run_a, "over capacity", null), owner));
    try testing.expectError(error.Schema, queue.flush(allocator));
    try testing.expectEqual(@as(usize, 4), queue.pendingCount());
    try testing.expectEqual(@as(?deferred.Loss, null), queue.takeLoss());
    try writer.write(.{ .context = null, .run = restoreEvents });

    try testing.expectError(error.Canceled, writer.write(.{ .context = &state, .run = Harness.rollback }));
    try testing.expectEqual(@as(usize, 4), queue.pendingCount());
    try expectEntries(allocator, store, run_a, &.{}, &.{});
    // A peer advances the durable producer floor. The previously staged
    // producer coordinates must survive this rollback and later retry.
    _ = try store.append(allocator, input(run_a, "peer", 9), .{ .owned = owner }, services);
    try writer.write(.{ .context = &state, .run = Harness.commit });
    try testing.expectEqual(@as(usize, 1), queue.pendingCount());
    try expectEntries(allocator, store, run_a, &.{ "peer", "first queued", "second queued", "host" }, &.{ 9, 0, 1, 10 });
    try expectEntries(allocator, store, run_b, &.{}, &.{});
    try testing.expectEqual(@as(?deferred.Loss, null), try queue.flush(allocator));
    try expectEntries(allocator, store, run_b, &.{"unrelated"}, &.{0});

    // A permanent conflict is reported once after commit and does not fail
    // the body that flushed it or prevent a different input from settling.
    const conflict = try queue.emitDeferred(allocator, input(run_a, "conflict", 9), owner);
    _ = try queue.emitDeferred(allocator, input(run_a, "after conflict", null), owner);
    try queue.writeRun(run_a, .{ .context = &state, .run = Harness.assertConflictStaged });
    try testing.expectEqualDeep(@as(?deferred.Loss, .{ .ticket = conflict, .code = .idempotency_conflict }), try queue.flush(allocator));
    try testing.expectEqual(@as(?deferred.Loss, null), try queue.flush(allocator));

    // A conflict caused by a write that later rolls back never spends its
    // deferred admission or becomes a visible loss.
    _ = try queue.emitDeferred(allocator, input(run_a, "kept", 40), owner);
    try testing.expectError(error.Canceled, writer.write(.{ .context = &state, .run = Harness.ephemeralConflict }));
    try testing.expectEqual(@as(usize, 1), queue.pendingCount());
    try testing.expectEqual(@as(?deferred.Loss, null), queue.takeLoss());
    try testing.expectEqual(@as(?deferred.Loss, null), try queue.flush(allocator));
    try expectEntries(allocator, store, run_a, &.{ "peer", "first queued", "second queued", "host", "after conflict", "kept" }, &.{ 9, 0, 1, 10, 11, 40 });

    try writer.write(.{ .context = null, .run = rejectSecond });
    _ = try queue.emitDeferred(allocator, input(run_sql, "first before constraint", null), owner);
    _ = try queue.emitDeferred(allocator, input(run_sql, "reject on append", null), owner);
    try testing.expectError(error.Constraint, queue.flush(allocator));
    try testing.expectEqual(@as(usize, 2), queue.pendingCount());
    try expectEntries(allocator, store, run_sql, &.{}, &.{});
    try writer.write(.{ .context = null, .run = allowSecond });
    try testing.expectEqual(@as(?deferred.Loss, null), try queue.flush(allocator));
    try expectEntries(allocator, store, run_sql, &.{ "first before constraint", "reject on append" }, &.{ 0, 1 });

    // The owned guard is checked inside SQL. A guard outage is retryable even
    // with an earlier committed notice waiting to be reported.
    const notice = try queue.emitDeferred(allocator, input(run_a, "another conflict", 9), owner);
    try queue.writeRun(run_a, noop);
    try writer.write(.{ .context = null, .run = hideLeases });
    _ = try queue.emitDeferred(allocator, input(run_b, "guard retry", null), owner);
    try testing.expectError(error.Schema, queue.flush(allocator));
    try testing.expectEqual(@as(usize, 1), queue.pendingCount());
    try writer.write(.{ .context = null, .run = restoreLeases });

    // A failed immediate append unwinds its preceding flush even when its
    // caller catches the owner error and commits the enclosing transaction.
    try writer.write(.{ .context = &state, .run = Harness.refusedImmediate });
    try expectEntries(allocator, store, run_b, &.{"unrelated"}, &.{0});
    try testing.expectEqual(@as(usize, 1), queue.pendingCount());
    try testing.expectEqualDeep(@as(?deferred.Loss, .{ .ticket = notice, .code = .idempotency_conflict }), try queue.close(allocator));
    try testing.expectError(error.JournalClosed, queue.emitDeferred(allocator, input(run_b, "closed", null), owner));
    try expectEntries(allocator, store, run_b, &.{ "unrelated", "guard retry" }, &.{ 0, 1 });

    var tiny = try native.DeferredQueue.init(allocator, store, services, .{ .bytes = 1 });
    defer tiny.deinit() catch |err| std.log.err("fixture tiny queue cleanup failed: {s}", .{@errorName(err)});
    try testing.expectError(error.QueueOverflow, tiny.emitDeferred(allocator, input(run_b, "over bytes", null), owner));
}

const Harness = struct {
    queue: *native.DeferredQueue,
    allocator: Allocator,
    store: native.Store,

    fn rollback(context: ?*anyopaque, tx: *Tx) Error!void {
        const state = get(context) orelse return error.InvalidStatement;
        state.queue.writeRunInTransaction(tx, run_a, noop) catch |err| return toDb(err);
        if (try size(tx, "deferred-a") != 2) return error.Schema;
        if (try size(tx, "deferred-b") != 0) return error.Schema;
        return error.Canceled;
    }

    fn commit(context: ?*anyopaque, tx: *Tx) Error!void {
        const state = get(context) orelse return error.InvalidStatement;
        state.queue.writeRunInTransaction(tx, run_a, noop) catch |err| return toDb(err);
        state.queue.writeRunInTransaction(tx, run_a, noop) catch |err| return toDb(err);
        if (try size(tx, "deferred-a") != 3 or state.queue.pendingCount() != 4) return error.Schema;
        const receipt = state.queue.emitInTransaction(tx, state.allocator, input(run_a, "host", null), owner) catch |err| return toDb(err);
        if (receipt != .accepted or receipt.accepted.seq != 3 or receipt.accepted.source_seq != 10) return error.Schema;
    }

    fn assertConflictStaged(context: ?*anyopaque, tx: *Tx) Error!void {
        const state = get(context) orelse return error.InvalidStatement;
        if (try size(tx, "deferred-a") != 5 or state.queue.takeLoss() != null) return error.Schema;
    }

    fn ephemeralConflict(context: ?*anyopaque, tx: *Tx) Error!void {
        const state = get(context) orelse return error.InvalidStatement;
        _ = state.store.appendInTransaction(tx, state.allocator, input(run_a, "ephemeral competitor", 40), .{ .owned = owner }, services) catch |err| return toDb(err);
        state.queue.writeRunInTransaction(tx, run_a, noop) catch |err| return toDb(err);
        return error.Canceled;
    }

    fn refusedImmediate(context: ?*anyopaque, tx: *Tx) Error!void {
        const state = get(context) orelse return error.InvalidStatement;
        if (state.queue.emitInTransaction(tx, state.allocator, input(run_b, "refused", null), stale)) |_| {
            return error.Constraint;
        } else |err| if (err != error.FenceLost) return toDb(err);
        if (try size(tx, "deferred-b") != 1) return error.Schema;
    }
};

fn input(name: model.RunId, event_type: []const u8, seq: ?u64) model.Input {
    return .{ .run_id = name, .source_id = "producer", .source_seq = seq, .event_type = event_type, .payload = .null };
}

fn expectEntries(allocator: Allocator, store: native.Store, name: model.RunId, labels: []const []const u8, sequences: []const u64) !void {
    var page = try store.entries(allocator, .{ .run_id = name, .limit = 20 }, null);
    defer page.deinit();
    try testing.expectEqual(labels.len, page.entries.len);
    for (page.entries, labels, sequences, 0..) |entry, label, sequence, ix| {
        try testing.expectEqualStrings(label, entry.event_type);
        try testing.expectEqual(sequence, entry.source_seq);
        try testing.expectEqual(@as(u64, ix), entry.seq);
        try testing.expectEqual(@as(u64, 103), entry.emitted_at_ms);
    }
}

fn size(tx: *Tx, name: []const u8) Error!i64 {
    const sql = if (tx.writer.client.dialect == .postgres) "SELECT count(*) FROM flows_journal_events WHERE run_id=$1" else "SELECT count(*) FROM flows_journal_events WHERE run_id=?1";
    var count: i64 = -1;
    _ = try tx.execute(sql, &.{.{ .text = name }}, .{ .context = &count, .row = readCount });
    return count;
}

fn readCount(context: ?*anyopaque, fields: []const db.Field) Error!void {
    if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
    const value: *i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    value.* = fields[0].value.integer;
}

fn seed(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('deferred-a','fixture-host',7,'lease'),('deferred-b','fixture-host',7,'lease'),('deferred-sql','fixture-host',7,'lease')", &.{}, null);
}

fn rejectSecond(_: ?*anyopaque, tx: *Tx) Error!void {
    try dialect.trigger(tx, .{
        .name = "deferred_fixture_reject",
        .table = "flows_journal_events",
        .timing = .before,
        .event = .insert,
        .condition = dialect.TrustedSql.both("NEW.run_id = 'deferred-sql' AND NEW.event_type = 'reject on append'"),
        .action = .{ .reject = "deferred fixture rejected an insert" },
    });
}

fn allowSecond(_: ?*anyopaque, tx: *Tx) Error!void {
    try dialect.dropTrigger(tx, "deferred_fixture_reject", "flows_journal_events");
}

fn hideEvents(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("ALTER TABLE flows_journal_events RENAME TO deferred_hidden_events", &.{}, null);
}

fn restoreEvents(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("ALTER TABLE deferred_hidden_events RENAME TO flows_journal_events", &.{}, null);
}

fn hideLeases(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("ALTER TABLE flows_consensus_leases RENAME TO deferred_hidden_leases", &.{}, null);
}

fn restoreLeases(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("ALTER TABLE deferred_hidden_leases RENAME TO flows_consensus_leases", &.{}, null);
}

fn nothing(_: ?*anyopaque, _: *Tx) Error!void {}
fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}

fn timestamp(_: ?*anyopaque, io: Io) model.JournalError!u64 {
    try io.checkCancel();
    return 103;
}

fn toDb(err: native.TransactionError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| cause,
        else => error.InvalidStatement,
    };
}

fn get(context: ?*anyopaque) ?*Harness {
    return @ptrCast(@alignCast(context orelse return null));
}
