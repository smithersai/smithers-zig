//! Deferred settlement across real SQLite and PostgreSQL transactions.
const std = @import("std");
const db = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const journal = @import("../journal_upstream_sql.zig");
const native = @import("../journal_upstream_store.zig");
const public_journal = @import("../journal.zig");
const model = @import("../journal/model.zig");
const deferred = @import("deferred.zig");
const maintenance = @import("maintenance.zig");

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
const run_healthy = "deferred-healthy";

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    try runSqlite(allocator, io, sqlite_path);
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

pub fn runSqlite(allocator: Allocator, io: Io, sqlite_path: []const u8) !void {
    var library = try sqlite.Library.open(sqlite_path);
    defer library.close();
    var memory = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("fixture SQLite close failed: {s}", .{@errorName(err)});
    try contract(allocator, io, memory.service());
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
    _ = try queue.emitDeferred(allocator, input(run_healthy, "independent commit", null), owner);
    try testing.expectError(error.Constraint, queue.flush(allocator));
    try testing.expectEqual(@as(usize, 2), queue.pendingCount());
    try expectEntries(allocator, store, run_sql, &.{}, &.{});
    try expectEntries(allocator, store, run_healthy, &.{"independent commit"}, &.{0});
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
    try automaticContract(store, allocator);
    try scopedCancellation(store, allocator);
    try reservationContract(store, allocator);
    try reservationCapacity(store, allocator);
    try @import("lossy_conformance.zig").run(store, allocator);
}

fn scopedCancellation(base: native.Store, allocator: Allocator) !void {
    const id = "deferred-cancel";
    const Cancellation = struct {
        allocator: Allocator,
        store: native.Store,
        entered: Io.Event = .unset,
        stopped: Io.Event = .unset,
        failure: ?public_journal.CompactionPolicyError = null,

        fn capture(context: ?*anyopaque, _: Allocator, io: Io, _: model.RunId, _: model.Seq, _: Io.Clock.Timestamp) public_journal.CompactionPolicyError![]const u8 {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
            state.entered.set(io);
            defer state.stopped.set(io);
            try io.sleep(.fromSeconds(4), .awake);
            return "null";
        }

        fn failed(context: ?*anyopaque, _: model.RunId, cause: public_journal.CompactionPolicyError) void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return));
            state.failure = cause;
        }

        fn write(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            const staged = state.store.appendInTransaction(tx, state.allocator, input(id, "must stay committed", null), .{ .owned = owner }, services) catch |err| return toDb(err);
            if (staged != .accepted) return error.InvalidStatement;
        }

        fn request(state: *@This()) Error!bool {
            const writer = state.store.writer;
            try writer.write(.{ .context = state, .run = write });
            writer.io.checkCancel() catch return true;
            return false;
        }
    };
    const io = base.writer.io;
    var registry = try native.ReaderRegistry.init(allocator, io, 2);
    defer registry.deinit() catch |err| std.log.err("canceled fixture registry cleanup failed: {t}", .{err});
    var state: Cancellation = .{ .store = base, .allocator = allocator };
    var policy = try public_journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 1,
        .capture_timeout_ms = 3000,
        .capture = .{ .context = &state, .run = Cancellation.capture },
        .observer = .{ .context = &state, .failure = Cancellation.failed },
    });
    defer policy.deinit();
    state.store.compaction = .{ .policy = &policy, .readers = &registry, .clock = services.clock, .digest = .standard };
    var task = try io.concurrent(Cancellation.request, .{&state});
    errdefer _ = task.cancel(io) catch |err| std.log.warn("canceled fixture ended with {t}", .{err});
    try state.entered.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } });
    try testing.expect(try task.cancel(io));
    try testing.expect(state.stopped.isSet());
    try testing.expect(state.failure == null);
    try testing.expect(try base.latestCheckpoint(allocator, id) == null);
    try expectEntries(allocator, base, id, &.{"must stay committed"}, &.{0});
}

fn reservationCapacity(base: native.Store, allocator: Allocator) !void {
    const run_first = "capacity-first";
    const run_second = "capacity-second";
    var floor = try native.Reservations.init(allocator, .{ .runs = 1, .producers = 1 });
    defer floor.deinit();
    var store = base;
    store.reservations = &floor;
    var queue = try native.DeferredQueue.init(allocator, store, services, .{});
    defer queue.deinit() catch |err| std.log.err("reservation capacity fixture cleanup failed: {t}", .{err});
    _ = try queue.emitDeferred(allocator, input(run_first, "consumes capacity", null), owner);
    _ = try queue.emitDeferred(allocator, input(run_second, "stays pending", null), owner);
    try testing.expectError(error.Busy, queue.flush(allocator));
    try testing.expectEqual(1, queue.pendingCount());
    try testing.expect(queue.takeLoss() == null);
    try expectEntries(allocator, store, run_first, &.{"consumes capacity"}, &.{0});
    try expectEntries(allocator, store, run_second, &.{}, &.{});
    floor.forget(store.writer.io, run_first);
    try testing.expectEqual(@as(?deferred.Loss, null), try queue.flush(allocator));
    try expectEntries(allocator, store, run_second, &.{"stays pending"}, &.{0});
}

fn reservationContract(base: native.Store, allocator: Allocator) !void {
    const id = "reservation-run";
    const Fixture = struct {
        store: native.Store,
        allocator: Allocator,

        fn abandon(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            const admitted = state.store.appendInTransaction(tx, state.allocator, input(id, "abandoned", 20), .{ .owned = owner }, services) catch |err| return toDb(err);
            if (admitted != .accepted or admitted.accepted.seq != 4) return error.Schema;
            return error.Canceled;
        }
    };
    var reservations = try native.Reservations.init(allocator, .{ .runs = 1, .producers = 1 });
    defer reservations.deinit();
    var store = base;
    store.reservations = &reservations;
    const initial = input(id, "initial", null);
    const first = try store.append(allocator, initial, .{ .owned = owner }, services);
    try testing.expectEqual(model.DurableReceipt{ .accepted = .{ .seq = 0, .source_seq = 0 } }, first);

    try testing.expectError(error.InvalidEvent, store.append(allocator, input(id, "", null), .{ .owned = owner }, services));
    const repeated = try store.append(allocator, input(id, "initial", 0), .{ .owned = owner }, services);
    try testing.expectEqual(model.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 0 } }, repeated);
    try testing.expectError(error.FenceLost, store.append(allocator, initial, .{ .owned = stale }, services));
    const accepted = try store.append(allocator, input(id, "after refusal", null), .{ .owned = owner }, services);
    try testing.expectEqual(model.DurableReceipt{ .accepted = .{ .seq = 3, .source_seq = 2 } }, accepted);

    var request: Fixture = .{ .store = store, .allocator = allocator };
    try testing.expectError(error.Canceled, store.writer.write(.{ .context = &request, .run = Fixture.abandon }));
    var new_producer = initial;
    new_producer.source_id = "unadmitted";
    try testing.expectError(error.QueueOverflow, store.append(allocator, new_producer, .unfenced, services));
    const after_rollback = try store.append(allocator, input(id, "after rollback", null), .{ .owned = owner }, services);
    try testing.expectEqual(model.DurableReceipt{ .accepted = .{ .seq = 5, .source_seq = 21 } }, after_rollback);
    try testing.expectError(error.FenceLost, store.append(allocator, input(id, "rejected high water", 100), .{ .owned = stale }, services));

    // Forget is a quiescent boundary. It reseeds from rows that survived.
    reservations.forget(store.writer.io, id);
    const reseeded = try store.append(allocator, input(id, "reseeded", null), .{ .owned = owner }, services);
    try testing.expectEqual(model.DurableReceipt{ .accepted = .{ .seq = 6, .source_seq = 22 } }, reseeded);
    var page = try store.entries(allocator, .{ .run_id = id, .limit = 8 }, null);
    defer page.deinit();
    try testing.expectEqual(4, page.entries.len);
    for (page.entries, [_]u64{ 0, 3, 5, 6 }) |row, seq| try testing.expectEqual(seq, row.seq);
}

fn automaticContract(base: native.Store, allocator: Allocator) !void {
    const run_id = "deferred-auto";
    const run_scoped = "deferred-auto-scoped";
    const Fixture = struct {
        store: native.Store,
        queue: *native.DeferredQueue,
        allocator: Allocator,
        captures: usize = 0,
        failure: ?public_journal.CompactionPolicyError = null,
        roll_back: bool = false,

        fn capture(context: ?*anyopaque, scratch: Allocator, _: Io, id: model.RunId, seq: model.Seq, _: Io.Clock.Timestamp) public_journal.CompactionPolicyError![]const u8 {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
            // Reacquiring the writer must see committed rows from the outer write.
            const rows = maintenance.count(state.store.writer, id) catch return error.ProjectionFailed;
            if (rows < 3) return error.ProjectionFailed;
            state.captures += 1;
            return try std.fmt.allocPrint(scratch, "{d}", .{seq});
        }

        fn failureObserved(context: ?*anyopaque, _: model.RunId, cause: public_journal.CompactionPolicyError) void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return));
            state.failure = cause;
        }

        fn writeBatch(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            state.queue.writeRunInTransaction(tx, run_id, noop) catch |err| return toDb(err);
            state.queue.writeRunInTransaction(tx, run_id, noop) catch |err| return toDb(err);
            if (try size(tx, run_id) != 3 or state.captures != 0 or state.failure != null) return error.Schema;
            if (state.roll_back) return error.Canceled;
        }

        fn writeScoped(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            var source = "producer".*;
            var event = input(run_scoped, "staged", 2);
            var name = "deferred-auto-scoped".*;
            event.run_id = &name;
            event.source_id = &source;
            const receipt = state.store.appendInTransaction(tx, state.allocator, event, .{ .owned = owner }, services) catch |err| return toDb(err);
            if (receipt != .accepted or receipt.accepted.seq != 2 or state.captures != 1) return error.Schema;
            @memset(&name, 'x');
            @memset(&source, 'x');
            if (state.roll_back) return error.Canceled;
        }

        fn rejectBelowFloor(context: ?*anyopaque, tx: *Tx) Error!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            var arena: std.heap.ArenaAllocator = .init(state.allocator);
            defer arena.deinit();
            const prepared = state.store.prepare(arena.allocator(), input(run_id, "overtaken by compaction", 3), .unfenced, services) catch |err| return toDb(err);
            if (state.store.stageReserved(tx, arena.allocator(), prepared, 1, .standard)) |_| {
                return error.InvalidStatement;
            } else |err| if (err != error.InvalidEvent) return toDb(err);
        }
    };
    const writer = base.writer;
    var registry = try native.ReaderRegistry.init(allocator, writer.io, 4);
    defer registry.deinit() catch |err| std.log.err("fixture registry cleanup failed: {t}", .{err});
    var wakes = try native.WakeHub.init(allocator, writer.io, 2);
    defer wakes.deinit() catch |err| std.log.err("fixture wake cleanup failed: {t}", .{err});
    const wait = wakes.waiter(1000);
    const batch_watch = try wait.open(wait.context, writer.io, run_id);
    defer batch_watch.release(batch_watch.context, writer.io);
    const scoped_watch = try wait.open(wait.context, writer.io, run_scoped);
    defer scoped_watch.release(scoped_watch.context, writer.io);
    const immediate: Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
    var queue: native.DeferredQueue = undefined;
    var fixture: Fixture = .{ .queue = &queue, .store = base, .allocator = allocator };
    var policy = try public_journal.CompactionPolicy.init(allocator, .{
        .entry_threshold = 3,
        .capture = .{ .context = &fixture, .run = Fixture.capture },
        .observer = .{ .context = &fixture, .failure = Fixture.failureObserved },
    });
    defer policy.deinit();
    fixture.store.compaction = .{ .policy = &policy, .readers = &registry, .clock = services.clock, .digest = .standard };
    fixture.store.wakes = &wakes;
    queue = try native.DeferredQueue.init(allocator, fixture.store, services, .{});
    defer queue.deinit() catch |err| std.log.err("fixture automatic queue cleanup failed: {t}", .{err});

    _ = try fixture.store.append(allocator, input(run_id, "already committed", 0), .{ .owned = owner }, services);
    try testing.expect(native.WakeHub.testing.pending(&wakes, run_id));
    try batch_watch.pause(batch_watch.context, writer.io, immediate);
    _ = try queue.emitDeferred(allocator, input(run_id, "already committed", 0), owner);
    _ = try queue.emitDeferred(allocator, input(run_id, "queued first", 1), owner);
    _ = try queue.emitDeferred(allocator, input(run_id, "queued second", 2), owner);
    _ = try queue.emitDeferred(allocator, input(run_id, "owner lost", 3), stale);
    fixture.roll_back = true;
    try testing.expectError(error.Canceled, writer.write(.{ .context = &fixture, .run = Fixture.writeBatch }));
    try testing.expectEqual(4, queue.pendingCount());
    try testing.expectEqual(0, fixture.captures);
    try testing.expect(!native.WakeHub.testing.pending(&wakes, run_id));
    try testing.expect(try fixture.store.latestCheckpoint(allocator, run_id) == null);
    fixture.roll_back = false;
    try writer.write(.{ .context = &fixture, .run = Fixture.writeBatch });
    try testing.expectEqual(0, queue.pendingCount());
    try testing.expectEqual(1, fixture.captures);
    try testing.expectEqual(null, fixture.failure);
    try testing.expect(native.WakeHub.testing.pending(&wakes, run_id));
    try batch_watch.pause(batch_watch.context, writer.io, immediate);
    var checkpoint = (try fixture.store.latestCheckpoint(allocator, run_id)).?;
    defer checkpoint.deinit();
    try testing.expectEqual(2, checkpoint.seq);
    try testing.expectEqualStrings("2", checkpoint.state_json);
    try testing.expectEqual(@as(?u64, 103), checkpoint.compacted_at_ms);
    try testing.expectError(error.Compacted, fixture.store.entries(allocator, .{ .run_id = run_id, .limit = 1 }, null));
    try writer.write(.{ .context = &fixture, .run = Fixture.rejectBelowFloor });
    try testing.expect(try fixture.store.append(allocator, input(run_id, "queued first", 1), .{ .owned = owner }, services) == .duplicate);
    try testing.expectEqual(1, fixture.captures);
    try testing.expect(!native.WakeHub.testing.pending(&wakes, run_id));

    _ = try fixture.store.append(allocator, input(run_scoped, "direct", 0), .{ .owned = owner }, services);
    _ = try fixture.store.append(allocator, input(run_scoped, "direct", 1), .{ .owned = owner }, services);
    try scoped_watch.pause(scoped_watch.context, writer.io, immediate);
    fixture.roll_back = true;
    try testing.expectError(error.Canceled, writer.write(.{ .context = &fixture, .run = Fixture.writeScoped }));
    try testing.expectEqual(1, fixture.captures);
    try testing.expect(!native.WakeHub.testing.pending(&wakes, run_scoped));
    try testing.expect(try fixture.store.latestCheckpoint(allocator, run_scoped) == null);
    fixture.roll_back = false;
    try writer.write(.{ .context = &fixture, .run = Fixture.writeScoped });
    try testing.expectEqual(2, fixture.captures);
    try testing.expect(native.WakeHub.testing.pending(&wakes, run_scoped));
    try testing.expectEqual(null, fixture.failure);
    var scoped = (try fixture.store.latestCheckpoint(allocator, run_scoped)).?;
    defer scoped.deinit();
    try testing.expectEqual(2, scoped.seq);
    try testing.expectEqual(@as(?u64, 103), scoped.compacted_at_ms);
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
    _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES " ++
        "('deferred-a','fixture-host',7,'lease'),('deferred-b','fixture-host',7,'lease'),('deferred-sql','fixture-host',7,'lease')," ++
        "('deferred-healthy','fixture-host',7,'lease'),('deferred-auto','fixture-host',7,'lease'),('deferred-auto-scoped','fixture-host',7,'lease')," ++
        "('reservation-run','fixture-host',7,'lease'),('capacity-first','fixture-host',7,'lease'),('capacity-second','fixture-host',7,'lease'),('deferred-cancel','fixture-host',7,'lease')", &.{}, null);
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
