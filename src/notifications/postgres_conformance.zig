//! Notification queue conformance with separate connections to private PostgreSQL.
const std = @import("std");
const db = @import("../database.zig");
const postgres = @import("../database_postgres.zig");
const journal = @import("../journal.zig");
const journal_store = @import("../journal_upstream_store.zig");
const archive = @import("../time_travel/archive_store.zig");
const archive_schema = @import("../time_travel/archive_migrations.zig");
const runs = @import("../run_store.zig");
const attempts = @import("../attempt_store.zig");
const model = @import("model.zig");
const durable = @import("durable.zig");
const cache_model = @import("fold_cache.zig");
const wire = @import("wire.zig");
const Sql = @import("postgres.zig").PostgresJournalStore;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const schema = "notification_queue_fixture";
const note_actor = "person:fixture";
const deadline: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

pub fn verify(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options = connectionOptions(socket_dir, port);
    options.schema = "public";
    {
        var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA " ++ schema, &.{}, null);
    }
    options.schema = schema;
    {
        var first = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer first.close();
        options.writer_lock_timeout_ms = 40;
        var second = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer second.close();
        var pause: AdmissionRace = .{ .io = io };
        var left: db.DurableWriter = .{ .client = first.service(), .allocator = allocator, .io = io, .observer = observer };
        var right: db.DurableWriter = .{
            .client = second.service(),
            .allocator = allocator,
            .io = io,
            .observer = .{ .context = &pause, .event = AdmissionRace.observe },
        };
        var sql = service(&left);
        const peer = service(&right);
        var installed = try sql.initialize(allocator);
        defer installed.deinit();
        try testing.expectEqual(@as(usize, 6), installed.entries.len);
        for (installed.entries, 1..) |migration, id| try testing.expectEqual(@as(i32, @intCast(id)), migration.id);
        try competeAdmission(allocator, io, sql, peer, &pause);

        const queue: durable.DurableQueue = .{ .backend = sql.backend(), .digest = .standard };
        const other: durable.DurableQueue = .{ .backend = peer.backend(), .digest = .standard };
        try competeDrain(allocator, io, queue.service(), other.service());
        try redaction(allocator, sql, other.service());
        try left.write(.{ .context = null, .run = archive_schema.initialize });
        sql.generation_fencing = true;
        try generations(allocator, io, &sql, peer, other.service());

        // Seed durable edited delivery independently of any process-local fold.
        var created = try queue.service().admit(allocator, "reopen", notice("reopen", "stable", "initial"), 1);
        defer created.deinit();
        var edited = try other.service().admit(allocator, "reopen", notice("reopen", "stable", "edited"), 2);
        defer edited.deinit();
        try testing.expectEqual(@as(?u64, 1), edited.seq);
        var drained = try queue.service().drain(allocator, .{ .run_id = "reopen", .target_lineage_id = "reopen", .boundary = "turn", .would_idle = true });
        defer drained.deinit();
        try testing.expect(!drained.duplicate);
        try testing.expectEqual(@as(usize, 1), drained.notifications.len);
        try testing.expectEqualStrings("edited", drained.notifications[0].payload.string);
    }
    try checkReopened(allocator, io, &library, socket_dir, port);
}

/// A separate fixture process can call this against the same isolated schema.
pub fn verifyReopened(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    try checkReopened(allocator, io, &library, socket_dir, port);
}

fn checkReopened(allocator: Allocator, io: Io, library: *const postgres.Library, socket_dir: []const u8, port: u16) !void {
    var connection = try postgres.Connection.open(library, allocator, io, .system, connectionOptions(socket_dir, port));
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = observer };
    const sql = service(&writer);
    var installed = try sql.initialize(allocator);
    defer installed.deinit();
    try testing.expectEqual(@as(usize, 0), installed.entries.len);
    const queue: durable.DurableQueue = .{ .backend = sql.backend(), .digest = .standard };
    var replay = try queue.service().drain(allocator, .{ .run_id = "reopen", .target_lineage_id = "reopen", .boundary = "turn", .would_idle = false });
    defer replay.deinit();
    try testing.expect(replay.duplicate);
    try testing.expectEqual(@as(usize, 1), replay.notifications.len);
    try testing.expectEqualStrings("edited", replay.notifications[0].payload.string);
    var pending = try queue.service().pending(allocator, "reopen");
    defer pending.deinit();
    try testing.expectEqual(@as(usize, 0), pending.notifications.len);
}

fn connectionOptions(socket_dir: []const u8, port: u16) postgres.Options {
    return .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = schema };
}

const AdmissionRace = struct {
    io: Io,
    entered: Io.Event = .unset,
    release: Io.Event = .unset,
    contended: Io.Event = .unset,

    fn redact(context: ?*anyopaque, allocator: Allocator, value: std.json.Value, limit: usize) journal.JournalError!std.json.Value {
        const fixture: *AdmissionRace = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
        if (value == .object and value.object.contains("notification")) {
            fixture.entered.set(fixture.io);
            fixture.release.waitTimeout(fixture.io, deadline) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                else => error.SinkFailed,
            };
        }
        return journal.Redactor.structural.apply(allocator, value, limit);
    }

    fn observe(context: ?*anyopaque, event: db.WriteObserver.Event, err: db.DatabaseError) void {
        const fixture: *AdmissionRace = @ptrCast(@alignCast(context orelse return));
        if (event == .retry and err == error.Busy) fixture.contended.set(fixture.io);
    }

    fn admit(out: *model.Error!model.AdmissionReceipt, allocator: Allocator, queue: model.NotificationQueue, id: []const u8) void {
        out.* = queue.admit(allocator, "capacity", notice("capacity", id, id), null);
    }
};

fn competeAdmission(allocator: Allocator, io: Io, sql: Sql, peer: Sql, pause: *AdmissionRace) !void {
    var blocked = sql;
    blocked.services.redactor = .{ .context = pause, .apply_fn = AdmissionRace.redact };
    const queue: durable.DurableQueue = .{ .backend = blocked.backend(), .digest = .standard, .capacity = 1 };
    const other: durable.DurableQueue = .{ .backend = peer.backend(), .digest = .standard, .capacity = 1 };
    var left: model.Error!model.AdmissionReceipt = error.NotificationUnavailable;
    defer if (left) |*value| value.deinit() else |_| {};
    var right: model.Error!model.AdmissionReceipt = error.NotificationUnavailable;
    defer if (right) |*value| value.deinit() else |_| {};
    var group: Io.Group = .init;
    defer group.cancel(io);
    defer pause.release.set(io);
    try group.concurrent(io, AdmissionRace.admit, .{ &left, allocator, queue.service(), "first" });
    try pause.entered.waitTimeout(io, deadline);
    try group.concurrent(io, AdmissionRace.admit, .{ &right, allocator, other.service(), "second" });
    try pause.contended.waitTimeout(io, deadline);
    pause.release.set(io);
    try group.await(io);
    try testing.expectEqual(model.AdmissionDecision.admitted, (try left).decision);
    try testing.expectEqual(@as(?u64, 0), (try left).seq);
    try testing.expectEqual(model.AdmissionDecision.@"rejected-full", (try right).decision);
    try testing.expectEqual(@as(?u64, null), (try right).seq);
    var rows = try sql.journal_store.entries(allocator, .{ .run_id = "capacity", .limit = 3 }, null);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 1), rows.entries.len);
    try testing.expectEqualStrings(wire.admitted_type, rows.entries[0].event_type);
    try testing.expectEqualStrings("/notifications/admission/first", rows.entries[0].source_id);
    var drain = try other.service().drain(allocator, .{ .run_id = "capacity", .target_lineage_id = "capacity", .boundary = "turn", .would_idle = false });
    defer drain.deinit();
    var retried = try other.service().admit(allocator, "capacity", notice("capacity", "second", "second"), null);
    defer retried.deinit();
    try testing.expectEqual(model.AdmissionDecision.admitted, retried.decision);
    try testing.expectEqual(@as(?u64, 2), retried.seq);
}

fn competeDrain(allocator: Allocator, io: Io, first: model.NotificationQueue, second: model.NotificationQueue) !void {
    const Race = struct {
        fn drain(out: *model.Error!model.DrainReceipt, alloc: Allocator, queue: model.NotificationQueue, ids: []const []const u8) void {
            out.* = queue.drain(alloc, .{ .run_id = "drains", .target_lineage_id = "drains", .boundary = "same", .would_idle = false, .ids = ids });
        }
    };
    var a = try first.admit(allocator, "drains", notice("drains", "alpha", "alpha"), null);
    defer a.deinit();
    var b = try second.admit(allocator, "drains", notice("drains", "beta", "beta"), null);
    defer b.deinit();
    var left: model.Error!model.DrainReceipt = error.NotificationUnavailable;
    defer if (left) |*value| value.deinit() else |_| {};
    var right: model.Error!model.DrainReceipt = error.NotificationUnavailable;
    defer if (right) |*value| value.deinit() else |_| {};
    var group: Io.Group = .init;
    defer group.cancel(io);
    try group.concurrent(io, Race.drain, .{ &left, allocator, first, &.{"alpha"} });
    try group.concurrent(io, Race.drain, .{ &right, allocator, second, &.{"beta"} });
    try group.await(io);
    const l = try left;
    const r = try right;
    try testing.expect(l.duplicate != r.duplicate);
    try testing.expectEqual(@as(usize, 1), l.notifications.len);
    try testing.expectEqual(@as(usize, 1), r.notifications.len);
    const winner = if (l.duplicate) "beta" else "alpha";
    try testing.expectEqualStrings(winner, l.notifications[0].id);
    try testing.expectEqualStrings(winner, r.notifications[0].id);
    var pending = try second.pending(allocator, "drains");
    defer pending.deinit();
    try testing.expectEqual(@as(usize, 1), pending.notifications.len);
    try testing.expectEqualStrings(if (l.duplicate) "alpha" else "beta", pending.notifications[0].id);
}

fn redaction(allocator: Allocator, sql: Sql, witness: model.NotificationQueue) !void {
    const Rewrite = struct {
        fn apply(_: ?*anyopaque, alloc: Allocator, value: std.json.Value, limit: usize) journal.JournalError!std.json.Value {
            var result = try journal.Redactor.structural.apply(alloc, value, limit);
            if (result != .object) return result;
            if (result.object.getPtr("notification")) |body| {
                if (body.* == .object) {
                    if (body.object.getPtr("targetLineageId")) |lineage| lineage.* = .{ .string = "rewritten" };
                }
            }
            if (result.object.contains("boundary")) {
                if (result.object.getPtr("targetLineageId")) |lineage| lineage.* = .{ .string = "rewritten" };
            }
            return result;
        }
    };
    var rewritten = sql;
    rewritten.services.redactor = .{ .context = null, .apply_fn = Rewrite.apply };
    const queue: durable.DurableQueue = .{ .backend = rewritten.backend(), .digest = .standard };
    const payload = try std.json.parseFromSlice(std.json.Value, allocator, "{\"authorization\":\"synthetic-fixture\"}", .{});
    defer payload.deinit();
    const value: model.Notification = .humanSteer("redaction", "message", note_actor, payload.value, null);
    var detail: model.Diagnostic = .{};
    try testing.expectError(error.NotificationInvalid, queue.service().admitWithDetail(allocator, "redaction", value, null, &detail));
    try testing.expectEqualStrings("targetLineageId", detail.path orelse return error.TestUnexpectedResult);
    var rows = try sql.journal_store.entries(allocator, .{ .run_id = "redaction", .limit = 2 }, null);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 0), rows.entries.len);
    var accepted = try witness.admit(allocator, "redaction", value, null);
    defer accepted.deinit();
    try testing.expect(!accepted.duplicate);
    try testing.expectEqual(@as(?u64, 0), accepted.seq);
    var pending = try witness.pending(allocator, "redaction");
    defer pending.deinit();
    try testing.expectEqual(@as(usize, 1), pending.notifications.len);
    try testing.expectEqualStrings("[REDACTED]", pending.notifications[0].payload.object.get("authorization").?.string);
    const turn: model.DrainInput = .{ .run_id = "redaction", .target_lineage_id = "redaction", .boundary = "turn", .would_idle = false };
    try testing.expectError(error.NotificationUnavailable, queue.service().drain(allocator, turn));
    var still_pending = try witness.pending(allocator, "redaction");
    defer still_pending.deinit();
    try testing.expectEqual(@as(usize, 1), still_pending.notifications.len);
    var drained = try witness.drain(allocator, turn);
    defer drained.deinit();
    try testing.expect(!drained.duplicate);
    try testing.expectEqual(@as(usize, 1), drained.notifications.len);

    var nested: ScopedRedaction = .{ .normal = &sql, .rewritten = &rewritten };
    try sql.journal_store.writer.write(.{ .context = &nested, .run = ScopedRedaction.apply });
    var scoped = try witness.pending(allocator, "scoped-redaction");
    defer scoped.deinit();
    try testing.expectEqual(@as(usize, 1), scoped.notifications.len);
    try testing.expectEqualStrings("scoped-redaction", scoped.notifications[0].target_lineage_id);
}

const ScopedRedaction = struct {
    normal: *const Sql,
    rewritten: *const Sql,

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const fixture: *const ScopedRedaction = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const allocator = tx.writer.allocator;
        const run = "scoped-redaction";
        const value = notice(run, "notice", "scoped");
        const alternate: Sql.InTransaction = .{ .journal_store = fixture.rewritten, .transaction = tx };
        const rejected: durable.DurableQueue = .{ .backend = alternate.backend(), .digest = .standard };
        var detail: model.Diagnostic = .{};
        var failure = rejected.service().admitWithDetail(allocator, run, value, null, &detail);
        if (failure) |*unwanted| {
            unwanted.deinit();
            return error.InvalidStatement;
        } else |err| {
            if (err != error.NotificationInvalid) return error.InvalidStatement;
        }
        if (!std.mem.eql(u8, detail.path orelse return error.InvalidStatement, "targetLineageId")) return error.InvalidStatement;

        const normal: Sql.InTransaction = .{ .journal_store = fixture.normal, .transaction = tx };
        const queue: durable.DurableQueue = .{ .backend = normal.backend(), .digest = .standard };
        var accepted = queue.service().admit(allocator, run, value, null) catch return error.InvalidStatement;
        defer accepted.deinit();
        if (accepted.decision != .admitted or accepted.duplicate or accepted.seq != 0) return error.InvalidStatement;
    }
};

fn generations(allocator: Allocator, io: Io, sql: *const Sql, peer: Sql, other: model.NotificationQueue) !void {
    const run = "history";
    const backend = sql.backend();
    try testing.expect(backend.commits_outermost);
    var cache = try cache_model.Cache.init(allocator, io, backend, 8, cache_model.default_retained_bytes);
    defer cache.deinit();
    const queue: durable.DurableQueue = .{ .backend = backend, .digest = .standard, .cache = &cache };
    var first = try queue.service().admit(allocator, run, notice(run, "first", "first"), null);
    defer first.deinit();
    var initial = try queue.service().pending(allocator, run);
    defer initial.deinit();
    try testing.expectEqual(@as(usize, 1), initial.notifications.len);
    try expectCursor(&cache, run, .{}, 0);
    var added = try other.admit(allocator, run, notice(run, "peer", "peer"), null);
    defer added.deinit();
    var both = try queue.service().pending(allocator, run);
    defer both.deinit();
    try testing.expectEqual(@as(usize, 2), both.notifications.len);
    try expectCursor(&cache, run, .{}, 1);

    const rewind: archive.SqlJournalArchive = .{ .writer = peer.journal_store.writer, .clock = .{ .context = null, .now_ms = archiveTime }, .fence = .{ .context = null, .check_fn = Rewind.fence } };
    var observed = try rewind.observe(allocator, run);
    defer observed.deinit();
    var operation: Rewind = .{ .store = rewind, .observed = observed.value };
    try peer.journal_store.writer.write(.{ .context = &operation, .run = Rewind.apply });
    var after = try queue.service().pending(allocator, run);
    defer after.deinit();
    try testing.expectEqual(@as(usize, 1), after.notifications.len);
    try testing.expectEqualStrings("first", after.notifications[0].id);
    try expectNoCache(&cache, run);
    try expectCursor(&cache, run, .{ .generation = 1 }, 0);
    var reused = try other.admit(allocator, run, notice(run, "new-tail", "new-tail"), null);
    defer reused.deinit();
    try testing.expectEqual(@as(?u64, 1), reused.seq);
    var refolded = try queue.service().pending(allocator, run);
    defer refolded.deinit();
    try testing.expectEqual(@as(usize, 2), refolded.notifications.len);
    try testing.expectEqualStrings("new-tail", refolded.notifications[1].id);

    var committed = try other.admit(allocator, "rolled-back", notice("rolled-back", "retained", "retained"), null);
    defer committed.deinit();
    var rollback: Rollback = .{ .sql = sql, .cache = &cache };
    try testing.expectError(error.Constraint, sql.journal_store.writer.write(.{ .context = &rollback, .run = Rollback.apply }));
    try expectNoCache(&cache, "rolled-back");
    var still_pending = try other.pending(allocator, "rolled-back");
    defer still_pending.deinit();
    try testing.expectEqual(@as(usize, 1), still_pending.notifications.len);
    try testing.expectEqualStrings("retained", still_pending.notifications[0].id);
    var repeated = try other.drain(allocator, .{ .run_id = "rolled-back", .target_lineage_id = "rolled-back", .boundary = "turn", .would_idle = false });
    defer repeated.deinit();
    try testing.expect(!repeated.duplicate);
    try testing.expectEqual(@as(usize, 1), repeated.notifications.len);

    try compactedFloor(allocator, peer, queue.service(), &cache);
}

fn compactedFloor(allocator: Allocator, peer: Sql, cached: model.NotificationQueue, cache: *cache_model.Cache) !void {
    const run = "compacted";
    const owner: journal.OwnerId = .{ .host_id = "fixture", .pid = 42, .nonce = "compact" };
    var earlier = try cached.admit(allocator, run, notice(run, "earlier", "earlier"), null);
    defer earlier.deinit();
    var later = try cached.admit(allocator, run, notice(run, "later", "later"), null);
    defer later.deinit();
    var pending = try cached.pending(allocator, run);
    defer pending.deinit();
    try testing.expectEqual(@as(usize, 2), pending.notifications.len);
    try expectCursor(cache, run, .{}, 1);
    _ = try peer.journal_store.writer.client.execute(allocator, peer.journal_store.writer.io, "INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ($1,$2,$3,$4)", &.{ .{ .text = run }, .{ .text = owner.host_id }, .{ .integer = @intCast(owner.pid) }, .{ .text = owner.nonce } }, null);
    var checkpoint = try peer.journal_store.checkpoint(allocator, .{ .run_id = run, .seq = 1, .state_json = "{}" }, owner, peer.services.clock, null);
    defer checkpoint.deinit();
    const compacted = try peer.journal_store.compact(allocator, .{ .run_id = run, .up_to = 1 }, owner, .{
        .clock = peer.services.clock,
        .readers = .none,
        .digest = .standard,
    }, null);
    try testing.expectEqualDeep(journal.Compacted{ .checkpoint_seq = 1, .deleted = 1 }, compacted);
    try testing.expectError(error.Compacted, cached.pending(allocator, run));
}

fn expectCursor(cache: *cache_model.Cache, run: []const u8, stamp: @import("store.zig").History, seq: u64) !void {
    const snapshot = cache.take(run, stamp) orelse return error.TestUnexpectedResult;
    defer cache.publish(run, snapshot);
    try testing.expectEqual(@as(?u64, seq), snapshot.state.cursor);
}

fn expectNoCache(cache: *cache_model.Cache, run: []const u8) !void {
    var snapshot = cache.take(run, .{}) orelse return;
    defer snapshot.deinit();
    return error.TestUnexpectedResult;
}

const Rewind = struct {
    const owner: runs.OwnerId = .{ .host_id = "fixture", .pid = 4, .nonce = "rewind" };
    store: archive.SqlJournalArchive,
    observed: archive.History,

    fn fence(_: ?*const anyopaque, _: *db.Transaction, id: []const u8, requested: runs.OwnerId) db.DatabaseError!attempts.FenceStatus {
        return if (std.mem.eql(u8, id, "history") and requested.eql(owner)) .owned else .lost;
    }

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const request: *const Rewind = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const result = request.store.archiveSuffixIn(tx, .{
            .position = .{ .run_id = "history", .frame = .{ .lineage_id = "history", .seq = 0 } },
            .observed = request.observed,
            .owner = owner,
        }, null) catch return error.InvalidStatement;
        if (result.archived != 1 or result.generation != 1) return error.InvalidStatement;
    }
};

const Rollback = struct {
    sql: *const Sql,
    cache: *cache_model.Cache,

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const state: *const Rollback = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const binding: Sql.InTransaction = .{ .journal_store = state.sql, .transaction = tx };
        const backend = binding.backend();
        if (backend.commits_outermost or state.cache.serves(backend)) return error.InvalidStatement;
        const queue: durable.DurableQueue = .{ .backend = backend, .digest = .standard, .cache = state.cache };
        const allocator = tx.writer.allocator;
        const run = "rolled-back";
        var admitted = queue.service().admit(allocator, run, notice(run, "temporary", "temporary"), null) catch return error.InvalidStatement;
        defer admitted.deinit();
        var drained = queue.service().drain(allocator, .{ .run_id = run, .target_lineage_id = run, .boundary = "turn", .would_idle = false }) catch return error.InvalidStatement;
        defer drained.deinit();
        if (drained.duplicate or drained.notifications.len != 2) return error.InvalidStatement;
        var pending = queue.service().pending(allocator, run) catch return error.InvalidStatement;
        defer pending.deinit();
        if (pending.notifications.len != 0) return error.InvalidStatement;
        return error.Constraint;
    }
};

fn service(writer: *db.DurableWriter) Sql {
    return .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = journalTime }, .redactor = .structural, .digest = .standard },
    };
}

fn notice(run: []const u8, id: []const u8, text: []const u8) model.Notification {
    return .humanSteer(run, id, note_actor, .{ .string = text }, null);
}

const observer: db.WriteObserver = .{ .context = null, .event = ignore };
fn ignore(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn journalTime(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 400;
}

fn archiveTime(_: ?*anyopaque, _: Io) i64 {
    return 401;
}
