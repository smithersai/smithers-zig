//! Journal-derived cache recovery through the pinned SQLite and PostgreSQL schema.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const migrate = @import("../migrations.zig");
const journal_migrations = @import("../journal_upstream_sql.zig");
const sqlite = @import("../database_sqlite.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const fold = @import("step_cache_fold.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Io = std.Io;
const DbError = db.DatabaseError;
const testing = std.testing;
const stamp: u64 = 3_100;
const payload = "{ \"fixture\": 1 }";
const metadata = "{ \"fixture\": true }";

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var applied = try migrate.run(allocator, writer, &.{fold.migrations});
    defer applied.deinit();
    try testing.expectEqual(@as(usize, 0), applied.entries.len);
    try expectTotal(writer, "SELECT count(*) FROM flows_migrations WHERE migration_id=2001 AND name='step-cache_initial'", 1);
    try expectTotal(writer, "SELECT count(*) FROM flows_migrations WHERE migration_id=2002 AND name='step-cache_created_at_index'", 1);
    try writer.write(.{ .context = null, .run = archive.initialize });

    const store: fold.Store = .{ .journal_store = .{ .writer = writer, .consensus = .sql }, .limits = .{ .page_size = 1 } };
    try seed(writer, "restorable", "origin", 3, false);
    try seed(writer, "replace", "old-origin", 1, false);
    try seed(writer, "replace", "new-origin", 7, false);
    try seed(writer, "ambiguous", "left-origin", 1, false);
    try seed(writer, "ambiguous", "right-origin", 2, false);
    try seed(writer, "shared", "shared-origin", 33, true);
    try seed(writer, "never-admitted", "unwritten", 4, true);

    try emit(store.journal_store, "fold-a", "admitted", "restorable", "origin", .{ .integer = 3 });
    try emit(store.journal_store, "fold-a", "admitted", "replace", "old-origin", .{ .integer = 1 });
    try emit(store.journal_store, "fold-a", "admitted", "ambiguous", "left-origin", .{ .integer = 1 });
    try emit(store.journal_store, "fold-a", "admitted", "absent", "missing-ledger", .{ .integer = 9 });
    try emit(store.journal_store, "fold-b", "replay_failed", "replace", "old-origin", .{ .integer = 1 });
    try emit(store.journal_store, "fold-b", "admitted", "replace", "new-origin", .{ .integer = 7 });
    try emit(store.journal_store, "fold-b", "admitted", "ambiguous", "right-origin", .{ .integer = 2 });
    try emit(store.journal_store, "fold-b", "admitted", "replace", "old-origin", .{ .integer = 1 });
    try emit(store.journal_store, "fold-b", "recorded", "never-admitted", "unwritten", .{ .integer = 4 });
    try emit(store.journal_store, "fold-b", "expired", "restorable", "origin", .{ .string = "3" });

    var failing = store;
    var reader: FailLater = .{};
    failing.pages = .{ .context = &reader, .read = FailLater.read };
    try testing.expectError(error.ReadFailed, failing.rebuild(allocator));
    try testing.expectEqual(@as(usize, 2), reader.calls);
    try expectTotal(writer, "SELECT count(*) FROM flows_step_cache", 2);
    var bounded = store;
    bounded.limits.max_refs = 2;
    try testing.expectError(error.FoldLimitExceeded, bounded.rebuild(allocator));
    try expectTotal(writer, "SELECT count(*) FROM flows_step_cache", 2);

    const restored = try store.rebuild(allocator);
    try testing.expectEqualDeep(fold.Rebuilt{ .runs = 2, .compacted = 0, .rewound = 0, .admitted = 6, .retired = 1, .heads = 2 }, restored);
    try expectHeads(writer);
    try testing.expectEqualDeep(restored, try store.rebuild(allocator));
    try expectHeads(writer);
    try expectTotal(writer, "SELECT count(*) FROM flows_step_cache_recorded", 7);

    var rollback: Staged = .{ .store = store, .mode = .invalid_candidate };
    try testing.expectError(error.Canceled, writer.write(.{ .context = &rollback, .run = Staged.apply }));
    try expectHeads(writer);
    rollback.mode = .compaction;
    try testing.expectError(error.Canceled, writer.write(.{ .context = &rollback, .run = Staged.apply }));
    try expectHeads(writer);
    rollback.mode = .rewind;
    try testing.expectError(error.Canceled, writer.write(.{ .context = &rollback, .run = Staged.apply }));
    try expectHeads(writer);

    const id = try fold.refId(allocator, .{ .key_digest = "x\"", .recorded_run_id = "run 🧪", .recorded_event_seq = -0.0 });
    defer allocator.free(id);
    try testing.expectEqualStrings("[\"x\\\"\",\"run 🧪\",0]", id);
}

pub fn verifySqliteRestart(allocator: Allocator, io: Io, library: *const sqlite.Library, path: [:0]const u8) !void {
    {
        var file = try sqlite.Connection.open(library, io, path, .{ .no_follow = true });
        defer file.close() catch |err| std.log.err("cache fold SQLite close: {s}", .{@errorName(err)});
        var writer = sqliteWriter(allocator, io, file.service());
        var installed = try migrate.run(allocator, &writer, &.{ journal_migrations.set, fold.migrations });
        defer installed.deinit();
        try verify(&writer);
        _ = try writer.client.execute(allocator, io, "INSERT INTO flows_journal_generations(run_id,generation,after_seq) VALUES('fold-reopened',1,-1)", &.{}, null);
    }
    {
        var file = try sqlite.Connection.open(library, io, path, .{ .no_follow = true, .create = false });
        defer file.close() catch |err| std.log.err("cache fold SQLite reopen: {s}", .{@errorName(err)});
        var writer = sqliteWriter(allocator, io, file.service());
        try expectHeads(&writer);
        const store: fold.Store = .{ .journal_store = .{ .writer = &writer, .consensus = .sql } };
        const poisoned = try store.rebuild(allocator);
        try testing.expectEqualDeep(fold.Rebuilt{ .runs = 2, .compacted = 0, .rewound = 1, .admitted = 0, .retired = 0, .heads = 0 }, poisoned);
    }
    var file = try sqlite.Connection.open(library, io, path, .{ .no_follow = true, .create = false, .read_only = true });
    defer file.close() catch |err| std.log.err("cache fold SQLite inspect: {s}", .{@errorName(err)});
    var reader = sqliteWriter(allocator, io, file.service());
    try expectTotal(&reader, "SELECT count(*) FROM flows_step_cache", 0);
    try expectTotal(&reader, "SELECT count(*) FROM flows_step_cache_recorded", 7);
}

fn sqliteWriter(allocator: Allocator, io: Io, client: db.SqlClient) db.DurableWriter {
    return .{ .client = client, .allocator = allocator, .io = io, .observer = .{ .context = null, .event = ignore } };
}

fn ignore(_: ?*anyopaque, _: db.WriteObserver.Event, _: DbError) void {}

/// A plain libpq writer bypasses the native advisory gate. It still waits
/// for the fold's table locks and publishes after the rebuilt snapshot.
pub fn verifyPostgresConcurrency(primary: *db.DurableWriter, peer: db.SqlClient, inspector: db.SqlClient) !void {
    const io = primary.io;
    const allocator = primary.allocator;
    const store: native_journal.Store = .{ .writer = primary, .consensus = .sql };
    try seed(primary, "concurrent", "fold-concurrent", 0, false);
    try emit(store, "fold-concurrent", "recorded", "concurrent", "fold-concurrent", .{ .integer = 0 });
    var pid: ?i64 = null;
    try primary.query("SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &pid, .row = number });

    var hold: PausePage = .{};
    const pending: fold.Store = .{ .journal_store = store, .pages = .{ .context = &hold, .read = PausePage.read } };
    var rebuilding = try io.concurrent(fold.Store.rebuild, .{ pending, allocator });
    defer _ = rebuilding.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("cache fold fixture: {s}", .{@errorName(err)}),
    };
    try hold.reached.waitTimeout(io, deadline);
    var staging = try io.concurrent(publishExternal, .{ peer, allocator, io });
    defer staging.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("cache fixture competing writer: {s}", .{@errorName(err)}),
    };
    const expires = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(4) });
    while (true) {
        var result: ?i64 = null;
        _ = try inspector.execute(allocator, io, "SELECT count(*) FROM pg_catalog.pg_stat_activity a" ++
            " WHERE $1::integer=ANY(pg_catalog.pg_blocking_pids(a.pid))", &.{.{ .integer = pid orelse return error.Schema }}, .{ .context = &result, .row = number });
        if (result == 1) break;
        if (expires.untilNow(io).raw.nanoseconds >= 0) return error.CompetingWriterDidNotWait;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    hold.release.set(io);
    const snapshot = try rebuilding.await(io);
    try testing.expectEqual(@as(usize, 2), snapshot.heads);
    try staging.await(io);
    try expectTotal(primary, "SELECT count(*) FROM flows_step_cache WHERE key_digest='concurrent'", 1);
    const observed = try (fold.Store{ .journal_store = store }).rebuild(allocator);
    try testing.expectEqual(@as(usize, 3), observed.heads);
}

const deadline: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

const PausePage = struct {
    reached: Io.Event = .unset,
    release: Io.Event = .unset,
    blocked_once: bool = false,

    fn read(context: ?*anyopaque, store: native_journal.Store, tx: *Tx, allocator: Allocator, options: journal.EntriesOptions) fold.Error!journal.EntriesPage {
        const hold: *PausePage = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (!hold.blocked_once) {
            hold.blocked_once = true;
            const io = store.writer.io;
            hold.reached.set(io);
            hold.release.waitTimeout(io, deadline) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Timeout => return error.ReadFailed,
            };
        }
        return store.entriesInTransaction(tx, allocator, options, null);
    }
};

fn publishExternal(client: db.SqlClient, allocator: Allocator, io: Io) DbError!void {
    const statement = "WITH recorded AS (INSERT INTO flows_journal_events(" ++
        "run_id,seq,event_id,source_id,source_seq,emitted_at_ms,event_type,payload_json,meta_json) VALUES(" ++
        "'fold-concurrent',1,'fixture-cache-fold-concurrent','fixture-external-fold',0,3100,'flows.engine.cache-provenance'," ++
        "'{\"action\":\"admitted\",\"keyDigest\":\"concurrent\",\"recordedRunId\":\"fold-concurrent\",\"recordedEventSeq\":0}','{}') RETURNING 1)" ++
        " INSERT INTO flows_step_cache(key_digest,result_json,meta_json,created_at_ms,recorded_run_id,recorded_event_seq)" ++
        " SELECT key_digest,result_json,meta_json,created_at_ms,recorded_run_id,recorded_event_seq" ++
        " FROM flows_step_cache_recorded,recorded WHERE key_digest='concurrent' AND recorded_run_id='fold-concurrent' AND recorded_event_seq=0";
    if (try client.execute(allocator, io, statement, &.{}, null) != 1) return error.Schema;
}

const FailLater = struct {
    calls: usize = 0,

    fn read(context: ?*anyopaque, store: native_journal.Store, tx: *Tx, allocator: Allocator, options: journal.EntriesOptions) fold.Error!journal.EntriesPage {
        const reader: *FailLater = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        reader.calls += 1;
        if (reader.calls == 2) return error.ReadFailed;
        return store.entriesInTransaction(tx, allocator, options, null);
    }
};

const Staged = struct {
    store: fold.Store,
    mode: enum { invalid_candidate, compaction, rewind },

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Staged = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const allocator = tx.writer.allocator;
        switch (op.mode) {
            .invalid_candidate => {
                var arena: std.heap.ArenaAllocator = .init(allocator);
                defer arena.deinit();
                const scratch = arena.allocator();
                const event = evidence(scratch, "fold-invalid", "admitted", "bad-coordinate", "origin", .{ .float = 0.5 }) catch return error.InvalidStatement;
                _ = op.store.journal_store.appendInTransaction(tx, scratch, event, .unfenced, services) catch return error.InvalidStatement;
                if (op.store.rebuildInTransaction(tx, allocator)) |_| return error.InvalidStatement else |err| {
                    if (err != error.InvalidCache) return error.InvalidStatement;
                }
                return error.Canceled;
            },
            .compaction => _ = try tx.execute("INSERT INTO flows_journal_checkpoints(run_id,seq,state_json,created_at_ms,compacted_at_ms)" ++
                " VALUES('unrelated-compacted',3,'{}',1,2)", &.{}, null),
            .rewind => _ = try tx.execute("INSERT INTO flows_journal_generations(run_id,generation,after_seq)" ++
                " VALUES('unrelated-rewound',1,-1)", &.{}, null),
        }
        var poisoned = op.store;
        var failure: FailLater = .{ .calls = 1 };
        poisoned.pages = .{ .context = &failure, .read = FailLater.read };
        const summary = poisoned.rebuildInTransaction(tx, allocator) catch return error.InvalidStatement;
        if (summary.runs != 2 or summary.compacted != @intFromBool(op.mode == .compaction) or
            summary.rewound != @intFromBool(op.mode == .rewind) or summary.admitted != 0 or summary.retired != 0 or summary.heads != 0 or
            failure.calls != 1) return error.Schema;
        var remaining: ?i64 = null;
        _ = try tx.execute("SELECT count(*) FROM flows_step_cache", &.{}, .{ .context = &remaining, .row = number });
        if (remaining != 0) return error.Schema;
        return error.Canceled;
    }
};

const services: native_journal.AppendServices = .{
    .clock = .{ .context = null, .now = now },
    .redactor = .structural,
    .digest = .standard,
};

fn now(_: ?*anyopaque, io: Io) journal.JournalError!u64 {
    try io.checkCancel();
    return stamp;
}

fn emit(store: native_journal.Store, run: []const u8, action: []const u8, key: []const u8, recorded_run: []const u8, sequence: std.json.Value) !void {
    const allocator = store.writer.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    _ = try store.append(allocator, try evidence(arena.allocator(), run, action, key, recorded_run, sequence), .unfenced, services);
}

fn evidence(allocator: Allocator, run: []const u8, action: []const u8, key: []const u8, recorded_run: []const u8, sequence: std.json.Value) !journal.Input {
    const object = @import("provenance.zig").object;
    return .{ .run_id = run, .source_id = "fold-fixture", .event_type = fold.event_type, .payload = try object(allocator, &.{
        .{ "keyDigest", .{ .string = key } }, .{ "action", .{ .string = action } },         .{ "recordedRunId", .{ .string = recorded_run } },
        .{ "recordedEventSeq", sequence },    .{ "reason", .{ .string = "host-failure" } },
    }) };
}

fn seed(writer: *db.DurableWriter, key: []const u8, run: []const u8, sequence: i64, head: bool) !void {
    const values: []const db.Value = &.{
        .{ .text = key }, .{ .text = payload }, .{ .text = metadata }, .{ .integer = stamp }, .{ .text = run }, .{ .integer = sequence },
    };
    const fields = "(key_digest,result_json,meta_json,created_at_ms,recorded_run_id,recorded_event_seq) VALUES ";
    const bind = if (writer.client.dialect == .sqlite) "(?1,?2,?3,?4,?5,?6)" else "($1,$2,$3,$4,$5,$6)";
    const ledger = if (writer.client.dialect == .sqlite) "INSERT INTO flows_step_cache_recorded " ++ fields ++ "(?1,?2,?3,?4,?5,?6)" else "INSERT INTO flows_step_cache_recorded " ++ fields ++ "($1,$2,$3,$4,$5,$6)";
    _ = try writer.client.execute(writer.allocator, writer.io, ledger, values, null);
    if (head) {
        const query = try std.mem.concat(writer.allocator, u8, &.{ "INSERT INTO flows_step_cache ", fields, bind });
        defer writer.allocator.free(query);
        _ = try writer.client.execute(writer.allocator, writer.io, query, values, null);
    }
}

fn expectHeads(writer: *db.DurableWriter) !void {
    try expectTotal(writer, "SELECT count(*) FROM flows_step_cache", 2);
    try expectTotal(writer, "SELECT count(*) FROM flows_step_cache WHERE key_digest='restorable' AND recorded_run_id='origin' AND recorded_event_seq=3", 1);
    try expectTotal(writer, "SELECT count(*) FROM flows_step_cache WHERE key_digest='replace' AND recorded_run_id='new-origin' AND recorded_event_seq=7", 1);
    try expectTotal(writer, "SELECT count(*) FROM flows_step_cache WHERE result_json='" ++ payload ++ "' AND meta_json='" ++ metadata ++ "' AND created_at_ms=3100", 2);
}

fn expectTotal(writer: *db.DurableWriter, sql: []const u8, expected: i64) !void {
    var count: ?i64 = null;
    try writer.query(sql, &.{}, .{ .context = &count, .row = number });
    try testing.expectEqual(@as(?i64, expected), count);
}

fn number(context: ?*anyopaque, row: []const db.Field) DbError!void {
    const value: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (value.* != null or row.len != 1 or row[0].value != .integer) return error.Schema;
    value.* = row[0].value.integer;
}
