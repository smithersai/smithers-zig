//! Compatibility checks on authorized, isolated SQLite and PostgreSQL fixtures.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const migrations = @import("../migrations.zig");
const run_store = @import("../run_store_upstream_sql.zig");
const journal = @import("../journal_upstream_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = db.DatabaseError;
const testing = std.testing;
const migration_names = [_][]const u8{
    "journal_initial", "journal_checkpoints", "journal_startup_index", "journal_dedup", "journal_run_event_type", "journal_consensus",
};
const event_columns = " (run_id,seq,event_id,source_id,source_seq,emitted_at_ms,event_type,payload_json,meta_json) VALUES ";
// SHA-256 of the pinned SqlJournal fingerprint input for the fixture event.
const fixture_hash = "9517b8e419f363c3bad1424bbae6eb1c40887628fcc84cdf83c6849731b729be";

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var sqlite_library = try sqlite.Library.open(sqlite_path);
    defer sqlite_library.close();
    var fresh_sqlite = try sqlite.Connection.open(&sqlite_library, io, ":memory:", .{});
    defer fresh_sqlite.close() catch |err| std.log.err("fixture SQLite close failed: {s}", .{@errorName(err)});
    var legacy_sqlite = try sqlite.Connection.open(&sqlite_library, io, ":memory:", .{});
    defer legacy_sqlite.close() catch |err| std.log.err("legacy fixture SQLite close failed: {s}", .{@errorName(err)});
    try fresh(allocator, io, fresh_sqlite.service());
    try legacy(allocator, io, legacy_sqlite.service());

    var pg_library = try postgres.Library.open(postgres_path);
    defer pg_library.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    var pg = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer pg.close();
    const admin = pg.service();
    _ = try admin.execute(allocator, io, "CREATE SCHEMA journal_legacy", &.{}, null);
    _ = try admin.execute(allocator, io, "CREATE SCHEMA journal_fresh", &.{}, null);
    options.schema = "journal_legacy";
    var legacy_pg = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer legacy_pg.close();
    try legacy(allocator, io, legacy_pg.service());
    options.schema = "journal_fresh";
    var fresh_pg = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer fresh_pg.close();
    try fresh(allocator, io, fresh_pg.service());
}

fn fresh(allocator: Allocator, io: Io, client: db.SqlClient) !void {
    var writer: db.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var applied = try journal.run(allocator, &writer);
    defer applied.deinit();
    try expectApplied(applied.entries, 1, &migration_names);
    var repeated = try journal.run(allocator, &writer);
    defer repeated.deinit();
    try testing.expectEqual(@as(usize, 0), repeated.entries.len);
    try expectScalar(&writer, "SELECT count(*) FROM flows_consensus_leases", 0);
    try expectScalar(&writer, switch (client.dialect) {
        .sqlite => "SELECT count(*) FROM sqlite_master WHERE type='table' AND name LIKE 'flows_%'",
        .postgres => "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname=current_schema() AND tablename LIKE 'flows_%'",
    }, 5);
    try expectScalar(&writer, switch (client.dialect) {
        .sqlite => "SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN (" ++ journal_indexes ++ ")",
        .postgres => "SELECT count(*) FROM pg_catalog.pg_indexes WHERE schemaname=current_schema() AND indexname IN (" ++ journal_indexes ++ ")",
    }, 3);

    var composed = try run_store.run(allocator, &writer, journal.set);
    defer composed.deinit();
    try expectApplied(composed.entries, 1001, &.{
        "run-store_initial", "run-store_lineage", "run-store_execution_revisions", "run-store_waiting_request", "run-store_run_progress",
    });
    try writer.write(.{ .context = null, .run = publishProgress });
    try expectScalar(&writer, "SELECT count(*) FROM flows_runs WHERE run_id='progress' AND progress_at_ms>0", 1);
    try expectScalar(&writer, "SELECT count(*) FROM flows_run_changes WHERE run_id='progress' AND revision=2 AND deleted=0", 1);
}

const journal_indexes = "'flows_journal_events_event_type_idx','flows_journal_events_startup_idx','flows_journal_events_run_event_type_idx'";

fn legacy(allocator: Allocator, io: Io, client: db.SqlClient) !void {
    var writer: db.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var old_journal = journal.set;
    old_journal.migrations = old_journal.migrations[0..3];
    var old_runs = run_store.set;
    old_runs.migrations = old_runs.migrations[0..1];
    var initial = try migrations.run(allocator, &writer, &.{ old_journal, old_runs });
    defer initial.deinit();
    try testing.expectEqual(@as(usize, 4), initial.entries.len);
    try expectApplied(initial.entries[0..3], 1, migration_names[0..3]);
    try expectApplied(initial.entries[3..4], 1001, &.{"run-store_initial"});
    try writer.write(.{ .context = null, .run = retainLegacy });

    var interrupted = journal.set;
    var entries = interrupted.migrations[0..6].*;
    entries[5].body.run = interruptAfterBackfill;
    interrupted.migrations = &entries;
    try testing.expectError(error.Canceled, migrations.run(allocator, &writer, &.{interrupted}));
    try expectScalar(&writer, "SELECT count(*) FROM flows_migrations WHERE migration_id IN (4,5,6)", 0);
    try expectScalar(&writer, switch (client.dialect) {
        .sqlite => "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('flows_journal_dedup','flows_consensus_leases')",
        .postgres => "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname=current_schema() AND tablename IN ('flows_journal_dedup','flows_consensus_leases')",
    }, 0);

    var upgraded = try journal.run(allocator, &writer);
    defer upgraded.deinit();
    try expectApplied(upgraded.entries, 4, migration_names[3..]);
    try expectScalar(&writer, "SELECT count(*) FROM flows_journal_events WHERE event_id='legacy-event' AND run_id='running' AND seq=0 AND source_id='producer' AND source_seq=12 AND emitted_at_ms=30 AND event_type='started' AND payload_json='{\"fixture\":true}' AND meta_json='{}'", 1);
    try expectScalar(&writer, "SELECT count(*) FROM flows_journal_checkpoints WHERE run_id='running' AND seq=1 AND state_json='{\"step\":1}' AND created_at_ms=50 AND compacted_at_ms IS NULL", 1);
    try expectScalar(&writer, "SELECT count(*) FROM flows_consensus_leases", 2);
    try expectScalar(&writer, "SELECT count(*) FROM flows_consensus_leases WHERE run_id='running' AND owner_host_id='host-a' AND owner_pid=1 AND owner_nonce='owner-a' AND granted_at_ms=40 AND heartbeat_at_ms=40 AND claim_host_id IS NULL AND claim_pid IS NULL AND claim_nonce IS NULL AND claimed_at_ms IS NULL", 1);
    try expectScalar(&writer, "SELECT count(*) FROM flows_consensus_leases WHERE run_id='claimed' AND owner_host_id IS NULL AND owner_pid IS NULL AND owner_nonce IS NULL AND granted_at_ms IS NULL AND heartbeat_at_ms IS NULL AND claim_host_id='host-b' AND claim_pid=2 AND claim_nonce='claim-b' AND claimed_at_ms=50", 1);

    try writer.write(.{ .context = null, .run = compactAndRetry });
    try expectScalar(&writer, "SELECT count(*) FROM flows_journal_dedup WHERE run_id='running' AND source_id='producer' AND source_seq=12 AND event_id='legacy-event' AND seq=0 AND content_hash='" ++ fixture_hash ++ "'", 1);
    try expectScalar(&writer, "SELECT count(*) FROM flows_journal_checkpoints WHERE run_id='running' AND seq=1 AND compacted_at_ms=60", 1);
    try expectScalar(&writer, "SELECT count(*) FROM flows_journal_events WHERE event_id<>'unrelated'", 0);

    const invalid = [_][]const u8{
        "UPDATE flows_journal_events SET source_seq=1.5 WHERE event_id='unrelated'",
        "UPDATE flows_journal_events SET emitted_at_ms=9007199254740992 WHERE event_id='unrelated'",
        "UPDATE flows_journal_events SET payload_json='{' WHERE event_id='unrelated'",
        "UPDATE flows_journal_checkpoints SET compacted_at_ms=1.5 WHERE run_id='running'",
        "UPDATE flows_journal_dedup SET content_hash='short' WHERE event_id='legacy-event'",
        "UPDATE flows_consensus_leases SET claim_pid=-1 WHERE run_id='claimed'",
        "UPDATE flows_consensus_leases SET owner_pid=1.5 WHERE run_id='running'",
    };
    for (invalid) |sql| {
        var statement: Statement = .{ .sql = sql };
        try testing.expectError(error.Constraint, writer.write(.{ .context = &statement, .run = Statement.run }));
    }
}

fn publishProgress(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('progress','pending',1,'{}')");
    try execute(tx, "INSERT INTO flows_journal_events" ++ event_columns ++ "('progress',0,'progress-event','producer',1,1,'started','{}','{}')");
}

fn retainLegacy(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json,owner_host_id,owner_pid,owner_nonce,heartbeat_at_ms) VALUES ('running','running',12,'{}','host-a',1,'owner-a',40)");
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json,claim_host_id,claim_pid,claim_nonce,claimed_at_ms) VALUES ('claimed','pending',12,'{}','host-b',2,'claim-b',50)");
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('settled','completed',12,'{}'),('idle','suspended',12,'{}')");
    try execute(tx, "INSERT INTO flows_journal_events" ++ event_columns ++ "('running',0,'legacy-event','producer',12,30,'started','{\"fixture\":true}','{}')");
    try execute(tx, "INSERT INTO flows_journal_checkpoints (run_id,seq,state_json,created_at_ms) VALUES ('running',1,'{\"step\":1}',50)");
}

fn interruptAfterBackfill(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    const body = journal.set.migrations[5].body;
    try body.run(body.context, tx);
    return error.Canceled;
}

fn compactAndRetry(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_journal_dedup (run_id,source_id,source_seq,event_id,seq,content_hash) " ++
        "SELECT run_id,source_id,source_seq,event_id,seq,'" ++ fixture_hash ++ "' FROM flows_journal_events WHERE event_id='legacy-event'");
    try execute(tx, "DELETE FROM flows_journal_events WHERE event_id='legacy-event'");
    try execute(tx, "UPDATE flows_journal_checkpoints SET compacted_at_ms=60 WHERE run_id='running' AND seq=1");
    var count: usize = 0;
    const sink: db.RowSink = .{ .context = &count, .row = countReceipt };
    const insert = "INSERT INTO flows_journal_events" ++ event_columns;
    _ = try tx.execute(insert ++ "('another',9,'legacy-event','producer',99,99,'started','{}','{}') RETURNING event_id", &.{}, sink);
    _ = try tx.execute(insert ++ "('running',9,'other-event','producer',12,99,'started','{}','{}') RETURNING event_id", &.{}, sink);
    if (count != 0) return error.Schema;
    _ = try tx.execute(insert ++ "('another',9,'unrelated','producer',12,99,'started','{}','{}') RETURNING event_id", &.{}, sink);
    if (count != 1) return error.Schema;
}

const Statement = struct {
    sql: []const u8,

    fn run(context: ?*anyopaque, tx: *db.Transaction) Error!void {
        const statement: *const Statement = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        try execute(tx, statement.sql);
    }
};

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}

fn execute(tx: *db.Transaction, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}

fn countReceipt(context: ?*anyopaque, row: []const db.Field) Error!void {
    if (row.len != 1 or row[0].value != .text) return error.Schema;
    const count: *usize = @ptrCast(@alignCast(context orelse return error.Schema));
    count.* += 1;
}

fn expectApplied(entries: []const migrations.Entry, first: i32, names: []const []const u8) !void {
    try testing.expectEqual(names.len, entries.len);
    for (entries, names, 0..) |item, name, i| {
        try testing.expectEqual(first + @as(i32, @intCast(i)), item.id);
        try testing.expectEqualStrings(name, item.name);
    }
}

fn expectScalar(writer: *db.DurableWriter, sql: []const u8, expected: i64) !void {
    var value: i64 = -1;
    try writer.query(sql, &.{}, .{ .context = &value, .row = scalar });
    try testing.expectEqual(expected, value);
}

fn scalar(context: ?*anyopaque, row: []const db.Field) Error!void {
    if (row.len != 1 or row[0].value != .integer) return error.Schema;
    const value: *i64 = @ptrCast(@alignCast(context orelse return error.Schema));
    value.* = row[0].value.integer;
}
