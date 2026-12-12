//! Real-engine upgrade checks against the pinned run-store migration order.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const dialect = @import("../database_dialect.zig");
const migrations = @import("../migrations.zig");
const upstream = @import("../run_store_upstream_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = db.DatabaseError;
const testing = std.testing;

const journal: migrations.MigrationSet = .{
    .namespace = "journal",
    .id_offset = 0,
    .migrations = &.{entry("0001_initial", createJournal)},
};
const upgrade = upstream.set.migrations[0..5].* ++ [_]migrations.Migration{upstream.deferred_revisions};

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var sqlite_library = try sqlite.Library.open(sqlite_path);
    defer sqlite_library.close();
    var memory = try sqlite.Connection.open(&sqlite_library, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("fixture SQLite close failed: {s}", .{@errorName(err)});
    const client = memory.service();
    _ = try client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    try contract(allocator, io, client);

    var postgres_library = try postgres.Library.open(postgres_path);
    defer postgres_library.close();
    const options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    var pg = try postgres.Connection.open(&postgres_library, allocator, io, .system, options);
    defer pg.close();
    try contract(allocator, io, pg.service());
}

fn contract(allocator: Allocator, io: Io, client: db.SqlClient) !void {
    var durable: db.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var first = upstream.set;
    first.migrations = first.migrations[0..1];
    var initial = try migrations.run(allocator, &durable, &.{ journal, first });
    defer initial.deinit();
    try testing.expectEqual(@as(usize, 2), initial.entries.len);
    try expectAppliedSlice(initial.entries[0..1], 1, &.{"journal_initial"});
    try expectAppliedSlice(initial.entries[1..], 1001, &.{"run-store_initial"});
    try durable.write(.{ .context = null, .run = seed });
    try expectScalar(&durable, "SELECT count(*) FROM flows_runs WHERE run_id = 'legacy-b' AND rowid = 1 AND state_json = '{\"v\":1}'", 1);

    const later: migrations.MigrationSet = .{
        .namespace = "fixture-later",
        .id_offset = 4000,
        .migrations = &.{entry("0001_marker", laterMarker)},
    };
    var high_water = try migrations.run(allocator, &durable, &.{later});
    defer high_water.deinit();
    try expectAppliedSlice(high_water.entries, 4001, &.{"fixture-later_marker"});

    var broken = upstream.set;
    broken.migrations = &.{ upstream.set.migrations[0], upstream.set.migrations[1], entry("0003_execution_revisions", interrupt) };
    try testing.expectError(error.Canceled, migrations.run(allocator, &durable, &.{broken}));
    const lineage_column = switch (client.dialect) {
        .sqlite => "SELECT count(*) FROM pragma_table_info('flows_runs') WHERE name = 'lineage_id'",
        .postgres => "SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'flows_runs' AND column_name = 'lineage_id'",
    };
    try expectScalar(&durable, lineage_column, 0);
    try expectScalar(&durable, "SELECT count(*) FROM flows_migrations WHERE migration_id IN (1002, 1003)", 0);
    try expectScalar(&durable, "SELECT count(*) FROM flows_runs", 3);

    var applied = try upstream.run(allocator, &durable, journal);
    defer applied.deinit();
    try expectAppliedSlice(applied.entries, 1002, &.{ "run-store_lineage", "run-store_execution_revisions", "run-store_waiting_request", "run-store_run_progress" });
    var repeated = try upstream.run(allocator, &durable, journal);
    defer repeated.deinit();
    try testing.expectEqual(@as(usize, 0), repeated.entries.len);
    try expectScalar(&durable, "SELECT count(*) FROM flows_migrations WHERE migration_id = 1006", 0);
    try expectScalar(&durable, lineage_column, 1);
    try expectScalar(&durable, "SELECT count(*) FROM flows_runs WHERE lineage_id IS NULL AND round_ordinal IS NULL AND waiting_request IS NULL AND progress_at_ms IS NULL", 3);
    try expectScalar(&durable, "SELECT count(*) FROM flows_attempts WHERE run_id = 'legacy-b' AND attempt = 0 AND checkpoint_json = '{\"checkpoint\":true}'", 1);
    try expectScalar(&durable, "SELECT count(*) FROM flows_run_changes WHERE deleted = 0 AND ((run_id = 'legacy-z' AND revision = 1) OR (run_id = 'legacy-a' AND revision = 2) OR (run_id = 'legacy-b' AND revision = 3))", 3);
    const source_shape = switch (client.dialect) {
        .sqlite => "source NOT GLOB '*[^0-9a-f]*'",
        .postgres => "source !~ '[^0-9a-f]'",
    };
    var query: [180]u8 = undefined;
    try expectScalar(&durable, try std.fmt.bufPrint(&query, "SELECT count(*) FROM flows_run_source WHERE singleton=1 AND revision=3 AND length(source)=32 AND {s}", .{source_shape}), 1);

    try durable.write(.{ .context = null, .run = progress });
    try expectScalar(&durable, "SELECT count(*) FROM flows_journal_events", 2);
    try expectScalar(&durable, "SELECT count(*) FROM flows_runs WHERE run_id='legacy-z' AND progress_at_ms > 0", 1);
    try expectScalar(&durable, "SELECT count(*) FROM flows_run_changes WHERE run_id='legacy-z' AND revision=4 AND deleted=0", 1);
    try expectScalar(&durable, "SELECT count(*) FROM flows_run_source WHERE revision=4", 1);

    const invalid = [_][]const u8{
        "UPDATE flows_runs SET status='running' WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET claim_host_id='fixture' WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET created_at_ms=1.5 WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET created_at_ms=9007199254740992 WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET state_json='{' WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET waiting_request='{' WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET waiting_wake_at_ms=10 WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET cancel_acknowledgement_json='{' WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET run_id='identity changed' WHERE run_id='legacy-z'",
        "UPDATE flows_attempts SET run_id='missing' WHERE run_id='legacy-b'",
        "UPDATE flows_runs SET lineage_id='duplicate',round_ordinal=1 WHERE run_id IN ('legacy-a','legacy-b')",
    };
    for (invalid) |sql| {
        var statement = sql;
        try testing.expectError(error.Constraint, durable.write(.{ .context = @ptrCast(&statement), .run = executeStatement }));
    }
    try testing.expectError(error.Constraint, durable.write(.{ .context = null, .run = lostSource }));
    try expectScalar(&durable, "SELECT count(*) FROM flows_run_source WHERE revision=4", 1);

    var extended = upstream.set;
    extended.migrations = &upgrade;
    var opt_in = try migrations.run(allocator, &durable, &.{extended});
    defer opt_in.deinit();
    try expectAppliedSlice(opt_in.entries, 1006, &.{"run-store_deferred_revisions"});
    try durable.write(.{ .context = null, .run = flushAndCoalesce });
    try expectScalar(&durable, "SELECT count(*) FROM flows_run_changes WHERE run_id='fixture-loop' AND revision=7 AND deleted=0", 1);
    try expectScalar(&durable, "SELECT count(*) FROM flows_run_changes WHERE run_id='fixture-tail' AND revision=8 AND deleted=0", 1);

    // A later journal migration sees immediate revisions even after 1006.
    var newer_journal = journal;
    newer_journal.migrations = &.{ journal.migrations[0], entry("0002_fixture_immediate", expandJournal) };
    var refreshed = try upstream.run(allocator, &durable, newer_journal);
    defer refreshed.deinit();
    try expectAppliedSlice(refreshed.entries, 2, &.{"journal_fixture_immediate"});
    try expectScalar(&durable, "SELECT count(*) FROM flows_run_changes WHERE run_id='fixture-tail' AND revision=9 AND deleted=1", 1);
}

fn entry(key: []const u8, apply: *const fn (?*anyopaque, *db.Transaction) Error!void) migrations.Migration {
    return .{ .key = key, .body = .{ .context = null, .run = apply } };
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}

fn createJournal(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE TABLE flows_journal_events (event_id TEXT PRIMARY KEY NOT NULL, run_id TEXT NOT NULL)");
}

fn laterMarker(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE TABLE fixture_later_marker (id INTEGER)");
}

fn seed(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('legacy-b','pending',7,'{\"v\":1}'),('legacy-a','suspended',7,'{}'),('legacy-z','completed',5,'{}')");
    try execute(tx, "INSERT INTO flows_attempts (run_id,step_key_digest,attempt,state,started_at_ms,checkpoint_json,meta_json) VALUES ('legacy-b','fixture-step',0,'running',7,'{\"checkpoint\":true}','{}')");
}

fn interrupt(_: ?*anyopaque, _: *db.Transaction) Error!void {
    return error.Canceled;
}

fn progress(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_journal_events VALUES ('fixture-event-a','legacy-z'),('fixture-event-b','legacy-z')");
}

fn lostSource(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "DELETE FROM flows_run_source");
    try execute(tx, "UPDATE flows_runs SET state_json='{}' WHERE run_id='legacy-b'");
}

fn flushAndCoalesce(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    const pg = tx.writer.client.dialect == .postgres;
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('fixture-loop','pending',9,'{}')");
    try execute(tx, "DELETE FROM flows_runs WHERE run_id='fixture-loop'");
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('fixture-loop','completed',9,'{}')");
    try requireScalar(tx, "SELECT count(*) FROM flows_run_changes WHERE run_id='fixture-loop' AND revision=7 AND deleted=0", if (pg) 0 else 1);
    try dialect.flushDeferredTriggers(tx, &upstream.revision_triggers);
    try requireScalar(tx, "SELECT count(*) FROM flows_run_changes WHERE run_id='fixture-loop' AND revision=7 AND deleted=0", 1);
    try execute(tx, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('fixture-tail','pending',9,'{}')");
    try requireScalar(tx, "SELECT count(*) FROM flows_run_changes WHERE run_id='fixture-tail'", if (pg) 0 else 1);
}

fn expandJournal(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "DELETE FROM flows_runs WHERE run_id='fixture-tail'");
    try requireScalar(tx, "SELECT count(*) FROM flows_run_changes WHERE run_id='fixture-tail' AND revision=9 AND deleted=1", 1);
}

fn execute(tx: *db.Transaction, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}

fn executeStatement(context: ?*anyopaque, tx: *db.Transaction) Error!void {
    const sql: *const []const u8 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    try execute(tx, sql.*);
}

fn expectAppliedSlice(entries: []const migrations.Entry, first: i32, names: []const []const u8) !void {
    try testing.expectEqual(names.len, entries.len);
    for (entries, names, 0..) |item, name, i| {
        try testing.expectEqual(first + @as(i32, @intCast(i)), item.id);
        try testing.expectEqualStrings(name, item.name);
    }
}

fn expectScalar(writer: *db.DurableWriter, sql: []const u8, expected: i64) !void {
    var value: i64 = -1;
    try writer.query(sql, &.{}, .{ .context = &value, .row = count });
    try testing.expectEqual(expected, value);
}

fn requireScalar(tx: *db.Transaction, sql: []const u8, expected: i64) Error!void {
    var value: i64 = -1;
    _ = try tx.execute(sql, &.{}, .{ .context = &value, .row = count });
    if (expected != value) return error.Schema;
}

fn count(context: ?*anyopaque, row: []const db.Field) Error!void {
    if (row.len != 1 or row[0].value != .integer) return error.Schema;
    const value: *i64 = @ptrCast(@alignCast(context orelse return error.Schema));
    value.* = row[0].value.integer;
}
