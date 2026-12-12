//! Fresh and historical engine schema receipts on both supported SQL engines.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const journal = @import("../journal_upstream_sql.zig");
const runs = @import("../run_store_upstream_sql.zig");
const loader = @import("../migrations.zig");
const native = @import("migrations.zig");
const facts = @import("deferred_clock_conformance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const Error = db.DatabaseError;
const testing = std.testing;

const observer: db.WriteObserver = .{ .context = null, .event = observe };
const digest = "'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'";
const deferred_run = runs.set.migrations[0..5].* ++ [_]loader.Migration{runs.deferred_revisions};
const Historical = enum { pre_observation, pre_environment, pre_listing };
const names = [_][]const u8{
    "engine-store_initial",
    "engine-store_selection_store",
    "engine-store_plan_inputs",
    "engine-store_plan_environment",
    "engine-store_plan_merges",
    "engine-store_execution_listing",
    "engine-store_run_parent_sequence",
    "engine-store_deferred_consumption",
    "engine-store_deferred_clock_facts",
    "engine-store_pending_cancellation",
    "engine-store_parked_run_page",
};

/// Called after the normal fresh EngineStore run in the live SQL suites.
pub fn checkFresh(writer: *db.DurableWriter, applied: []const loader.Entry) !void {
    try testing.expectEqual(@as(usize, 22), applied.len);
    try expectApplied(applied[11..], 0);
    try expectCounter(writer, "SELECT count(*) FROM flows_migrations WHERE migration_id BETWEEN 3001 AND 3011", 11);
    try expectCounter(writer, "SELECT count(*) FROM flows_migrations WHERE migration_id>=3012", 0);
    var repeat = try native.run(writer.allocator, writer, .{});
    defer repeat.deinit();
    try testing.expectEqual(@as(usize, 0), repeat.entries.len);
    try statements(writer, &.{
        "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('fresh-schema','pending',0,'{\"flowName\":\"Fresh\"}')",
        "INSERT INTO flows_deferred_completions VALUES ('Fresh','fresh-schema','wait','true',NULL,9007199254740991,NULL)",
        "INSERT INTO flows_clock_deadlines VALUES ('Fresh','fresh-schema','clock','wait',9007199254740991,NULL)",
        "INSERT INTO flows_selection_suspected_edges VALUES ('fresh','leaf',0.5,1,'{}')",
        "INSERT INTO flows_plan_input_heads VALUES ('fresh-schema','p','base',0,'environment',1)",
        "INSERT INTO flows_plan_input_generations VALUES ('fresh-schema','p',0,'{\"fresh\":true}'," ++ digest ++ ")",
        "INSERT INTO flows_plan_merge_intents VALUES ('fresh-schema','stop','{}'," ++ digest ++ ")",
        "INSERT INTO flows_plan_merge_completions VALUES ('fresh-schema','stop',1,'merged','{}'," ++ digest ++ ")",
    });
    for ([_][]const u8{
        "INSERT INTO flows_deferred_completions VALUES ('Fresh','fresh-schema','bad','true',NULL,1.5,NULL)",
        "INSERT INTO flows_deferred_completions VALUES ('Fresh','fresh-schema','bad','{',NULL,0,NULL)",
        "UPDATE flows_deferred_completions SET consumed_at_ms=1.5 WHERE execution_id='fresh-schema'",
        "UPDATE flows_deferred_completions SET consumed_at_ms=9007199254740992 WHERE execution_id='fresh-schema'",
        "INSERT INTO flows_clock_deadlines VALUES ('Fresh','fresh-schema','bad','wait',9007199254740992,NULL)",
        "INSERT INTO flows_clock_deadlines VALUES ('Fresh','fresh-schema','bad','wait',1,-1)",
        "INSERT INTO flows_selection_suspected_edges VALUES ('fresh','bad',1.1,1,'{}')",
        "INSERT INTO flows_selection_suspected_edges VALUES ('fresh','bad',1,1.5,'{}')",
        "INSERT INTO flows_plan_input_heads VALUES ('fresh-schema','p2','base',0,'environment',1)",
        "UPDATE flows_plan_input_heads SET generation=2 WHERE run_id='fresh-schema'",
        "UPDATE flows_plan_input_heads SET environment_digest='changed',generation=1 WHERE run_id='fresh-schema'",
        "UPDATE flows_plan_input_heads SET merge_state_version=NULL,generation=1 WHERE run_id='fresh-schema'",
        "UPDATE flows_plan_input_generations SET snapshot_json='null' WHERE run_id='fresh-schema'",
        "DELETE FROM flows_plan_input_generations WHERE run_id='fresh-schema'",
        "DELETE FROM flows_plan_input_heads WHERE run_id='fresh-schema'",
        "UPDATE flows_plan_merge_intents SET intent_json='[]' WHERE run_id='fresh-schema'",
        "DELETE FROM flows_plan_merge_intents WHERE run_id='fresh-schema'",
        "UPDATE flows_plan_merge_completions SET generation=2 WHERE run_id='fresh-schema'",
        "DELETE FROM flows_plan_merge_completions WHERE run_id='fresh-schema'",
        "INSERT INTO flows_run_parents VALUES ('fractional-edge','parent',1.5)",
        "UPDATE flows_runs SET created_at_ms=1 WHERE run_id='fresh-schema'",
    }) |invalid| {
        try testing.expectError(error.Constraint, statements(writer, &.{invalid}));
    }
    try statements(writer, &.{"UPDATE flows_plan_input_heads SET generation=1 WHERE run_id='fresh-schema'"});
    try expectCounter(writer, "SELECT count(*) FROM flows_plan_input_heads WHERE run_id='fresh-schema' AND generation=1 AND environment_digest='environment' AND merge_state_version=1", 1);
    try expectCounter(writer, "SELECT count(*) FROM flows_runs WHERE run_id='fresh-schema' AND execution_flow='Fresh' AND execution_lineage='fresh-schema'", 1);
    try statements(writer, &.{
        "DELETE FROM flows_deferred_completions WHERE execution_id='fresh-schema'",
        "DELETE FROM flows_clock_deadlines WHERE execution_id='fresh-schema'",
        "DELETE FROM flows_runs WHERE run_id='fresh-schema'",
    });
    try expectCounter(writer, "SELECT count(*) FROM flows_plan_input_heads", 0);
    try expectCounter(writer, "SELECT count(*) FROM flows_plan_input_generations", 0);
    try expectCounter(writer, "SELECT count(*) FROM flows_plan_merge_intents", 0);
    try expectCounter(writer, "SELECT count(*) FROM flows_plan_merge_completions", 0);
    try expectListing(writer);
}

pub fn runSqlite(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    inline for (.{ Historical.pre_observation, Historical.pre_environment, Historical.pre_listing }) |stage| {
        var memory = try sqlite.Connection.open(library, io, ":memory:", .{});
        defer memory.close() catch |err| std.log.err("SQLite migration fixture close: {s}", .{@errorName(err)});
        var writer = makeWriter(allocator, io, memory.service());
        try enableForeignKeys(&writer);
        try seedLegacy(&writer, stage);
        try upgradeLegacy(&writer, stage);
    }
    var backfill = try sqlite.Connection.open(library, io, ":memory:", .{});
    defer backfill.close() catch |err| std.log.err("SQLite backfill fixture close: {s}", .{@errorName(err)});
    var writer = makeWriter(allocator, io, backfill.service());
    try enableForeignKeys(&writer);
    try facts.run(&writer);
}

/// Verifies an on-disk legacy snapshot across explicit closes and reopens.
/// The caller supplies a file inside its private fixture directory.
pub fn runSqliteFile(allocator: Allocator, io: Io, library: *const sqlite.Library, file: [:0]const u8) !void {
    {
        var old = try sqlite.Connection.open(library, io, file, .{ .no_follow = true });
        defer old.close() catch |err| std.log.err("SQLite historical snapshot close: {s}", .{@errorName(err)});
        var writer = makeWriter(allocator, io, old.service());
        try enableForeignKeys(&writer);
        try seedLegacy(&writer, .pre_listing);
    }
    try upgradeSqliteFile(allocator, io, library, file);
}

/// Opens an already prepared pre-listing Oracle snapshot for native upgrade.
pub fn upgradeSqliteFile(allocator: Allocator, io: Io, library: *const sqlite.Library, file: [:0]const u8) !void {
    var current = try sqlite.Connection.open(library, io, file, .{ .no_follow = true, .create = false });
    defer current.close() catch |err| std.log.err("SQLite upgraded snapshot close: {s}", .{@errorName(err)});
    var writer = makeWriter(allocator, io, current.service());
    try enableForeignKeys(&writer);
    try upgradeLegacy(&writer, .pre_listing);
}

pub fn runPostgres(allocator: Allocator, io: Io, library: *const postgres.Library, base: postgres.Options) !void {
    var options = base;
    options.schema = "public";
    {
        var setup = try postgres.Connection.open(library, allocator, io, .system, options);
        defer setup.close();
        for ([_][]const u8{
            "CREATE SCHEMA engine_migration_pre_observation",
            "CREATE SCHEMA engine_migration_pre_environment",
            "CREATE SCHEMA engine_migration_pre_listing",
            "CREATE SCHEMA engine_migration_deferred_facts",
        }) |sql| _ = try setup.service().execute(allocator, io, sql, &.{}, null);
    }
    for ([_][:0]const u8{
        "engine_migration_pre_observation",
        "engine_migration_pre_environment",
        "engine_migration_pre_listing",
    }, [_]Historical{ .pre_observation, .pre_environment, .pre_listing }) |name, stage| {
        options.schema = name;
        {
            var previous = try postgres.Connection.open(library, allocator, io, .system, options);
            defer previous.close();
            var writer = makeWriter(allocator, io, previous.service());
            try seedLegacy(&writer, stage);
        }
        {
            var current = try postgres.Connection.open(library, allocator, io, .system, options);
            defer current.close();
            var writer = makeWriter(allocator, io, current.service());
            try upgradeLegacy(&writer, stage);
        }
    }
    options.schema = "engine_migration_deferred_facts";
    var backfill = try postgres.Connection.open(library, allocator, io, .system, options);
    defer backfill.close();
    var writer = makeWriter(allocator, io, backfill.service());
    try facts.run(&writer);
}

fn seedLegacy(writer: *db.DurableWriter, historical: Historical) !void {
    var engine = native.set;
    engine.migrations = engine.migrations[0..prefix(historical)];
    var run_store = runs.set;
    if (historical == .pre_listing) run_store.migrations = run_store.migrations[0..2];
    var seeded = try loader.run(writer.allocator, writer, &.{ journal.set, run_store, engine, later });
    defer seeded.deinit();
    try expectApplied(seeded.entries[journal.set.migrations.len + run_store.migrations.len ..][0..prefix(historical)], 0);
    try statements(writer, &.{
        "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('legacy-root','completed',1,'{\"flowName\":\"Origin\"}'),('legacy-child','suspended',2,'{\"flowName\":\"Child\"}')",
        "UPDATE flows_runs SET waiting_reason='timer',waiting_wake_at_ms=42 WHERE run_id='legacy-child'",
        "INSERT INTO flows_attempts (run_id,step_key_digest,attempt,state,started_at_ms,meta_json) VALUES ('legacy-child','prior-source',1,'succeeded',2,'{}')",
        "INSERT INTO flows_deferred_completions VALUES ('Child','legacy-child','wait','{ \"keep\": true }',NULL,4)",
        "INSERT INTO flows_clock_deadlines VALUES ('Child','legacy-child','timer','wait',42,NULL)",
        "INSERT INTO flows_selection_suspected_edges VALUES ('scope','tag',0.5,1,'{ \"observe\": true }')",
    });
    if (historical != .pre_observation) {
        const insert_head = if (historical == .pre_environment)
            "INSERT INTO flows_plan_input_heads VALUES ('legacy-child','p','old',0)"
        else
            "INSERT INTO flows_plan_input_heads VALUES ('legacy-child','p','old',0,'recorded',1)";
        try statements(writer, &.{
            insert_head,
            "INSERT INTO flows_plan_input_generations VALUES ('legacy-child','p',0,'{ \"files\": [] }'," ++ digest ++ ")",
        });
    }
    if (historical == .pre_listing) {
        try statements(writer, &.{
            "CREATE TABLE flows_run_parents (child_id TEXT NOT NULL,parent_id TEXT NOT NULL,seq BIGINT NOT NULL,PRIMARY KEY(child_id,parent_id))",
            "INSERT INTO flows_run_parents VALUES ('legacy-child','legacy-root',7)",
        });
    }
}

fn upgradeLegacy(writer: *db.DurableWriter, historical: Historical) !void {
    var latest_run = runs.set;
    latest_run.migrations = &deferred_run;
    if (historical == .pre_listing) {
        var interrupted = later;
        interrupted.migrations = &.{ later.migrations[0], entry("0002_interrupted", interrupt) };
        try testing.expectError(error.Canceled, native.run(writer.allocator, writer, .{ .run_store = latest_run, .additional_sets = &.{interrupted} }));
        try expectCounter(writer, "SELECT count(*) FROM flows_migrations WHERE migration_id IN (1003,1004,1005,1006,3006,3007,3008,3009,3010,3011,4002)", 0);
        try expectCounter(writer, "SELECT count(*) FROM flows_run_parents WHERE child_id='legacy-child' AND seq=7", 1);
        try expectCounter(writer, "SELECT count(*) FROM flows_runs", 2);
        try expectCounter(writer, column(writer, "flows_runs", "execution_parent_id"), 0);
        try expectCounter(writer, column(writer, "flows_deferred_completions", "consumed_at_ms"), 0);
        try expectCounter(writer, "SELECT count(*) FROM flows_journal_events WHERE source_id LIKE 'flows.engine.backfill:%'", 0);
    }
    const options: native.Options = .{ .run_store = latest_run, .additional_sets = &.{later} };
    var upgraded = try native.run(writer.allocator, writer, options);
    defer upgraded.deinit();
    const run_count: usize = if (historical == .pre_listing) 4 else 1;
    try testing.expectEqual(@as(usize, names.len - prefix(historical) + run_count), upgraded.entries.len);
    try testing.expectEqual(@as(i32, if (historical == .pre_listing) 1003 else 1006), upgraded.entries[0].id);
    try testing.expectEqual(@as(i32, 1006), upgraded.entries[run_count - 1].id);
    try expectApplied(upgraded.entries[run_count..], prefix(historical));
    var repeated = try native.run(writer.allocator, writer, options);
    defer repeated.deinit();
    try testing.expectEqual(@as(usize, 0), repeated.entries.len);

    try expectCounter(writer, "SELECT count(*) FROM flows_deferred_completions WHERE exit_json='{ \"keep\": true }' AND completed_at_ms=4", 1);
    try expectCounter(writer, "SELECT count(*) FROM flows_clock_deadlines WHERE due_at_ms=42 AND completed_at_ms IS NULL", 1);
    try expectCounter(writer, "SELECT count(*) FROM flows_deferred_completions WHERE consumed_at_ms IS NULL", 1);
    try expectCounter(writer, "SELECT count(*) FROM flows_journal_events WHERE source_id LIKE 'flows.engine.backfill:%'", 2);
    try expectCounter(writer, "SELECT count(*) FROM flows_selection_suspected_edges WHERE evidence_json='{ \"observe\": true }'", 1);
    try expectCounter(writer, "SELECT count(*) FROM flows_runs WHERE run_id='legacy-child' AND execution_flow='Child' AND execution_lineage='legacy-child' AND waiting_wake_at_ms=42", 1);
    try expectCounter(writer, "SELECT count(*) FROM flows_run_changes WHERE run_id='legacy-child' AND revision>0 AND deleted=0", 1);
    try expectListing(writer);
    switch (historical) {
        .pre_observation => {
            try expectCounter(writer, "SELECT count(*) FROM flows_plan_input_legacy_runs WHERE run_id='legacy-child'", 1);
            try testing.expectError(error.Constraint, statements(writer, &.{"DELETE FROM flows_plan_input_legacy_runs WHERE run_id='legacy-child'"}));
        },
        .pre_environment => {
            try expectCounter(writer, "SELECT count(*) FROM flows_plan_input_heads WHERE run_id='legacy-child' AND environment_digest IS NULL AND merge_state_version IS NULL", 1);
            try expectCounter(writer, "SELECT count(*) FROM flows_plan_input_generations WHERE snapshot_json='{ \"files\": [] }' AND generation=0", 1);
            try testing.expectError(error.Constraint, statements(writer, &.{"UPDATE flows_plan_input_heads SET environment_digest='guessed',generation=1 WHERE run_id='legacy-child'"}));
            try testing.expectError(error.Constraint, statements(writer, &.{"UPDATE flows_plan_input_heads SET merge_state_version=1,generation=1 WHERE run_id='legacy-child'"}));
        },
        .pre_listing => {
            try expectCounter(writer, "SELECT count(*) FROM flows_runs WHERE run_id='legacy-child' AND execution_parent_id='legacy-root' AND parent_run_id IS NULL", 1);
            try expectCounter(writer, "SELECT count(*) FROM flows_run_parents WHERE child_id='legacy-child' AND seq=7", 1);
            try expectCounter(writer, "SELECT count(*) FROM flows_plan_input_heads WHERE run_id='legacy-child' AND environment_digest='recorded' AND merge_state_version=1", 1);
            if (writer.client.dialect == .postgres) {
                try expectCounter(writer, "SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='flows_run_parents' AND column_name='seq' AND data_type='bigint'", 1);
            }
            try statements(writer, &.{"UPDATE flows_migrations SET name='unexpected' WHERE migration_id=3005"});
            try testing.expectError(error.NameMismatch, native.run(writer.allocator, writer, options));
            try statements(writer, &.{"DELETE FROM flows_migrations WHERE migration_id=3005"});
            try testing.expectError(error.SkippedMigration, native.run(writer.allocator, writer, options));
            try statements(writer, &.{"INSERT INTO flows_migrations (migration_id,name) VALUES (3005,'engine-store_plan_merges')"});
        },
    }
}

fn expectListing(writer: *db.DurableWriter) !void {
    try expectCounter(writer, if (writer.client.dialect == .postgres)
        "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname LIKE 'flows_runs_listing_%'"
    else
        "SELECT count(*) FROM sqlite_master WHERE type='index' AND name GLOB 'flows_runs_listing_*'", 32);
    try expectCounter(writer, if (writer.client.dialect == .postgres)
        "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname='flows_run_parents_seq_idx'"
    else
        "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='flows_run_parents_seq_idx'", 1);
    try expectCounter(writer, if (writer.client.dialect == .postgres)
        "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname IN ('flows_deferred_completions_unconsumed_idx','flows_runs_pending_cancel_idx','flows_runs_parked_page_idx') AND indexdef LIKE '% WHERE %'"
    else
        "SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('flows_deferred_completions_unconsumed_idx','flows_runs_pending_cancel_idx','flows_runs_parked_page_idx') AND sql LIKE '% WHERE %'", 3);
}

fn column(writer: *db.DurableWriter, comptime table: []const u8, comptime field: []const u8) []const u8 {
    return if (writer.client.dialect == .postgres)
        "SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='" ++ table ++ "' AND column_name='" ++ field ++ "'"
    else
        "SELECT count(*) FROM pragma_table_xinfo('" ++ table ++ "') WHERE name='" ++ field ++ "'";
}

fn prefix(historical: Historical) usize {
    return switch (historical) {
        .pre_observation => 2,
        .pre_environment => 3,
        .pre_listing => 5,
    };
}

fn expectApplied(applied: []const loader.Entry, leading: usize) !void {
    if (applied.len > names.len - leading) return error.InvalidFixtureReceipts;
    for (applied, leading..) |migration, index| {
        try testing.expectEqual(@as(i32, @intCast(3001 + index)), migration.id);
        try testing.expectEqualStrings(names[index], migration.name);
    }
}

fn expectCounter(writer: *db.DurableWriter, sql: []const u8, value: i64) !void {
    var result: ?i64 = null;
    try writer.query(sql, &.{}, .{ .context = &result, .row = readInteger });
    try testing.expectEqual(@as(?i64, value), result);
}

fn readInteger(context: ?*anyopaque, row: []const db.Field) Error!void {
    const result: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (result.* != null or row.len != 1 or row[0].value != .integer) return error.Schema;
    result.* = row[0].value.integer;
}

fn statements(writer: *db.DurableWriter, sql: []const []const u8) Error!void {
    var batch = sql;
    try writer.write(.{ .context = @ptrCast(&batch), .run = executeAll });
}

fn executeAll(context: ?*anyopaque, tx: *Tx) Error!void {
    const sql: *const []const []const u8 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    for (sql.*) |statement| _ = try tx.execute(statement, &.{}, null);
}

fn enableForeignKeys(writer: *db.DurableWriter) Error!void {
    _ = try writer.client.execute(writer.allocator, writer.io, "PRAGMA foreign_keys=ON", &.{}, null);
}

fn makeWriter(allocator: Allocator, io: Io, client: db.SqlClient) db.DurableWriter {
    return .{ .allocator = allocator, .io = io, .client = client, .observer = observer };
}

const later: loader.MigrationSet = .{ .namespace = "fixture-plan", .id_offset = 4000, .migrations = &.{entry("0001_marker", marker)} };

fn entry(comptime key: []const u8, comptime action: fn (?*anyopaque, *Tx) Error!void) loader.Migration {
    return .{ .key = key, .body = .{ .context = null, .run = action } };
}

fn marker(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("CREATE TABLE fixture_plan_marker (id INTEGER)", &.{}, null);
}

fn interrupt(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("SELECT execution_parent_id FROM flows_runs", &.{}, null);
    return error.Canceled;
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}
