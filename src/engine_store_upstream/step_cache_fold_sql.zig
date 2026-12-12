//! Pinned step-cache schema and SQL head replacement for the journal fold.
const std = @import("std");
const cache = @import("../step_cache.zig");
const db = @import("../database.zig");
const migration = @import("../migrations.zig");
const journal = @import("../journal/model.zig");

const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Allocator = std.mem.Allocator;

pub const migrations: migration.MigrationSet = .{
    .namespace = "step-cache",
    .id_offset = 2 * migration.id_block,
    .migrations = &.{
        .{ .key = "0001_initial", .body = .{ .context = null, .run = initial } },
        .{ .key = "0002_created_at_index", .previous_names = &.{"sweep_indexes"}, .body = .{ .context = null, .run = ageIndexes } },
    },
};

fn initial(_: ?*anyopaque, tx: *Tx) DbError!void {
    const head, const ledger = switch (tx.writer.client.dialect) {
        .sqlite => .{ comptime table(.sqlite, false), comptime table(.sqlite, true) },
        .postgres => .{ comptime table(.postgres, false), comptime table(.postgres, true) },
    };
    _ = try tx.execute(head, &.{}, null);
    _ = try tx.execute(ledger, &.{}, null);
}

fn ageIndexes(_: ?*anyopaque, tx: *Tx) DbError!void {
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS flows_step_cache_created_at_ms ON flows_step_cache (created_at_ms)", &.{}, null);
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS flows_step_cache_recorded_created_at_ms ON flows_step_cache_recorded (created_at_ms)", &.{}, null);
}

fn table(comptime backend: db.Dialect, comptime ledger: bool) []const u8 {
    const key = if (ledger) "key_digest TEXT NOT NULL" else "key_digest TEXT PRIMARY KEY";
    const primary = if (ledger) ", PRIMARY KEY (key_digest, recorded_run_id, recorded_event_seq)" else "";
    return "CREATE TABLE " ++ (if (ledger) "flows_step_cache_recorded" else "flows_step_cache") ++ " (" ++
        key ++ " CHECK (length(key_digest) > 0), " ++ json(backend, "result_json") ++ ", " ++ json(backend, "meta_json") ++ ", " ++
        integer(backend, "created_at_ms") ++ ", recorded_run_id TEXT NOT NULL CHECK (length(recorded_run_id) > 0), " ++
        integer(backend, "recorded_event_seq") ++ primary ++ ")";
}

fn json(comptime backend: db.Dialect, comptime field: []const u8) []const u8 {
    return field ++ " TEXT NOT NULL CHECK (" ++ (if (backend == .sqlite) "json_valid(" ++ field ++ ")" else field ++ " IS JSON") ++ ")";
}

fn integer(comptime backend: db.Dialect, comptime field: []const u8) []const u8 {
    const declaration = if (backend == .sqlite) " INTEGER NOT NULL CHECK (typeof(" ++ field ++ ") = 'integer' AND " else " NUMERIC NOT NULL CHECK (trunc(" ++ field ++ ") = " ++ field ++ " AND ";
    return field ++ declaration ++ field ++ " BETWEEN 0 AND 9007199254740991)";
}

pub fn holdSnapshot(tx: *Tx) DbError!void {
    // SQLite's immediate write transaction already excludes other writers.
    // The PostgreSQL lock also excludes schema-compatible writers that do not
    // participate in the native writer's advisory transaction lock.
    if (tx.writer.client.dialect == .postgres) {
        _ = try tx.execute("LOCK TABLE flows_journal_events, flows_journal_checkpoints, flows_journal_generations, " ++
            "flows_step_cache, flows_step_cache_recorded IN SHARE ROW EXCLUSIVE MODE", &.{}, null);
    }
}

pub const Poison = struct { compacted: usize, rewound: usize };

pub fn poison(tx: *Tx) DbError!Poison {
    return .{
        .compacted = try count(tx, "SELECT COUNT(DISTINCT run_id) FROM flows_journal_checkpoints WHERE compacted_at_ms IS NOT NULL", &.{}),
        .rewound = try count(tx, "SELECT COUNT(*) FROM flows_journal_generations", &.{}),
    };
}

pub fn countRuns(tx: *Tx, event: []const u8) DbError!usize {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT COUNT(DISTINCT run_id) FROM flows_journal_events WHERE event_type=?1",
        .postgres => "SELECT COUNT(DISTINCT run_id) FROM flows_journal_events WHERE event_type=$1",
    };
    return count(tx, sql, &.{.{ .text = event }});
}

pub fn listRuns(tx: *Tx, allocator: Allocator, event: []const u8, maximum: usize) (DbError || error{FoldLimitExceeded})![][]const u8 {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT DISTINCT run_id FROM flows_journal_events WHERE event_type=?1 ORDER BY run_id LIMIT ?2",
        .postgres => "SELECT DISTINCT run_id FROM flows_journal_events WHERE event_type=$1 ORDER BY run_id LIMIT $2",
    };
    var runs: RunList = .{ .allocator = allocator, .max = maximum };
    errdefer {
        for (runs.values.items) |id| allocator.free(id);
        runs.values.deinit(allocator);
    }
    _ = try tx.execute(sql, &.{ .{ .text = event }, .{ .integer = @intCast(maximum + 1) } }, .{ .context = &runs, .row = RunList.capture });
    if (runs.overflow) return error.FoldLimitExceeded;
    return runs.values.toOwnedSlice(allocator);
}

pub fn replaceHeads(tx: *Tx, candidates: []const cache.RecordedRef) DbError!usize {
    const columns = "key_digest, result_json, meta_json, created_at_ms, recorded_run_id, recorded_event_seq";
    const query = "INSERT INTO flows_step_cache (" ++ columns ++ ") SELECT " ++ columns ++ " FROM flows_step_cache_recorded WHERE ";
    const insert = switch (tx.writer.client.dialect) {
        .sqlite => query ++ "key_digest=?1 AND recorded_run_id=?2 AND recorded_event_seq=?3" ++
            " AND CAST(key_digest AS BLOB)=CAST(?1 AS BLOB) AND CAST(recorded_run_id AS BLOB)=CAST(?2 AS BLOB)",
        .postgres => query ++ "key_digest=$1 AND recorded_run_id=$2 AND recorded_event_seq=$3" ++
            " AND pg_catalog.convert_to(key_digest,'UTF8')=pg_catalog.convert_to($1,'UTF8')" ++
            " AND pg_catalog.convert_to(recorded_run_id,'UTF8')=pg_catalog.convert_to($2,'UTF8')",
    };
    _ = try tx.execute("DELETE FROM flows_step_cache", &.{}, null);
    var written: usize = 0;
    for (candidates) |ref| {
        const affected = try tx.execute(insert, &.{
            .{ .text = ref.key_digest }, .{ .text = ref.recorded_by.run_id }, .{ .integer = @intCast(ref.recorded_by.event_seq) },
        }, null);
        if (affected > 1) return error.Schema;
        written += @intCast(affected);
    }
    return written;
}

const RunList = struct {
    allocator: Allocator,
    max: usize,
    values: std.ArrayList([]const u8) = .empty,
    overflow: bool = false,

    fn capture(context: ?*anyopaque, columns: []const db.Field) DbError!void {
        const list: *RunList = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (columns.len != 1 or columns[0].value != .text) return error.Schema;
        if (list.values.items.len == list.max) {
            list.overflow = true;
            return;
        }
        const id = columns[0].value.text;
        _ = journal.identifierLength(id) catch return error.Schema;
        const copy = try list.allocator.dupe(u8, id);
        errdefer list.allocator.free(copy);
        try list.values.append(list.allocator, copy);
    }
};

fn count(tx: *Tx, sql: []const u8, args: []const db.Value) DbError!usize {
    var result: ?usize = null;
    _ = try tx.execute(sql, args, .{ .context = &result, .row = number });
    return result orelse error.Schema;
}

fn number(context: ?*anyopaque, columns: []const db.Field) DbError!void {
    const result: *?usize = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (result.* != null or columns.len != 1 or columns[0].value != .integer) return error.Schema;
    result.* = std.math.cast(usize, columns[0].value.integer) orelse return error.Schema;
}
