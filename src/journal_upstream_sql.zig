//! Journal migration block published by pinned Smithers 1.0.0-rc.24.
const std = @import("std");
const db = @import("database.zig");
const dialect = @import("database_dialect.zig");
const migrations = @import("migrations.zig");

const Error = db.DatabaseError;
const max_safe = "9007199254740991";

pub const testing = @import("journal_upstream_sql/conformance.zig");

pub const set: migrations.MigrationSet = .{
    .namespace = "journal",
    .id_offset = 0,
    .migrations = &.{
        migration("0001_initial", initial),
        migration("0002_checkpoints", checkpoints),
        migration("0003_startup_index", startupIndex),
        migration("0004_dedup", dedup),
        migration("0005_run_event_type", runEventType),
        migration("0006_consensus", consensus),
    },
};

/// Installs the authoritative journal block in the shared migration ledger.
pub fn run(allocator: std.mem.Allocator, writer: *db.DurableWriter) migrations.MigrationError!migrations.Applied {
    return migrations.run(allocator, writer, &.{set});
}

fn migration(key: []const u8, action: *const fn (?*anyopaque, *db.Transaction) Error!void) migrations.Migration {
    return .{ .key = key, .body = .{ .context = null, .run = action } };
}

fn initial(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, select(tx, eventsTable(.sqlite), eventsTable(.postgres)));
    try execute(tx, "CREATE INDEX flows_journal_events_event_type_idx ON flows_journal_events (event_type)");
}

fn eventsTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_journal_events (" ++ nonEmpty("run_id") ++ ", " ++
        safeInteger(backend, "seq", false) ++ ", " ++ nonEmpty("event_id") ++ " UNIQUE, " ++
        nonEmpty("source_id") ++ ", " ++ safeInteger(backend, "source_seq", false) ++ ", " ++
        safeInteger(backend, "emitted_at_ms", false) ++ ", " ++ nonEmpty("event_type") ++ ", " ++
        json(backend, "payload_json") ++ ", " ++ json(backend, "meta_json") ++ ", " ++
        "PRIMARY KEY (run_id, seq), UNIQUE (run_id, source_id, source_seq))";
}

fn checkpoints(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, select(tx, checkpointsTable(.sqlite), checkpointsTable(.postgres)));
}

fn checkpointsTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_journal_checkpoints (" ++ nonEmpty("run_id") ++ ", " ++
        safeInteger(backend, "seq", false) ++ ", " ++ json(backend, "state_json") ++ ", " ++
        safeInteger(backend, "created_at_ms", false) ++ ", " ++ safeInteger(backend, "compacted_at_ms", true) ++ ", " ++
        "PRIMARY KEY (run_id, seq))";
}

fn startupIndex(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE INDEX flows_journal_events_startup_idx ON flows_journal_events (emitted_at_ms DESC, run_id DESC, seq DESC)");
}

fn dedup(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, select(tx, dedupTable(.sqlite), dedupTable(.postgres)));
    try dialect.trigger(tx, .{
        .name = "flows_journal_dedup_insert_guard",
        .table = "flows_journal_events",
        .timing = .before,
        .event = .insert,
        .condition = dialect.TrustedSql.both("EXISTS (SELECT 1 FROM flows_journal_dedup WHERE event_id = NEW.event_id " ++
            "OR (run_id = NEW.run_id AND source_id = NEW.source_id AND source_seq = NEW.source_seq))"),
        .action = .ignore,
    });
}

fn dedupTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_journal_dedup (" ++ nonEmpty("run_id") ++ ", " ++ nonEmpty("source_id") ++ ", " ++
        safeInteger(backend, "source_seq", false) ++ ", " ++ nonEmpty("event_id") ++ " UNIQUE, " ++
        safeInteger(backend, "seq", false) ++ ", content_hash TEXT NOT NULL CHECK (length(content_hash) = 64), " ++
        "PRIMARY KEY (run_id, source_id, source_seq))";
}

fn runEventType(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE INDEX flows_journal_events_run_event_type_idx ON flows_journal_events (run_id, event_type, seq)");
}

fn consensus(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, select(tx, leasesTable(.sqlite), leasesTable(.postgres)));
    var exists = false;
    _ = try tx.execute(select(
        tx,
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'flows_runs'",
        "SELECT 1 FROM pg_catalog.pg_tables WHERE schemaname = current_schema() AND tablename = 'flows_runs'",
    ), &.{}, .{ .context = &exists, .row = foundRuns });
    if (!exists) return;

    try execute(tx,
        \\INSERT INTO flows_consensus_leases (
        \\  run_id, owner_host_id, owner_pid, owner_nonce, granted_at_ms, heartbeat_at_ms,
        \\  claim_host_id, claim_pid, claim_nonce, claimed_at_ms
        \\)
        \\SELECT run_id, owner_host_id, owner_pid, owner_nonce,
        \\  CASE WHEN status = 'running' THEN heartbeat_at_ms ELSE NULL END,
        \\  CASE WHEN status = 'running' THEN heartbeat_at_ms ELSE NULL END,
        \\  claim_host_id, claim_pid, claim_nonce, claimed_at_ms
        \\FROM flows_runs
        \\WHERE status = 'running' OR claim_host_id IS NOT NULL
        \\ON CONFLICT (run_id) DO NOTHING
    );
}

fn foundRuns(context: ?*anyopaque, row: []const db.Field) Error!void {
    if (row.len != 1 or row[0].value != .integer or row[0].value.integer != 1) return error.Schema;
    const exists: *bool = @ptrCast(@alignCast(context orelse return error.Schema));
    exists.* = true;
}

fn leasesTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_consensus_leases (run_id TEXT PRIMARY KEY CHECK (length(run_id) > 0), " ++
        "owner_host_id TEXT, " ++ leaseInteger(backend, "owner_pid") ++ ", owner_nonce TEXT, " ++
        leaseInteger(backend, "granted_at_ms") ++ ", " ++ leaseInteger(backend, "heartbeat_at_ms") ++ ", " ++
        "claim_host_id TEXT, " ++ leaseInteger(backend, "claim_pid") ++ ", claim_nonce TEXT, " ++
        leaseInteger(backend, "claimed_at_ms") ++ ")";
}

fn nonEmpty(comptime column: []const u8) []const u8 {
    return column ++ " TEXT NOT NULL CHECK (length(" ++ column ++ ") > 0)";
}

fn integer(comptime backend: db.Dialect) []const u8 {
    return if (backend == .postgres) "NUMERIC" else "INTEGER";
}

fn nonnegative(comptime backend: db.Dialect, comptime column: []const u8) []const u8 {
    return (if (backend == .postgres) "trunc(" ++ column ++ ") = " ++ column else "typeof(" ++ column ++ ") = 'integer'") ++
        " AND " ++ column ++ " >= 0";
}

fn safeInteger(comptime backend: db.Dialect, comptime column: []const u8, comptime nullable: bool) []const u8 {
    const bound = nonnegative(backend, column) ++ " AND " ++ column ++ " <= " ++ max_safe;
    return column ++ " " ++ integer(backend) ++
        (if (nullable) " CHECK (" ++ column ++ " IS NULL OR (" ++ bound ++ "))" else " NOT NULL CHECK (" ++ bound ++ ")");
}

fn leaseInteger(comptime backend: db.Dialect, comptime column: []const u8) []const u8 {
    return column ++ " " ++ integer(backend) ++ " CHECK (" ++ column ++ " IS NULL OR (" ++ nonnegative(backend, column) ++ "))";
}

fn json(comptime backend: db.Dialect, comptime column: []const u8) []const u8 {
    const predicate = if (backend == .postgres) column ++ " IS JSON" else "json_valid(" ++ column ++ ")";
    return column ++ " TEXT NOT NULL CHECK (" ++ predicate ++ ")";
}

fn select(tx: *db.Transaction, comptime sqlite: []const u8, comptime postgres: []const u8) []const u8 {
    return if (tx.writer.client.dialect == .postgres) postgres else sqlite;
}

fn execute(tx: *db.Transaction, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}
