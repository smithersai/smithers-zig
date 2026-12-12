//! Run-store migration block as published by pinned Smithers 1.0.0-rc.24.
const std = @import("std");
const db = @import("database.zig");
const dialect = @import("database_dialect.zig");
const migrations = @import("migrations.zig");

const Error = db.DatabaseError;
const TrustedSql = dialect.TrustedSql;
const maximum_integer = "9007199254740991";

pub const testing = @import("run_store_upstream_sql/conformance.zig");

pub const revision_triggers = [_]dialect.DeferredTrigger{
    .{ .table = "flows_runs", .name = "flows_runs_revision_insert" },
    .{ .table = "flows_runs", .name = "flows_runs_revision_update" },
    .{ .table = "flows_runs", .name = "flows_runs_revision_delete" },
};
const revision_operations = [_]dialect.RowOperation{ .insert, .update, .delete };

pub const set: migrations.MigrationSet = .{
    .namespace = "run-store",
    .id_offset = migrations.id_block,
    .migrations = &.{
        migration("0001_initial", initial),
        migration("0002_lineage", lineage),
        migration("0003_execution_revisions", executionRevisions),
        migration("0004_waiting_request", waitingRequest),
        migration("0005_run_progress", runProgress),
    },
};

/// Migration 1006 stays opt-in until every reader flushes pending revisions
/// before reading them from an open write transaction.
pub const deferred_revisions = migration("0006_deferred_revisions", deferRevisions);

/// Installs the caller's journal predecessor and the published run-store set.
/// Revision mode is scoped around each migration from either block.
pub fn run(allocator: std.mem.Allocator, writer: *db.DurableWriter, journal_set: migrations.MigrationSet) migrations.MigrationError!migrations.Applied {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const journal = try arena.dupe(migrations.Migration, journal_set.migrations);
    const bodies = try arena.alloc(db.Body, journal.len);
    for (journal, bodies) |*entry, *original| {
        original.* = entry.body;
        entry.body = .{ .context = original, .run = journalBody };
    }
    var configured = journal_set;
    configured.migrations = journal;
    return migrations.run(allocator, writer, &.{ configured, set });
}

fn journalBody(context: ?*anyopaque, tx: *db.Transaction) Error!void {
    const body: *const db.Body = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    try dialect.setTriggerMode(tx, &revision_triggers, .immediate);
    try body.run(body.context, tx);
    try dialect.setTriggerMode(tx, &revision_triggers, .deferred);
}

fn migration(comptime key: []const u8, comptime apply: fn (*db.Transaction) Error!void) migrations.Migration {
    const Body = struct {
        fn runBody(_: ?*anyopaque, tx: *db.Transaction) Error!void {
            try dialect.setTriggerMode(tx, &revision_triggers, .immediate);
            try apply(tx);
            try dialect.setTriggerMode(tx, &revision_triggers, .deferred);
        }
    };
    return .{ .key = key, .body = .{ .context = null, .run = Body.runBody } };
}

fn initial(tx: *db.Transaction) Error!void {
    try execute(tx, select(tx, runsTable(.sqlite), runsTable(.postgres)));
    try execute(tx, "CREATE INDEX flows_runs_parent_run_id_idx ON flows_runs (parent_run_id)");
    try execute(tx, "CREATE INDEX flows_runs_cancel_requested_idx ON flows_runs (cancel_requested_at_ms) WHERE cancel_requested_at_ms IS NOT NULL");
    try execute(tx, "CREATE INDEX flows_runs_waiting_reason_wake_at_idx ON flows_runs (waiting_reason, waiting_wake_at_ms) WHERE waiting_reason IS NOT NULL");
    try execute(tx, select(tx, attemptsTable(.sqlite), attemptsTable(.postgres)));
}

fn runsTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_runs (" ++
        (if (backend == .postgres) "rowid BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE, " else "") ++
        "run_id TEXT PRIMARY KEY CHECK (length(run_id) > 0), " ++
        "status TEXT NOT NULL, " ++
        boundedInteger(backend, "created_at_ms", .required, "0") ++ ", " ++
        boundedInteger(backend, "started_at_ms", .nullable, "0") ++ ", " ++
        boundedInteger(backend, "finished_at_ms", .nullable, "0") ++ ", " ++
        "owner_host_id TEXT, owner_pid " ++ integer(backend) ++ ", owner_nonce TEXT, " ++
        boundedInteger(backend, "heartbeat_at_ms", .nullable, "0") ++ ", " ++
        "claim_host_id TEXT, claim_pid " ++ integer(backend) ++ ", claim_nonce TEXT, " ++
        boundedInteger(backend, "claimed_at_ms", .nullable, "0") ++ ", " ++
        "parent_run_id TEXT CHECK (parent_run_id IS NULL OR length(parent_run_id) > 0), " ++
        boundedInteger(backend, "cancel_requested_at_ms", .nullable, "0") ++ ", " ++
        "waiting_reason TEXT CHECK (waiting_reason IS NULL OR length(waiting_reason) > 0), " ++
        boundedInteger(backend, "waiting_wake_at_ms", .nullable, "0") ++ ", " ++
        "waiting_token TEXT CHECK (waiting_token IS NULL OR length(waiting_token) > 0), " ++
        json(backend, "state_json", .required) ++ ", " ++
        "CHECK (status IN ('pending','running','suspended','completed','failed','cancelled')), " ++
        "CHECK ((status = 'running' AND owner_host_id IS NOT NULL AND length(owner_host_id) > 0 AND " ++
        "owner_pid IS NOT NULL AND " ++ isInteger(backend, "owner_pid") ++ " AND owner_pid >= 0 AND " ++
        "owner_nonce IS NOT NULL AND length(owner_nonce) > 0 AND heartbeat_at_ms IS NOT NULL) OR " ++
        "(status <> 'running' AND owner_host_id IS NULL AND owner_pid IS NULL AND owner_nonce IS NULL AND heartbeat_at_ms IS NULL)), " ++
        "CHECK ((claim_host_id IS NULL AND claim_pid IS NULL AND claim_nonce IS NULL AND claimed_at_ms IS NULL) OR " ++
        "(claim_host_id IS NOT NULL AND length(claim_host_id) > 0 AND claim_pid IS NOT NULL AND " ++
        isInteger(backend, "claim_pid") ++ " AND claim_pid >= 0 AND claim_nonce IS NOT NULL AND " ++
        "length(claim_nonce) > 0 AND claimed_at_ms IS NOT NULL)), " ++
        "CHECK ((waiting_reason IS NULL AND waiting_wake_at_ms IS NULL AND waiting_token IS NULL) OR waiting_reason IS NOT NULL), " ++
        "FOREIGN KEY (parent_run_id) REFERENCES flows_runs (run_id))";
}

fn attemptsTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_attempts (" ++
        "run_id TEXT NOT NULL CHECK (length(run_id) > 0), " ++
        "step_key_digest TEXT NOT NULL CHECK (length(step_key_digest) > 0), " ++
        boundedInteger(backend, "attempt", .required, "0") ++ ", " ++
        "state TEXT NOT NULL CHECK (length(state) > 0), " ++
        boundedInteger(backend, "started_at_ms", .required, "0") ++ ", " ++
        boundedInteger(backend, "finished_at_ms", .nullable, "0") ++ ", " ++
        boundedInteger(backend, "heartbeat_at_ms", .nullable, "0") ++ ", " ++
        json(backend, "checkpoint_json", .nullable) ++ ", " ++
        json(backend, "error_json", .nullable) ++ ", " ++
        json(backend, "outcome_json", .nullable) ++ ", " ++
        json(backend, "meta_json", .required) ++ ", " ++
        "PRIMARY KEY (run_id, step_key_digest, attempt), FOREIGN KEY (run_id) REFERENCES flows_runs (run_id))";
}

fn lineage(tx: *db.Transaction) Error!void {
    try execute(tx, "ALTER TABLE flows_runs ADD COLUMN lineage_id TEXT CHECK (lineage_id IS NULL OR length(lineage_id) > 0)");
    try execute(tx, select(
        tx,
        "ALTER TABLE flows_runs ADD COLUMN " ++ boundedInteger(.sqlite, "round_ordinal", .nullable, "0"),
        "ALTER TABLE flows_runs ADD COLUMN " ++ boundedInteger(.postgres, "round_ordinal", .nullable, "0"),
    ));
    try execute(tx, "CREATE UNIQUE INDEX flows_runs_lineage_idx ON flows_runs (lineage_id, round_ordinal)");
}

fn executionRevisions(tx: *db.Transaction) Error!void {
    try execute(tx, select(tx, sourceTable(.sqlite), sourceTable(.postgres)));
    try execute(tx, select(
        tx,
        "INSERT INTO flows_run_source VALUES (1, lower(hex(randomblob(16))), 0)",
        "INSERT INTO flows_run_source VALUES (1, replace(gen_random_uuid()::text, '-', ''), 0)",
    ));
    try execute(tx, select(tx, changesTable(.sqlite), changesTable(.postgres)));
    try execute(tx, select(
        tx,
        "ALTER TABLE flows_runs ADD COLUMN " ++ json(.sqlite, "cancel_acknowledgement_json", .nullable),
        "ALTER TABLE flows_runs ADD COLUMN " ++ json(.postgres, "cancel_acknowledgement_json", .nullable),
    ));
    try execute(tx, "INSERT INTO flows_run_changes (run_id, revision, deleted) " ++
        "SELECT run_id, ROW_NUMBER() OVER (ORDER BY created_at_ms, run_id), 0 FROM flows_runs");
    try execute(tx, "UPDATE flows_run_source SET revision = (SELECT COUNT(*) FROM flows_run_changes)");

    inline for (revision_triggers, revision_operations) |target, operation| {
        const change = comptime revisionBody(if (operation == .delete) "OLD" else "NEW", if (operation == .delete) "1" else "0");
        try dialect.trigger(tx, .{
            .name = target.name,
            .table = target.table,
            .timing = .after,
            .event = switch (operation) {
                .insert => .insert,
                .update => .update,
                .delete => .delete,
            },
            .action = .{ .body = TrustedSql.byDialect(
                "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM flows_run_source WHERE singleton = 1) " ++
                    "THEN RAISE(ABORT, 'execution source identity is missing') END; " ++ change,
                "IF NOT EXISTS (SELECT 1 FROM flows_run_source WHERE singleton = 1) THEN " ++
                    "RAISE EXCEPTION 'execution source identity is missing' USING ERRCODE = '23514'; END IF; " ++ change,
            ) },
        });
    }
    try dialect.trigger(tx, .{
        .name = "flows_runs_identity_immutable",
        .table = "flows_runs",
        .timing = .before,
        .event = .{ .update_of = &.{"run_id"} },
        .condition = TrustedSql.both("NEW.run_id <> OLD.run_id"),
        .action = .{ .reject = "run identity is immutable" },
    });
}

fn sourceTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_run_source (singleton " ++ integer(backend) ++ " PRIMARY KEY CHECK (singleton = 1), " ++
        "source TEXT NOT NULL CHECK (length(source) = 32 AND " ++
        (if (backend == .postgres) "source !~ '[^0-9a-f]'" else "source NOT GLOB '*[^0-9a-f]*'") ++ "), " ++
        boundedInteger(backend, "revision", .required, "0") ++ ")";
}

fn changesTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_run_changes (run_id TEXT PRIMARY KEY NOT NULL CHECK (length(run_id) > 0), " ++
        "revision " ++ integer(backend) ++ " NOT NULL UNIQUE CHECK (" ++ interval(backend, "revision", "1") ++ "), " ++
        "deleted " ++ integer(backend) ++ " NOT NULL CHECK (deleted IN (0, 1)))";
}

fn revisionBody(comptime row: []const u8, comptime deleted: []const u8) []const u8 {
    return "UPDATE flows_run_source SET revision = revision + 1 WHERE singleton = 1; " ++
        "INSERT INTO flows_run_changes (run_id, revision, deleted) SELECT " ++ row ++ ".run_id, revision, " ++ deleted ++
        " FROM flows_run_source WHERE singleton = 1 " ++
        "ON CONFLICT (run_id) DO UPDATE SET revision = excluded.revision, deleted = excluded.deleted;";
}

fn waitingRequest(tx: *db.Transaction) Error!void {
    try execute(tx, select(
        tx,
        "ALTER TABLE flows_runs ADD COLUMN " ++ json(.sqlite, "waiting_request", .nullable),
        "ALTER TABLE flows_runs ADD COLUMN " ++ json(.postgres, "waiting_request", .nullable),
    ));
}

fn runProgress(tx: *db.Transaction) Error!void {
    try execute(tx, select(
        tx,
        "ALTER TABLE flows_runs ADD COLUMN progress_at_ms INTEGER",
        "ALTER TABLE flows_runs ADD COLUMN progress_at_ms NUMERIC",
    ));
    try dialect.trigger(tx, .{
        .name = "flows_journal_run_progress",
        .table = "flows_journal_events",
        .timing = .after,
        .event = .insert,
        .action = .{ .body = TrustedSql.byDialect(
            progressBody("CAST(unixepoch('subsec') * 1000 AS INTEGER)"),
            progressBody("CAST(floor(extract(epoch FROM statement_timestamp()) * 1000) AS BIGINT)"),
        ) },
    });
}

fn progressBody(comptime now: []const u8) []const u8 {
    return "UPDATE flows_runs SET progress_at_ms = " ++ now ++ " WHERE run_id = NEW.run_id " ++
        "AND (progress_at_ms IS NULL OR progress_at_ms <= " ++ now ++ " - 2000);";
}

fn deferRevisions(tx: *db.Transaction) Error!void {
    var definitions: [revision_triggers.len]dialect.DeferredInstall = undefined;
    for (&definitions, revision_triggers, revision_operations) |*item, target, operation| {
        item.* = .{ .trigger = target, .operation = operation };
    }
    try dialect.deferExistingTriggers(tx, &definitions);
}

const Nullability = enum { required, nullable };

fn boundedInteger(comptime backend: db.Dialect, comptime column: []const u8, comptime nullable: Nullability, comptime minimum: []const u8) []const u8 {
    const predicate = interval(backend, column, minimum);
    return column ++ " " ++ integer(backend) ++ switch (nullable) {
        .required => " NOT NULL CHECK (" ++ predicate ++ ")",
        .nullable => " CHECK (" ++ column ++ " IS NULL OR (" ++ predicate ++ "))",
    };
}

fn interval(comptime backend: db.Dialect, comptime column: []const u8, comptime minimum: []const u8) []const u8 {
    return isInteger(backend, column) ++ " AND " ++ column ++ " >= " ++ minimum ++ " AND " ++ column ++ " <= " ++ maximum_integer;
}

fn integer(comptime backend: db.Dialect) []const u8 {
    return if (backend == .postgres) "NUMERIC" else "INTEGER";
}

fn isInteger(comptime backend: db.Dialect, comptime column: []const u8) []const u8 {
    return if (backend == .postgres) "trunc(" ++ column ++ ") = " ++ column else "typeof(" ++ column ++ ") = 'integer'";
}

fn json(comptime backend: db.Dialect, comptime column: []const u8, comptime nullable: Nullability) []const u8 {
    const predicate = if (backend == .postgres) column ++ " IS JSON" else "json_valid(" ++ column ++ ")";
    return column ++ switch (nullable) {
        .required => " TEXT NOT NULL CHECK (" ++ predicate ++ ")",
        .nullable => " TEXT CHECK (" ++ column ++ " IS NULL OR " ++ predicate ++ ")",
    };
}

fn select(tx: *db.Transaction, comptime sqlite: []const u8, comptime postgres: []const u8) []const u8 {
    return if (tx.writer.client.dialect == .postgres) postgres else sqlite;
}

fn execute(tx: *db.Transaction, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}
