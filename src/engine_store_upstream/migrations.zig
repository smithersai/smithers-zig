//! Pinned EngineStore migrations and their native composition.
const std = @import("std");
const db = @import("../database.zig");
const loader = @import("../migrations.zig");
const dialect = @import("../database_dialect.zig");
const run_sql = @import("../run_store_upstream_sql.zig");
const journal_sql = @import("../journal_upstream_sql.zig");
const schema = @import("schema.zig");
const backfill = @import("deferred_clock_backfill.zig");

const Tx = db.Transaction;
const Error = db.DatabaseError;
const max_safe = "9007199254740991";

pub const testing = @import("migration_conformance.zig");

pub const set: loader.MigrationSet = .{
    .namespace = "engine-store",
    .id_offset = 3 * loader.id_block,
    .migrations = &.{
        entry("0001_initial", initial),
        entry("0002_selection_store", selectionStore),
        entry("0003_plan_inputs", planInputs),
        entry("0004_plan_environment", planEnvironment),
        entry("0005_plan_merges", planMerges),
        entry("0006_execution_listing", schema.executionListing),
        entry("0007_run_parent_sequence", schema.runParentSequence),
        entry("0008_deferred_consumption", deferredConsumption),
        entry("0009_deferred_clock_facts", backfill.run),
        entry("0010_pending_cancellation", pendingCancellation),
        entry("0011_parked_run_page", parkedRunPage),
    },
};

pub const Options = struct {
    journal: loader.MigrationSet = journal_sql.set,
    run_store: loader.MigrationSet = run_sql.set,
    /// Independently supplied migration blocks share the same ledger and transaction.
    additional_sets: []const loader.MigrationSet = &.{},
};

pub fn run(allocator: std.mem.Allocator, writer: *db.DurableWriter, options: Options) loader.MigrationError!loader.Applied {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const sets = try scratch.alloc(loader.MigrationSet, 3 + options.additional_sets.len);
    sets[0..3].* = .{ options.journal, options.run_store, set };
    @memcpy(sets[3..], options.additional_sets);
    for (sets) |*block| {
        const migrations = try scratch.dupe(loader.Migration, block.migrations);
        const originals = try scratch.alloc(db.Body, migrations.len);
        for (migrations, originals) |*migration, *body| {
            body.* = migration.body;
            migration.body = .{ .context = body, .run = withImmediateRevisions };
        }
        block.migrations = migrations;
    }
    return loader.run(allocator, writer, sets);
}

fn withImmediateRevisions(context: ?*anyopaque, tx: *Tx) Error!void {
    const body: *const db.Body = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (tx.writer.client.dialect == .sqlite) return body.run(body.context, tx);
    try dialect.setTriggerMode(tx, &run_sql.revision_triggers, .immediate);
    try body.run(body.context, tx);
    try dialect.setTriggerMode(tx, &run_sql.revision_triggers, .deferred);
}

fn entry(comptime key: []const u8, comptime body: fn (*Tx) Error!void) loader.Migration {
    const Run = struct {
        fn apply(_: ?*anyopaque, tx: *Tx) Error!void {
            return body(tx);
        }
    };
    return .{ .key = key, .body = .{ .context = null, .run = Run.apply } };
}

fn initial(tx: *Tx) Error!void {
    const backend = tx.writer.client.dialect;
    try execute(tx, choose(backend, deferredTable(.sqlite), deferredTable(.postgres)));
    try execute(tx, choose(backend, clocksTable(.sqlite), clocksTable(.postgres)));
    try execute(tx, "CREATE INDEX flows_clock_deadlines_pending_idx ON flows_clock_deadlines (completed_at_ms,due_at_ms)");
}

fn deferredTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_deferred_completions (" ++ nonempty("flow_name") ++ ", " ++ nonempty("execution_id") ++
        ", " ++ nonempty("deferred_name") ++ ", " ++ json(backend, "exit_json", false) ++ ", " ++ json(backend, "metadata_json", true) ++
        ", " ++ timestamp(backend, "completed_at_ms", false) ++
        ", PRIMARY KEY (flow_name,execution_id,deferred_name), FOREIGN KEY (execution_id) REFERENCES flows_runs (run_id))";
}

fn clocksTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_clock_deadlines (" ++ nonempty("flow_name") ++ ", " ++ nonempty("execution_id") ++
        ", " ++ nonempty("clock_name") ++ ", " ++ nonempty("deferred_name") ++ ", " ++ timestamp(backend, "due_at_ms", false) ++
        ", " ++ timestamp(backend, "completed_at_ms", true) ++
        ", PRIMARY KEY (flow_name,execution_id,clock_name), FOREIGN KEY (execution_id) REFERENCES flows_runs (run_id))";
}

fn selectionStore(tx: *Tx) Error!void {
    try execute(tx, choose(tx.writer.client.dialect, selectionTable(.sqlite), selectionTable(.postgres)));
}

fn selectionTable(comptime backend: db.Dialect) []const u8 {
    const real = if (backend == .postgres) "TRUE" else "(typeof(confidence)='real' OR typeof(confidence)='integer')";
    return "CREATE TABLE flows_selection_suspected_edges (" ++ nonempty("scope") ++ ", " ++ nonempty("affects") ++
        ", confidence DOUBLE PRECISION NOT NULL CHECK (" ++ real ++ " AND confidence>=0 AND confidence<=1), " ++
        timestamp(backend, "valid_from_ms", false) ++ ", " ++ json(backend, "evidence_json", false) ++ ", PRIMARY KEY (scope,affects))";
}

fn planInputs(tx: *Tx) Error!void {
    const backend = tx.writer.client.dialect;
    try execute(tx, "CREATE TABLE flows_plan_input_legacy_runs (run_id TEXT PRIMARY KEY NOT NULL REFERENCES flows_runs(run_id) ON DELETE CASCADE)");
    try execute(tx, "INSERT INTO flows_plan_input_legacy_runs (run_id) SELECT DISTINCT run_id FROM flows_attempts");
    try reject(tx, "flows_plan_input_legacy_runs_no_update", "flows_plan_input_legacy_runs", .update, null, "legacy plan input uncertainty is immutable");
    const head_prefix = comptime "CREATE TABLE flows_plan_input_heads (" ++ run_reference ++ ", " ++ nonempty("plan_id") ++ ", " ++ nonempty("base_digest") ++ ", ";
    const head_suffix = ", PRIMARY KEY (run_id,plan_id))";
    try execute(tx, choose(backend, head_prefix ++ timestamp(.sqlite, "generation", false) ++ head_suffix, head_prefix ++ timestamp(.postgres, "generation", false) ++ head_suffix));
    try execute(tx, "CREATE UNIQUE INDEX flows_plan_input_heads_run_idx ON flows_plan_input_heads (run_id)");
    try execute(tx, choose(backend, generationTable(.sqlite), generationTable(.postgres)));
    try reject(tx, "flows_plan_input_generations_no_update", "flows_plan_input_generations", .update, null, "plan input generations are immutable");
    try reject(tx, "flows_plan_input_heads_forward_only", "flows_plan_input_heads", .update, "NEW.run_id<>OLD.run_id OR NEW.plan_id<>OLD.plan_id OR NEW.base_digest<>OLD.base_digest OR NEW.generation<>OLD.generation+1", "plan input heads only advance one generation");
    inline for (.{ "flows_plan_input_legacy_runs", "flows_plan_input_heads", "flows_plan_input_generations" }) |name| {
        try reject(tx, name ++ "_no_delete", name, .delete, owning_run, "plan inputs belong to their run");
    }
}

fn generationTable(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_plan_input_generations (" ++ run_reference ++ ", " ++ nonempty("plan_id") ++ ", " ++
        timestamp(backend, "generation", false) ++ ", " ++ json(backend, "snapshot_json", false) ++ ", " ++ checksum ++
        ", PRIMARY KEY (run_id,plan_id,generation))";
}

fn planEnvironment(tx: *Tx) Error!void {
    try execute(tx, "ALTER TABLE flows_plan_input_heads ADD COLUMN environment_digest TEXT CHECK (environment_digest IS NULL OR length(environment_digest)>0)");
    try reject(tx, "flows_plan_input_heads_environment_required", "flows_plan_input_heads", .insert, "NEW.environment_digest IS NULL", "new plan input heads require an environment identity");
    try reject(tx, "flows_plan_input_heads_environment_immutable", "flows_plan_input_heads", .update, "NEW.environment_digest IS DISTINCT FROM OLD.environment_digest", "plan input environment identity is immutable");
}

fn planMerges(tx: *Tx) Error!void {
    const backend = tx.writer.client.dialect;
    const alter = "ALTER TABLE flows_plan_input_heads ADD COLUMN merge_state_version ";
    const version = " CHECK (merge_state_version IS NULL OR merge_state_version=1)";
    try execute(tx, choose(backend, alter ++ "INTEGER" ++ version, alter ++ "NUMERIC" ++ version));
    try reject(tx, "flows_plan_input_heads_merge_version_immutable", "flows_plan_input_heads", .update, "NEW.merge_state_version IS DISTINCT FROM OLD.merge_state_version", "plan merge state version is immutable");
    try execute(tx, choose(backend, mergeIntents(.sqlite), mergeIntents(.postgres)));
    try execute(tx, choose(backend, mergeCompletions(.sqlite), mergeCompletions(.postgres)));
    inline for (.{ "flows_plan_merge_intents", "flows_plan_merge_completions" }) |name| {
        try reject(tx, name ++ "_no_update", name, .update, null, "plan merge decisions are immutable");
        try reject(tx, name ++ "_no_delete", name, .delete, owning_run, "plan merge decisions belong to their run");
    }
}

fn deferredConsumption(tx: *Tx) Error!void {
    const prefix = "ALTER TABLE flows_deferred_completions ADD COLUMN ";
    try execute(tx, choose(tx.writer.client.dialect, prefix ++ timestamp(.sqlite, "consumed_at_ms", true), prefix ++ timestamp(.postgres, "consumed_at_ms", true)));
    try execute(tx, "CREATE INDEX flows_deferred_completions_unconsumed_idx ON flows_deferred_completions (flow_name,execution_id,deferred_name) WHERE consumed_at_ms IS NULL");
}

fn pendingCancellation(tx: *Tx) Error!void {
    try execute(tx, "CREATE INDEX flows_runs_pending_cancel_idx ON flows_runs (created_at_ms,run_id) WHERE status='pending' AND cancel_requested_at_ms IS NOT NULL");
}

fn parkedRunPage(tx: *Tx) Error!void {
    try execute(tx, "CREATE INDEX flows_runs_parked_page_idx ON flows_runs (run_id) WHERE waiting_reason IS NOT NULL");
}

const owning_run = "EXISTS (SELECT 1 FROM flows_runs WHERE run_id=OLD.run_id)";
const run_reference = "run_id TEXT NOT NULL REFERENCES flows_runs(run_id) ON DELETE CASCADE";
const checksum = "checksum TEXT NOT NULL CHECK (length(checksum)=64)";

fn mergeIntents(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_plan_merge_intents (" ++ run_reference ++ ", " ++ nonempty("stopped_node_id") ++ ", " ++
        json(backend, "intent_json", false) ++ ", " ++ checksum ++ ", PRIMARY KEY (run_id,stopped_node_id))";
}

fn mergeCompletions(comptime backend: db.Dialect) []const u8 {
    return "CREATE TABLE flows_plan_merge_completions (" ++ run_reference ++ ", " ++ nonempty("stopped_node_id") ++ ", " ++
        "generation " ++ integer(backend) ++ " NOT NULL CHECK (" ++ isInteger(backend, "generation") ++ " AND generation>0), " ++
        nonempty("merge_node_id") ++ ", " ++ json(backend, "completion_json", false) ++ ", " ++ checksum ++
        ", PRIMARY KEY (run_id,stopped_node_id), UNIQUE (run_id,generation), UNIQUE (run_id,merge_node_id)," ++
        " FOREIGN KEY (run_id,stopped_node_id) REFERENCES flows_plan_merge_intents(run_id,stopped_node_id) ON DELETE CASCADE)";
}

fn nonempty(comptime column: []const u8) []const u8 {
    return column ++ " TEXT NOT NULL CHECK (length(" ++ column ++ ")>0)";
}

fn integer(comptime backend: db.Dialect) []const u8 {
    return if (backend == .postgres) "NUMERIC" else "INTEGER";
}

fn isInteger(comptime backend: db.Dialect, comptime column: []const u8) []const u8 {
    return if (backend == .postgres) "trunc(" ++ column ++ ")=" ++ column else "typeof(" ++ column ++ ")='integer'";
}

fn timestamp(comptime backend: db.Dialect, comptime column: []const u8, comptime nullable: bool) []const u8 {
    const range = isInteger(backend, column) ++ " AND " ++ column ++ ">=0 AND " ++ column ++ "<=" ++ max_safe;
    return column ++ " " ++ integer(backend) ++ if (nullable)
        " CHECK (" ++ column ++ " IS NULL OR (" ++ range ++ "))"
    else
        " NOT NULL CHECK (" ++ range ++ ")";
}

fn json(comptime backend: db.Dialect, comptime column: []const u8, comptime nullable: bool) []const u8 {
    const valid = if (backend == .postgres) column ++ " IS JSON" else "json_valid(" ++ column ++ ")";
    return column ++ if (nullable)
        " TEXT CHECK (" ++ column ++ " IS NULL OR " ++ valid ++ ")"
    else
        " TEXT NOT NULL CHECK (" ++ valid ++ ")";
}

fn reject(tx: *Tx, name: []const u8, table: []const u8, event: dialect.Event, comptime condition: ?[]const u8, reason: []const u8) Error!void {
    try dialect.trigger(tx, .{
        .name = name,
        .table = table,
        .timing = .before,
        .event = event,
        .condition = if (condition) |sql| .both(sql) else null,
        .action = .{ .reject = reason },
    });
}

fn choose(backend: db.Dialect, comptime sqlite: []const u8, comptime postgres: []const u8) []const u8 {
    return if (backend == .postgres) postgres else sqlite;
}

fn execute(tx: *Tx, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}
