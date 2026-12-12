//! Pinned scorer schema and its separate Effect Migrator ledger.
const db = @import("../database.zig");
const shared = @import("../migrations.zig");

const Tx = db.Transaction;
const Error = db.DatabaseError;

const Version = enum(u8) {
    scores = 1,
    score_jobs,
    score_failure_codes,
    require_failure_codes,
    restart_score_ids,
};

const names = [_][]const u8{ "scores", "score_jobs", "score_failure_codes", "require_failure_codes", "restart_score_ids" };
const lookup = "CREATE INDEX flows_scores_lookup_idx ON flows_scores (target_step_key, scorer_key, at_ms)";

pub fn run(writer: *db.DurableWriter) shared.MigrationError!void {
    var applied = try shared.runWithSetup(writer.allocator, writer, &.{}, .{ .context = null, .run = migrate });
    defer applied.deinit();
}

fn migrate(_: ?*anyopaque, tx: *Tx) Error!void {
    try through(tx, .restart_score_ids);
}

pub fn through(tx: *Tx, through_version: Version) Error!void {
    const dialect = tx.writer.client.dialect;
    const sqlite = "CREATE TABLE IF NOT EXISTS flows_scorers_migrations (migration_id INTEGER PRIMARY KEY NOT NULL, " ++
        "created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, name VARCHAR(255) NOT NULL)";
    const postgres = "CREATE TABLE IF NOT EXISTS flows_scorers_migrations (migration_id INTEGER PRIMARY KEY, " ++
        "created_at TIMESTAMPTZ NOT NULL DEFAULT now(), name TEXT NOT NULL)";
    try execute(tx, if (dialect == .sqlite) sqlite else postgres);
    if (dialect == .postgres) try execute(tx, "LOCK TABLE flows_scorers_migrations IN ACCESS EXCLUSIVE MODE");

    var head: Head = .{};
    _ = try tx.execute("SELECT COALESCE(max(migration_id), 0) FROM flows_scorers_migrations", &.{}, .{
        .context = &head,
        .row = Head.read,
    });
    if (head.id >= @backingInt(through_version)) return;
    for (names[head.id..@backingInt(through_version)], head.id + 1..) |name, id| {
        try apply(tx, @fromBackingInt(@intCast(id)));
        const insert = db.bindSql("INSERT INTO flows_scorers_migrations (migration_id, name) VALUES (?1, ?2)", dialect);
        if (try tx.execute(insert, &.{ .{ .integer = @intCast(id) }, .{ .text = name } }, null) != 1) return error.Schema;
    }
}

const Head = struct {
    id: usize = 0,

    fn read(context: ?*anyopaque, fields: []const db.Field) Error!void {
        const head: *Head = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or fields[0].value != .integer or fields[0].value.integer < 0) return error.Schema;
        head.id = @intCast(fields[0].value.integer);
    }
};

fn apply(tx: *Tx, version: Version) Error!void {
    const postgres = tx.writer.client.dialect == .postgres;
    switch (version) {
        .scores => {
            try execute(tx, if (postgres) createScores(.postgres, .scores) else createScores(.sqlite, .scores));
            try execute(tx, lookup);
        },
        .score_jobs => try execute(tx, if (postgres)
            "CREATE TABLE flows_score_jobs (identity TEXT PRIMARY KEY, created_at_ms NUMERIC NOT NULL)"
        else
            "CREATE TABLE flows_score_jobs (identity TEXT PRIMARY KEY, created_at_ms INTEGER NOT NULL)"),
        .score_failure_codes => {
            try execute(tx, if (postgres) createScores(.postgres, .score_failure_codes) else createScores(.sqlite, .score_failure_codes));
            const repair =
                \\INSERT INTO flows_scores_rebuilt (
                \\  id, kind, target_step_key, scorer_key, value, reason, failure_code, metadata_json, at_ms
                \\)
                \\SELECT id, kind,
                \\  CASE WHEN length(target_step_key) = 0 THEN 'Stored target step key predates the non-empty-key requirement' ELSE target_step_key END,
                \\  CASE WHEN length(scorer_key) = 0 THEN 'Stored scorer key predates the non-empty-key requirement' ELSE scorer_key END,
                \\  value,
                \\  CASE WHEN kind = 'inconclusive' AND (reason IS NULL OR length(reason) = 0)
                \\    THEN 'Stored inconclusive observation predates the recorded-reason requirement' ELSE reason END,
                \\  NULL, metadata_json,
            ;
            const time = "(0, cast(at_ms AS BIGINT)) FROM flows_scores";
            try execute(tx, if (postgres) repair ++ " GREATEST" ++ time else repair ++ " MAX" ++ time);
            try replace(tx, "ALTER TABLE flows_scores_rebuilt RENAME TO flows_scores");
        },
        .require_failure_codes => {
            try execute(tx, if (postgres) createScores(.postgres, .require_failure_codes) else createScores(.sqlite, .require_failure_codes));
            try execute(tx,
                \\INSERT INTO flows_scores_classified (
                \\  id, kind, target_step_key, scorer_key, value, reason, failure_code, metadata_json, at_ms
                \\)
                \\SELECT id, kind, target_step_key, scorer_key, value, reason,
                \\  CASE WHEN kind = 'inconclusive' THEN COALESCE(failure_code, 'inconclusive') ELSE NULL END,
                \\  metadata_json, at_ms FROM flows_scores
            );
            try replace(tx, "ALTER TABLE flows_scores_classified RENAME TO flows_scores");
        },
        .restart_score_ids => if (postgres) try execute(tx,
            \\SELECT setval(pg_get_serial_sequence('flows_scores', 'id'),
            \\  COALESCE((SELECT max(id) FROM flows_scores), 0) + 1, false)
        ),
    }
}

fn createScores(comptime dialect: db.Dialect, comptime version: Version) []const u8 {
    const pg = dialect == .postgres;
    const table = switch (version) {
        .scores => "flows_scores",
        .score_failure_codes => "flows_scores_rebuilt",
        .require_failure_codes => "flows_scores_classified",
        else => @compileError("This migration does not create the score table"),
    };
    const identity = if (pg) "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY" else "INTEGER PRIMARY KEY AUTOINCREMENT";
    const codes = "failure_code TEXT CHECK (failure_code IS NULL OR failure_code IN (" ++
        "'invalid_declaration','invalid_score','invalid_sampling','invalid_observation'," ++
        "'invalid_request','inconclusive','constraint','store')), ";
    const json = if (pg) "metadata_json IS JSON" else "json_valid(metadata_json)";
    const at = if (pg) "NUMERIC NOT NULL" else "INTEGER NOT NULL";
    const integral = if (pg) "trunc(at_ms) = at_ms" else "typeof(at_ms) = 'integer'";
    const old_check = "CHECK ((kind = 'score' AND value IS NOT NULL AND value >= 0 AND value <= 1) " ++
        "OR (kind = 'inconclusive' AND value IS NULL))";
    const require_code = if (version == .require_failure_codes) " AND failure_code IS NOT NULL" else "";
    const new_check = "CHECK (length(target_step_key) > 0 AND length(scorer_key) > 0 AND (" ++
        "(kind = 'score' AND value IS NOT NULL AND value >= 0 AND value <= 1 AND failure_code IS NULL) OR " ++
        "(kind = 'inconclusive' AND value IS NULL AND reason IS NOT NULL AND length(reason) > 0" ++ require_code ++ ")))";
    return "CREATE TABLE " ++ table ++ " (id " ++ identity ++ ", " ++
        "kind TEXT NOT NULL CHECK (kind IN ('score', 'inconclusive')), target_step_key TEXT NOT NULL, " ++
        "scorer_key TEXT NOT NULL, value DOUBLE PRECISION, reason TEXT, " ++
        (if (version == .scores) "" else codes) ++ "metadata_json TEXT CHECK (metadata_json IS NULL OR " ++ json ++ "), " ++
        "at_ms " ++ at ++ (if (version == .scores) ", " ++ old_check else " CHECK (at_ms >= 0 AND " ++ integral ++ "), " ++ new_check) ++ ")";
}

fn replace(tx: *Tx, rename: []const u8) Error!void {
    try execute(tx, "DROP TABLE flows_scores");
    try execute(tx, rename);
    try execute(tx, lookup);
}

fn execute(tx: *Tx, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}
