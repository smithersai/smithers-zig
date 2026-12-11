//! Installs generation-aware archive tables and upgrades old archive keys.
const db = @import("../database.zig");

fn createArchive(comptime dialect: db.Dialect) []const u8 {
    return "CREATE TABLE IF NOT EXISTS flows_time_travel_archive (" ++
        "run_id TEXT NOT NULL CHECK (length(run_id) > 0), " ++
        integerColumn(dialect, "generation", "0") ++ ", " ++ integerColumn(dialect, "seq", "0") ++ ", " ++
        "event_id TEXT NOT NULL CHECK (length(event_id) > 0), source_id TEXT NOT NULL CHECK (length(source_id) > 0), " ++
        integerColumn(dialect, "source_seq", "0") ++ ", " ++ integerColumn(dialect, "emitted_at_ms", "0") ++ ", " ++
        "event_type TEXT NOT NULL CHECK (length(event_type) > 0), " ++
        jsonColumn(dialect, "payload_json") ++ ", " ++ jsonColumn(dialect, "meta_json") ++ ", " ++
        integerColumn(dialect, "archived_at_ms", "0") ++ ", PRIMARY KEY (run_id, generation, seq))";
}

fn createGenerations(comptime dialect: db.Dialect) []const u8 {
    return "CREATE TABLE IF NOT EXISTS flows_journal_generations (" ++
        "run_id TEXT PRIMARY KEY NOT NULL CHECK (length(run_id) > 0), " ++
        integerColumn(dialect, "generation", "1") ++ ", " ++ integerColumn(dialect, "after_seq", "-1") ++ ")";
}

fn integerColumn(comptime dialect: db.Dialect, comptime name: []const u8, comptime minimum: []const u8) []const u8 {
    const whole = switch (dialect) {
        .sqlite => " INTEGER NOT NULL CHECK (typeof(" ++ name ++ ") = 'integer' AND ",
        .postgres => " BIGINT NOT NULL CHECK (",
    };
    return name ++ whole ++ name ++ " BETWEEN " ++ minimum ++ " AND 9007199254740991)";
}

fn jsonColumn(comptime dialect: db.Dialect, comptime name: []const u8) []const u8 {
    return name ++ " TEXT NOT NULL CHECK (" ++ (switch (dialect) {
        .sqlite => "json_valid(" ++ name ++ ")",
        .postgres => name ++ " IS JSON",
    }) ++ ")";
}

pub fn initialize(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const dialect = tx.writer.client.dialect;
    const generations = switch (dialect) {
        .sqlite => comptime createGenerations(.sqlite),
        .postgres => comptime createGenerations(.postgres),
    };
    const archive = switch (dialect) {
        .sqlite => comptime createArchive(.sqlite),
        .postgres => comptime createArchive(.postgres),
    };
    _ = try tx.execute(generations, &.{}, null);
    _ = try tx.execute(archive, &.{}, null);
    var has_generation = false;
    _ = try tx.execute(switch (dialect) {
        .sqlite => "SELECT 1 FROM pragma_table_info('flows_time_travel_archive') WHERE name = 'generation'",
        .postgres => "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() " ++
            "AND table_name = 'flows_time_travel_archive' AND column_name = 'generation'",
    }, &.{}, .{ .context = &has_generation, .row = setFlag });
    if (has_generation) return;

    _ = try tx.execute("ALTER TABLE flows_time_travel_archive RENAME TO flows_time_travel_archive_legacy", &.{}, null);
    _ = try tx.execute(archive, &.{}, null);
    _ = try tx.execute("INSERT INTO flows_time_travel_archive (run_id, generation, seq, event_id, source_id, source_seq, " ++
        "emitted_at_ms, event_type, payload_json, meta_json, archived_at_ms) SELECT run_id, 0, seq, event_id, source_id, source_seq, " ++
        "emitted_at_ms, event_type, payload_json, meta_json, archived_at_ms FROM flows_time_travel_archive_legacy", &.{}, null);
    _ = try tx.execute("INSERT INTO flows_journal_generations (run_id, generation, after_seq) SELECT DISTINCT legacy.run_id, 1, " ++
        "COALESCE((SELECT MAX(seq) FROM flows_journal_events WHERE run_id = legacy.run_id), -1) " ++
        "FROM flows_time_travel_archive_legacy AS legacy WHERE true ON CONFLICT (run_id) DO NOTHING", &.{}, null);
    _ = try tx.execute("DROP TABLE flows_time_travel_archive_legacy", &.{}, null);
}

pub fn setFlag(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const flag: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.InvalidStatement;
    flag.* = true;
}
