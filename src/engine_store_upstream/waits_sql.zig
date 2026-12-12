//! Dialect SQL for EngineStore's deferred and clock rows.
const db = @import("../database.zig");

const deferred_table = "flows_deferred_completions";
const clock_table = "flows_clock_deadlines";
const clock_columns = "flow_name,execution_id,clock_name,deferred_name,due_at_ms,completed_at_ms";
const clock_order = " ORDER BY due_at_ms,execution_id,clock_name,flow_name";
const ready_order = " ORDER BY execution_id,deferred_name,flow_name";
const live = " AND EXISTS (SELECT 1 FROM flows_runs r WHERE r.run_id=";
const not_terminal = ".execution_id AND r.status NOT IN ('completed','failed','cancelled'))";

pub const Queries = struct {
    run_exists: []const u8,
    deferred: []const u8,
    insert_deferred: []const u8,
    consume: []const u8,
    clock: []const u8,
    schedule: []const u8,
    complete_clock: []const u8,
    complete_run_clocks: []const u8,
    due: []const u8,
    pending: [4][]const u8,
    ready: [4][]const u8,
    has_due: []const u8,

    pub fn get(dialect: db.Dialect) Queries {
        return if (dialect == .postgres) postgres else sqlite;
    }
};

const sqlite = build("?");
const postgres = build("$");

fn build(comptime p: []const u8) Queries {
    const clocks = "SELECT " ++ clock_columns ++ " FROM " ++ clock_table ++ " WHERE ";
    const pending = clocks ++ "completed_at_ms IS NULL" ++ live ++ clock_table ++ not_terminal;
    const ready = "SELECT flow_name,execution_id,deferred_name FROM " ++ deferred_table ++ " WHERE consumed_at_ms IS NULL" ++ live ++ deferred_table ++ not_terminal;
    const address = "flow_name=" ++ p ++ "1 AND execution_id=" ++ p ++ "2 AND ";
    const where_deferred = " WHERE " ++ address ++ "deferred_name=" ++ p ++ "3";
    const where_clock = address ++ "clock_name=" ++ p ++ "3";
    const de = "UPDATE " ++ deferred_table ++ " SET consumed_at_ms=" ++ p ++ "4" ++ where_deferred ++ " AND consumed_at_ms IS NULL RETURNING 1";
    const exit_bytes = if (p[0] == '$') "octet_length(exit_json)" else "length(CAST(exit_json AS BLOB))";
    const meta_bytes = if (p[0] == '$') "octet_length(metadata_json)" else "length(CAST(metadata_json AS BLOB))";
    return .{
        .run_exists = "SELECT 1 FROM flows_runs WHERE run_id=" ++ p ++ "1",
        .deferred = "SELECT flow_name,execution_id,deferred_name,CASE WHEN " ++ exit_bytes ++ "<=" ++ p ++ "4 THEN exit_json END," ++
            "CASE WHEN " ++ meta_bytes ++ ">" ++ p ++ "4 THEN '!' ELSE metadata_json END,completed_at_ms,consumed_at_ms FROM " ++ deferred_table ++ where_deferred,
        .insert_deferred = "INSERT INTO " ++ deferred_table ++ " (flow_name,execution_id,deferred_name,exit_json,metadata_json,completed_at_ms)" ++
            " VALUES (" ++ p ++ "1," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4," ++ p ++ "5," ++ p ++ "6)" ++
            " ON CONFLICT(flow_name,execution_id,deferred_name) DO NOTHING RETURNING 1",
        .consume = de,
        .clock = clocks ++ where_clock,
        .schedule = "INSERT INTO " ++ clock_table ++ " (" ++ clock_columns ++ ") SELECT " ++
            p ++ "1," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4," ++ p ++ "5," ++ p ++ "6" ++
            " WHERE EXISTS (SELECT 1 FROM flows_runs WHERE run_id=" ++ p ++ "2 AND status='running'" ++
            " AND owner_host_id=" ++ p ++ "7 AND owner_pid=" ++ p ++ "8 AND owner_nonce=" ++ p ++ "9)" ++
            " ON CONFLICT(flow_name,execution_id,clock_name) DO NOTHING RETURNING 1",
        .complete_clock = "UPDATE " ++ clock_table ++ " SET completed_at_ms=" ++ p ++ "4 WHERE " ++ where_clock ++ " AND completed_at_ms IS NULL RETURNING 1",
        .complete_run_clocks = "UPDATE " ++ clock_table ++ " SET completed_at_ms=" ++ p ++ "2 WHERE execution_id=" ++ p ++ "1" ++
            " AND completed_at_ms IS NULL RETURNING " ++ clock_columns,
        .due = clocks ++ "completed_at_ms IS NULL AND due_at_ms<=" ++ p ++ "1" ++ clock_order ++ " LIMIT " ++ p ++ "2",
        .pending = scopes(p, pending, clock_order),
        .ready = scopes(p, ready, ready_order),
        .has_due = "SELECT 1 FROM " ++ deferred_table ++ " WHERE execution_id=" ++ p ++ "1 AND consumed_at_ms IS NULL" ++
            " UNION ALL SELECT 1 FROM " ++ clock_table ++ " WHERE execution_id=" ++ p ++ "1 AND completed_at_ms IS NULL AND due_at_ms<=" ++ p ++ "2 LIMIT 1",
    };
}

fn scopes(comptime p: []const u8, comptime prefix: []const u8, comptime order: []const u8) [4][]const u8 {
    return .{
        prefix ++ order ++ " LIMIT " ++ p ++ "1",
        prefix ++ " AND flow_name=" ++ p ++ "1" ++ order ++ " LIMIT " ++ p ++ "2",
        prefix ++ " AND execution_id=" ++ p ++ "1" ++ order ++ " LIMIT " ++ p ++ "2",
        prefix ++ " AND flow_name=" ++ p ++ "1 AND execution_id=" ++ p ++ "2" ++ order ++ " LIMIT " ++ p ++ "3",
    };
}
