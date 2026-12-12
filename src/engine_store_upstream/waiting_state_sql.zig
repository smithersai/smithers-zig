//! Dialect statements for DurableEngineState's waiting columns and tree.
const db = @import("../database.zig");

pub const tree_max_depth: i64 = 64;

pub const Statements = struct {
    waiting: []const u8,
    lock_waiting: []const u8,
    park: []const u8,
    clear: []const u8,
    tree: []const u8,
};

pub fn statements(dialect: db.Dialect) Statements {
    return switch (dialect) {
        .sqlite => sqlite,
        .postgres => postgres,
    };
}

const columns = "run_id, waiting_reason, waiting_wake_at_ms, waiting_token, waiting_request";
const read = "SELECT " ++ columns ++ " FROM flows_runs WHERE run_id=";
const written = " RETURNING " ++ columns;
const cleared = "UPDATE flows_runs SET waiting_reason=NULL, waiting_wake_at_ms=NULL, waiting_token=NULL, waiting_request=NULL WHERE run_id=";

const sqlite: Statements = .{
    .waiting = read ++ "?1 AND waiting_reason IS NOT NULL",
    .lock_waiting = read ++ "?1",
    .park = "UPDATE flows_runs SET waiting_reason=?1, waiting_wake_at_ms=?2, waiting_token=?3, waiting_request=?4 " ++
        "WHERE run_id=?5 AND owner_host_id=?6 AND owner_pid=?7 AND owner_nonce=?8" ++ written,
    .clear = cleared ++ "?1 AND waiting_reason IS NOT NULL",
    .tree = waitingTree("?1", "?2", "?3", "json_extract(child.state_json,'$.onParentExit')"),
};

const postgres: Statements = .{
    .waiting = read ++ "$1 AND waiting_reason IS NOT NULL",
    .lock_waiting = read ++ "$1 FOR UPDATE",
    .park = "UPDATE flows_runs SET waiting_reason=$1, waiting_wake_at_ms=$2, waiting_token=$3, waiting_request=$4 " ++
        "WHERE run_id=$5 AND owner_host_id=$6 AND owner_pid=$7 AND owner_nonce=$8" ++ written,
    .clear = cleared ++ "$1 AND waiting_reason IS NOT NULL",
    .tree = waitingTree("$1", "$2", "$3", "(child.state_json::jsonb #>> '{onParentExit}')"),
};

/// Keep both child lookups correlated with the current frontier so the
/// existing reverse spawn and trampoline indexes serve every expansion.
fn waitingTree(comptime id: []const u8, comptime depth: []const u8, comptime detached: []const u8, comptime policy: []const u8) []const u8 {
    return "WITH RECURSIVE tree(run_id,depth) AS (" ++
        "SELECT run_id,0 FROM flows_runs WHERE run_id=" ++ id ++ " UNION " ++
        "SELECT child.run_id,tree.depth+1 FROM tree JOIN flows_runs child ON child.run_id IN (" ++
        "SELECT child_id FROM flows_run_parents WHERE parent_id=tree.run_id UNION ALL " ++
        "SELECT run_id FROM flows_runs WHERE parent_run_id=tree.run_id) " ++
        "WHERE tree.depth<" ++ depth ++ " AND (" ++ detached ++ "=1 OR child.parent_run_id=tree.run_id " ++
        "OR COALESCE(" ++ policy ++ ",'cancel')<>'detach')), " ++
        "reachable(run_id,depth) AS (SELECT run_id,MIN(depth) FROM tree GROUP BY run_id) " ++
        "SELECT parked.run_id,parked.waiting_reason,parked.waiting_wake_at_ms,parked.waiting_token,parked.waiting_request " ++
        "FROM reachable JOIN flows_runs parked ON parked.run_id=reachable.run_id " ++
        "WHERE parked.waiting_reason IS NOT NULL AND parked.status NOT IN ('completed','failed','cancelled') " ++
        "ORDER BY reachable.depth,parked.created_at_ms,parked.run_id";
}
