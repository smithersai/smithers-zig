//! Bounded access to the pinned flows_attempts row and its first terminal result.
const std = @import("std");
const db = @import("../database.zig");
const model = @import("../run_store_upstream/model.zig");
const history = @import("action_history.zig");
const cause = @import("action_cause.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Value = db.Value;
pub const Error = db.DatabaseError || error{DecodeFailed};

pub const Row = struct {
    address: history.Address,
    state: []const u8,
    started: i64,
    finished: ?i64,
    heartbeat: ?i64,
    checkpoint: ?[]const u8,
    failure: ?[]const u8,
    success: ?[]const u8,
    meta: []const u8,
};

pub const pruned_prefix_scan_limit = 32;
pub const Survivors = struct { earliest_attempt: u53, earliest_started_at_ms: i64, latest: u53 };

pub fn survivors(writer: *db.DurableWriter, scope: ?*Tx, run: []const u8, digest: *const [64]u8) Error!?Survivors {
    const suffix =
        ") SELECT first.attempt,first.started_at_ms,MAX(held.attempt)" ++
        " FROM numbered first JOIN numbered held ON held.attempt-held.pos=first.attempt-1" ++
        " WHERE first.pos=1 AND first.attempt<=";
    const prefix =
        "WITH numbered AS (SELECT attempt,started_at_ms,ROW_NUMBER() OVER (ORDER BY attempt) AS pos" ++
        " FROM flows_attempts WHERE ";
    const sql = switch (writer.client.dialect) {
        .sqlite => prefix ++ "run_id=?1 AND step_key_digest=?2" ++
            " AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB) AND CAST(step_key_digest AS BLOB)=CAST(?2 AS BLOB)" ++
            suffix ++ "?3 GROUP BY first.attempt,first.started_at_ms",
        .postgres => "WITH numbered AS (SELECT attempt::bigint,started_at_ms::bigint,ROW_NUMBER() OVER (ORDER BY attempt) AS pos" ++
            " FROM flows_attempts WHERE run_id=$1 AND step_key_digest=$2" ++
            " AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8')" ++
            " AND pg_catalog.convert_to(step_key_digest,'UTF8')=pg_catalog.convert_to($2,'UTF8')" ++
            suffix ++ "$3 GROUP BY first.attempt,first.started_at_ms",
    };
    // Numbering a sorted unique range makes attempt minus position constant
    // through its first contiguous segment. A gap changes it permanently.
    var capture: SurvivorRow = .{};
    try writer.queryScoped(scope, sql, &.{
        .{ .text = run },
        .{ .text = digest },
        .{ .integer = pruned_prefix_scan_limit },
    }, .{ .context = &capture, .row = SurvivorRow.read });
    return capture.result;
}

const SurvivorRow = struct {
    result: ?Survivors = null,

    fn read(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
        const row: *SurvivorRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.result != null or columns.len != 3) return error.Schema;
        for (columns) |column| if (column.value != .integer) return error.Schema;
        const first = std.math.cast(u53, columns[0].value.integer) orelse return error.Schema;
        const started = columns[1].value.integer;
        const latest = std.math.cast(u53, columns[2].value.integer) orelse return error.Schema;
        if (first == 0 or first > pruned_prefix_scan_limit or latest < first or !model.validTime(started)) return error.Schema;
        row.result = .{ .earliest_attempt = first, .earliest_started_at_ms = started, .latest = latest };
    }
};

pub fn get(tx: *Tx, allocator: Allocator, address: history.Address, lock: bool) Error!?Row {
    const params = arguments(&address);
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => select_sqlite,
        .postgres => if (lock) select_postgres ++ " FOR UPDATE" else select_postgres,
    };
    var projection: Capture = .{ .allocator = allocator, .address = address };
    _ = try tx.execute(sql, &(params ++ [_]Value{ .{ .integer = cause.max_bytes }, .{ .integer = 16 * 1024 * 1024 } }), .{
        .context = &projection,
        .row = Capture.read,
    });
    if (projection.invalid) return error.DecodeFailed;
    if (projection.row) |*saved| saved.address.run = try allocator.dupe(u8, address.run);
    return projection.row;
}

pub fn insert(tx: *Tx, address: history.Address, at: i64, meta: []const u8) db.DatabaseError!bool {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,meta_json) VALUES(?1,?2,?3,'running',?4,?5)",
        .postgres => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,meta_json) VALUES($1,$2,$3,'running',$4,$5)",
    };
    return (try tx.execute(sql, &(arguments(&address) ++ [_]Value{ .{ .integer = at }, .{ .text = meta } }), null)) == 1;
}

pub fn patchMeta(tx: *Tx, address: history.Address, meta: []const u8) db.DatabaseError!bool {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "UPDATE flows_attempts SET meta_json=?4 WHERE run_id=?1 AND step_key_digest=?2 AND attempt=?3 AND state='running'",
        .postgres => "UPDATE flows_attempts SET meta_json=$4 WHERE run_id=$1 AND step_key_digest=$2 AND attempt=$3 AND state='running'",
    };
    return (try tx.execute(sql, &(arguments(&address) ++ [_]Value{.{ .text = meta }}), null)) == 1;
}

pub fn finish(tx: *Tx, address: history.Address, status: history.Final, at: i64, success: ?[]const u8, failure: ?[]const u8, meta: ?[]const u8) db.DatabaseError!bool {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "UPDATE flows_attempts SET state=?4,finished_at_ms=?5,outcome_json=COALESCE(?6,outcome_json)," ++
            "error_json=COALESCE(?7,error_json),meta_json=COALESCE(?8,meta_json) WHERE run_id=?1 AND step_key_digest=?2 AND attempt=?3 AND state='running'",
        .postgres => "UPDATE flows_attempts SET state=$4,finished_at_ms=$5,outcome_json=COALESCE($6,outcome_json)," ++
            "error_json=COALESCE($7,error_json),meta_json=COALESCE($8,meta_json) WHERE run_id=$1 AND step_key_digest=$2 AND attempt=$3 AND state='running'",
    };
    const values = arguments(&address) ++ [_]Value{ .{ .text = @tagName(status) }, .{ .integer = at }, optional(success), optional(failure), optional(meta) };
    return (try tx.execute(sql, &values, null)) == 1;
}

fn optional(value: ?[]const u8) Value {
    return if (value) |bytes| .{ .text = bytes } else .null;
}

fn arguments(address: *const history.Address) [3]Value {
    return .{ .{ .text = address.run }, .{ .text = &address.digest }, .{ .integer = address.number } };
}

const select_sqlite = "SELECT state,started_at_ms,finished_at_ms,heartbeat_at_ms," ++
    " CASE WHEN length(CAST(checkpoint_json AS BLOB))<=?5 THEN checkpoint_json END," ++
    " CASE WHEN length(CAST(error_json AS BLOB))<=?4 THEN error_json END," ++
    " CASE WHEN length(CAST(outcome_json AS BLOB))<=?4 THEN outcome_json END," ++
    " CASE WHEN length(CAST(meta_json AS BLOB))<=?4 THEN meta_json END," ++
    " CASE WHEN length(CAST(checkpoint_json AS BLOB))>?5 OR length(CAST(error_json AS BLOB))>?4 OR length(CAST(outcome_json AS BLOB))>?4 THEN 1 ELSE 0 END" ++
    " FROM flows_attempts WHERE run_id=?1 AND step_key_digest=?2 AND attempt=?3" ++
    " AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB) AND CAST(step_key_digest AS BLOB)=CAST(?2 AS BLOB)";
const select_postgres = "SELECT state,started_at_ms::bigint,finished_at_ms::bigint,heartbeat_at_ms::bigint," ++
    " CASE WHEN octet_length(checkpoint_json)<=$5 THEN checkpoint_json END," ++
    " CASE WHEN octet_length(error_json)<=$4 THEN error_json END," ++
    " CASE WHEN octet_length(outcome_json)<=$4 THEN outcome_json END," ++
    " CASE WHEN octet_length(meta_json)<=$4 THEN meta_json END," ++
    " CASE WHEN octet_length(checkpoint_json)>$5 OR octet_length(error_json)>$4 OR octet_length(outcome_json)>$4 THEN 1 ELSE 0 END" ++
    " FROM flows_attempts WHERE run_id=$1 AND step_key_digest=$2 AND attempt=$3" ++
    " AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8')" ++
    " AND pg_catalog.convert_to(step_key_digest,'UTF8')=pg_catalog.convert_to($2,'UTF8')";

const Capture = struct {
    allocator: Allocator,
    address: history.Address,
    row: ?Row = null,
    invalid: bool = false,

    fn read(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (columns.len != 9 or capture.row != null or capture.invalid or columns[8].value != .integer) return error.Schema;
        if (columns[8].value.integer != 0 or columns[7].value == .null) {
            capture.invalid = true;
            return;
        }
        capture.row = .{
            .address = capture.address,
            .state = try capture.text(columns[0].value) orelse return error.Schema,
            .started = try stamp(columns[1].value) orelse return error.Schema,
            .finished = try stamp(columns[2].value),
            .heartbeat = try stamp(columns[3].value),
            .checkpoint = try capture.text(columns[4].value),
            .failure = try capture.text(columns[5].value),
            .success = try capture.text(columns[6].value),
            .meta = try capture.text(columns[7].value) orelse return error.Schema,
        };
    }

    fn text(capture: *Capture, value: Value) db.DatabaseError!?[]const u8 {
        if (value == .null) return null;
        if (value != .text or value.text.len > cause.max_bytes) return error.Schema;
        return try capture.allocator.dupe(u8, value.text);
    }

    fn stamp(value: Value) db.DatabaseError!?i64 {
        if (value == .null) return null;
        if (value != .integer or !model.validTime(value.integer)) return error.Schema;
        return value.integer;
    }
};
