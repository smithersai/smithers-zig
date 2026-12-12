//! Verifies a running flow and its owner under the transaction's run lock.
const std = @import("std");
const db = @import("database.zig");
const runs = @import("run_store_upstream.zig");

pub const Scope = struct {
    execution: []const u8,
    flow: []const u8,
    owner: runs.OwnerId,

    pub fn matches(scope: Scope, tx: *db.Transaction) db.DatabaseError!bool {
        if (scope.owner.pid == 0 or scope.owner.pid > std.math.maxInt(i64)) return false;
        const lock = switch (tx.writer.client.dialect) {
            .sqlite => owner_sqlite,
            .postgres => owner_postgres,
        };
        var matched = false;
        _ = try tx.execute(lock, &.{
            .{ .text = scope.execution },
            .{ .text = scope.flow },
            .{ .text = scope.owner.host_id },
            .{ .integer = @intCast(scope.owner.pid) },
            .{ .text = scope.owner.nonce },
        }, .{ .context = &matched, .row = matchedRow });
        return matched;
    }
};

pub fn validAddressPart(part: []const u8, limit: usize) bool {
    return part.len != 0 and part.len <= limit and std.mem.indexOfScalar(u8, part, 0) == null and std.unicode.utf8ValidateSlice(part);
}

fn matchedRow(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const matched: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (matched.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    matched.* = true;
}

const owner_sqlite =
    "SELECT 1 FROM flows_runs WHERE run_id=?1 AND status='running' AND owner_pid=?4" ++
    " AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB) AND json_type(state_json,'$.flowName')='text'" ++
    " AND CAST(execution_flow AS BLOB)=CAST(?2 AS BLOB)" ++
    " AND CAST(owner_host_id AS BLOB)=CAST(?3 AS BLOB) AND CAST(owner_nonce AS BLOB)=CAST(?5 AS BLOB)";
const owner_postgres =
    "SELECT 1 FROM flows_runs WHERE run_id=$1 AND status='running' AND owner_pid=$4" ++
    " AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8')" ++
    " AND pg_catalog.jsonb_typeof(state_json::jsonb #> '{flowName}')='string'" ++
    " AND pg_catalog.convert_to(execution_flow,'UTF8')=pg_catalog.convert_to($2,'UTF8')" ++
    " AND pg_catalog.convert_to(owner_host_id,'UTF8')=pg_catalog.convert_to($3,'UTF8')" ++
    " AND pg_catalog.convert_to(owner_nonce,'UTF8')=pg_catalog.convert_to($5,'UTF8') FOR UPDATE";
