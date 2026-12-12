//! Round and lineage cancellation over the pinned schema.
const std = @import("std");
const db = @import("../database.zig");
const lease = @import("lease.zig");
const model = @import("model.zig");
const rows = @import("rows.zig");

const Tx = db.Transaction;
const Value = db.Value;

pub fn request(tx: *Tx, id: []const u8, at: i64, lineage: bool) rows.WriteError!model.RequestCancelOutcome {
    const sql = queriesFor(tx);
    const args = [_]Value{ .{ .text = id }, .{ .integer = at } };
    const changed = try tx.execute(if (lineage) sql.request_lineage else sql.request, &args, null);
    if (changed != 0) return .{ .requested = at };
    var capture: Miss = .{};
    _ = tx.execute(if (lineage) sql.latest_lineage else sql.current, args[0..1], .{ .context = &capture, .row = Miss.read }) catch |err| {
        if (err == error.InvalidStatement and capture.decode_failed) return error.DecodeFailed;
        return err;
    };
    const status = capture.status orelse return .not_found;
    if (model.terminal(status)) return .{ .terminal = status };
    return .{ .already_requested = capture.requested orelse return error.InvalidTransaction };
}

pub fn acknowledge(tx: *Tx, scratch: std.mem.Allocator, id: []const u8, owner: model.OwnerId, observed_at_ms: i64) db.DatabaseError!bool {
    if (!model.validOwner(owner) or !model.validTime(observed_at_ms)) return error.InvalidStatement;
    var encoded: std.Io.Writer.Allocating = .init(scratch);
    defer encoded.deinit();
    std.json.Stringify.value(.{
        .observedAtMs = observed_at_ms,
        .owner = .{ .hostId = owner.host_id, .pid = owner.pid, .nonce = owner.nonce },
    }, .{}, &encoded.writer) catch return error.OutOfMemory;
    const values = lease.ownerValues(id, owner);
    return try lease.integer(tx, queriesFor(tx).acknowledge, &(values ++ [_]Value{.{ .text = encoded.written() }})) == 1;
}

const Miss = struct {
    status: ?model.RunStatus = null,
    requested: ?i64 = null,
    decode_failed: bool = false,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const miss: *Miss = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 2 or miss.status != null) return error.InvalidStatement;
        miss.status = if (fields[0].value == .text) std.meta.stringToEnum(model.RunStatus, fields[0].value.text) else null;
        if (miss.status == null) {
            miss.decode_failed = true;
            return error.InvalidStatement;
        }
        if (model.terminal(miss.status.?) or fields[1].value == .null) return;
        if (fields[1].value != .integer or !model.validTime(fields[1].value.integer)) {
            miss.decode_failed = true;
            return error.InvalidStatement;
        }
        miss.requested = fields[1].value.integer;
    }
};

const Queries = struct { request: []const u8, request_lineage: []const u8, current: []const u8, latest_lineage: []const u8, acknowledge: []const u8 };
const sqlite = queries("?");
const postgres = queries("$");

fn queriesFor(tx: *const Tx) Queries {
    return if (tx.writer.client.dialect == .postgres) postgres else sqlite;
}

fn queries(comptime p: []const u8) Queries {
    const root = "(SELECT COALESCE(lineage_id,run_id) FROM flows_runs WHERE run_id=" ++ p ++ "1)";
    const member = "(lineage_id=" ++ root ++ " OR (run_id=" ++ root ++ " AND (lineage_id IS NULL OR lineage_id=" ++ root ++ ")))";
    const select = "SELECT status,cancel_requested_at_ms FROM flows_runs WHERE ";
    const update = "UPDATE flows_runs SET cancel_requested_at_ms=" ++ p ++ "2 WHERE ";
    const open = "status NOT IN ('completed','failed','cancelled')";
    const eligible = " AND cancel_requested_at_ms IS NULL AND " ++ open;
    return .{
        .request = update ++ "run_id=" ++ p ++ "1" ++ eligible,
        .request_lineage = update ++ member ++ eligible,
        .current = select ++ "run_id=" ++ p ++ "1",
        // A live round dominates settled history. Among live rounds, surface
        // an unexpectedly unrequested row before returning a prior request.
        .latest_lineage = select ++ member ++ " ORDER BY CASE WHEN " ++ open ++ " AND cancel_requested_at_ms IS NULL THEN 2 WHEN " ++ open ++
            " THEN 1 ELSE 0 END DESC,COALESCE(round_ordinal,0) DESC,run_id DESC LIMIT 1",
        .acknowledge = "UPDATE flows_runs SET cancel_acknowledgement_json=COALESCE(cancel_acknowledgement_json," ++ p ++ "5) WHERE run_id=" ++ p ++ "1" ++
            " AND status='running' AND owner_host_id=" ++ p ++ "2 AND owner_pid=" ++ p ++ "3 AND owner_nonce=" ++ p ++ "4" ++
            " AND cancel_requested_at_ms IS NOT NULL RETURNING 1",
    };
}
