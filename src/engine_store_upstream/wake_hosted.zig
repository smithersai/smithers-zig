//! The hosted engine's next drive instant, projected from committed state.
const std = @import("std");
const db = @import("../database.zig");
const ownership = @import("../ownership.zig");
const runs = @import("../run_store_upstream.zig");
const model = @import("../run_store_upstream/model.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = db.DatabaseError || runs.RunStoreError || waits.Error || error{InvalidWakeClock};

pub const Reader = struct {
    runs: runs.Store,
    waits: waits.Store,
    clock: runs.Clock,

    /// Hosted mode has no process sweep. A future instant belongs to a durable
    /// clock or a current claim/lease, and immediate work still goes through
    /// the normal driver admission path.
    pub fn nextWake(reader: Reader, allocator: Allocator, io: Io, execution: []const u8) Error!?i64 {
        try io.checkCancel();
        if (reader.waits.scope != null) return error.InvalidTransaction;
        const now = try reader.clock.now_ms(reader.clock.context, io);
        if (!model.validTime(now)) return error.InvalidWakeClock;
        var saved = reader.runs.get(allocator, execution) catch |err| switch (err) {
            error.NotFoundRow => return null,
            else => return err,
        };
        defer saved.deinit();
        const row = saved.row;
        if (model.terminal(row.snapshot.status)) return null;
        if (row.claim) |claim| return expires(claim.granted_at_ms, now);
        if (row.snapshot.status == .running) return expires(row.snapshot.heartbeatAtMs orelse return error.DecodeFailed, now);
        if (row.snapshot.status == .pending or row.cancel_requested_at_ms != null) return now;
        switch (try reader.waitingReason(execution)) {
            .quarantine => return null,
            .released => return now,
            .other => {},
        }
        if (try reader.waits.hasDueWake(execution, now)) return now;
        var pending = try reader.waits.pendingClocks(allocator, .{ .execution_id = execution });
        defer pending.deinit();
        if (pending.value.rows.len == 0) return null;
        return pending.value.rows[0].due_at_ms;
    }

    fn waitingReason(reader: Reader, execution: []const u8) Error!WaitingReason {
        var outcome: WaitingReason = .other;
        const tail = " FROM flows_runs WHERE run_id=";
        const query = "SELECT CASE waiting_reason WHEN 'quarantine' THEN 1 WHEN 'released' THEN 2 ELSE 0 END" ++ tail;
        const sql = switch (reader.runs.writer.client.dialect) {
            .sqlite => query ++ "?1",
            .postgres => query ++ "$1",
        };
        try reader.runs.writer.query(sql, &.{.{ .text = execution }}, .{ .context = &outcome, .row = captureReason });
        return outcome;
    }
};

const WaitingReason = enum { other, quarantine, released };

fn expires(lease: i64, now: i64) i64 {
    return @max(now, lease + ownership.heartbeat_stale_after_ms);
}

fn captureReason(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const outcome: *WaitingReason = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
    outcome.* = switch (fields[0].value.integer) {
        0 => .other,
        1 => .quarantine,
        2 => .released,
        else => return error.Schema,
    };
}
