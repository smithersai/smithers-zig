//! Scheduler quarantine on the Smithers SQL run schema.
const std = @import("std");
const db = @import("../database.zig");
const rewind = @import("rewind_store.zig");

const prefix = "time-travel:";

/// Use when the scheduler reads the upstream flows_runs wait columns.
pub const sql_run_quarantine: rewind.RunQuarantine = .{ .context = null, .enter_fn = enter, .settle_fn = settle };

const Wait = struct {
    waiting_reason: ?[]const u8,
    waiting_wake_at_ms: ?i64,
    waiting_token: ?[]const u8,
    waiting_request: ?[]const u8,

    const clear: Wait = .{ .waiting_reason = null, .waiting_wake_at_ms = null, .waiting_token = null, .waiting_request = null };

    fn isRewinding(wait: Wait) bool {
        const reason = wait.waiting_reason orelse return false;
        const token = wait.waiting_token orelse return false;
        return std.mem.eql(u8, reason, "quarantine") and std.mem.startsWith(u8, token, prefix);
    }

    fn bindings(wait: Wait) [4]db.Value {
        return .{ text(wait.waiting_reason), if (wait.waiting_wake_at_ms) |ms| .{ .integer = ms } else .null, text(wait.waiting_token), text(wait.waiting_request) };
    }
};

fn enter(_: ?*const anyopaque, tx: *db.Transaction, run_id: []const u8, audit_id: []const u8) db.DatabaseError!rewind.QuarantineResult {
    var temporary: std.heap.ArenaAllocator = .init(tx.writer.allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    const dialect = tx.writer.client.dialect;
    var reader: WaitRow = .{ .allocator = arena };
    _ = try tx.execute(switch (dialect) {
        .sqlite => "SELECT waiting_reason, waiting_wake_at_ms, waiting_token, waiting_request FROM flows_runs WHERE run_id = ?1",
        .postgres => "SELECT waiting_reason, waiting_wake_at_ms, waiting_token, waiting_request FROM flows_runs WHERE run_id = $1 FOR UPDATE",
    }, &.{.{ .text = run_id }}, .{ .context = &reader, .row = WaitRow.read });
    const wait = reader.value orelse return .absent;
    if (wait.isRewinding()) return .busy;

    const saved = try std.json.Stringify.valueAlloc(arena, wait, .{});
    const token = try std.fmt.allocPrint(arena, "{s}{s}", .{ prefix, audit_id });
    const updated = try tx.execute(rewind.sql(
        "UPDATE flows_runs SET waiting_reason = 'quarantine', waiting_wake_at_ms = NULL, waiting_token = ?2, waiting_request = ?3 WHERE run_id = ?1",
        dialect,
    ), &.{ .{ .text = run_id }, .{ .text = token }, .{ .text = saved } }, null);
    if (updated != 1) return error.InvalidStatement;
    return .entered;
}

fn settle(_: ?*const anyopaque, tx: *db.Transaction, run_id: []const u8, audit_id: []const u8, settlement: rewind.Settlement) db.DatabaseError!void {
    var temporary: std.heap.ArenaAllocator = .init(tx.writer.allocator);
    defer temporary.deinit();
    const arena = temporary.allocator();
    const dialect = tx.writer.client.dialect;
    const token = try std.fmt.allocPrint(arena, "{s}{s}", .{ prefix, audit_id });
    const args = [_]db.Value{ .{ .text = run_id }, .{ .text = token } };
    var reader: SavedWait = .{ .allocator = arena };
    _ = try tx.execute(switch (dialect) {
        .sqlite => "SELECT waiting_request FROM flows_runs WHERE run_id = ?1 AND waiting_reason = 'quarantine' AND waiting_token = ?2",
        .postgres => "SELECT waiting_request FROM flows_runs WHERE run_id = $1 AND waiting_reason = 'quarantine' AND waiting_token = $2 FOR UPDATE",
    }, &args, .{ .context = &reader, .row = SavedWait.read });
    const saved = reader.value orelse return;
    const wait: Wait = if (settlement == .failed) saved else .clear;
    const updated = try tx.execute(rewind.sql(
        "UPDATE flows_runs SET waiting_reason = ?3, waiting_wake_at_ms = ?4, waiting_token = ?5, waiting_request = ?6 " ++
            "WHERE run_id = ?1 AND waiting_reason = 'quarantine' AND waiting_token = ?2",
        dialect,
    ), &(args ++ wait.bindings()), null);
    if (updated != 1) return error.InvalidStatement;
}

const WaitRow = struct {
    allocator: std.mem.Allocator,
    value: ?Wait = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *WaitRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (reader.value != null or fields.len != 4) return error.InvalidStatement;
        reader.value = .{
            .waiting_reason = try reader.copyText(fields[0].value),
            .waiting_wake_at_ms = switch (fields[1].value) {
                .null => null,
                .integer => |value| value,
                else => return error.InvalidStatement,
            },
            .waiting_token = try reader.copyText(fields[2].value),
            .waiting_request = try reader.copyText(fields[3].value),
        };
    }

    fn copyText(reader: WaitRow, value: db.Value) db.DatabaseError!?[]const u8 {
        return switch (value) {
            .null => null,
            .text => |bytes| try reader.allocator.dupe(u8, bytes),
            else => error.InvalidStatement,
        };
    }
};

const SavedWait = struct {
    allocator: std.mem.Allocator,
    value: ?Wait = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *SavedWait = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (reader.value != null or fields.len != 1 or fields[0].value != .text) return error.InvalidStatement;
        reader.value = std.json.parseFromSliceLeaky(Wait, reader.allocator, fields[0].value.text, .{
            .allocate = .alloc_always,
            .ignore_unknown_fields = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
    }
};

fn text(value: ?[]const u8) db.Value {
    return if (value) |bytes| .{ .text = bytes } else .null;
}
