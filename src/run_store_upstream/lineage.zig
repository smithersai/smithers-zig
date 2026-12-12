//! RunStore lineage membership and round creation over the pinned SQL columns.
const std = @import("std");
const db = @import("../database.zig");
const canonical = @import("../canonical.zig");
const lease = @import("lease.zig");
const model = @import("model.zig");

const Tx = db.Transaction;
const Value = db.Value;
pub const Error = db.DatabaseError || error{ InvalidRun, DecodeFailed };

pub fn resolved(comptime parameter: []const u8) []const u8 {
    return "(SELECT COALESCE(lineage_id,run_id) FROM flows_runs WHERE run_id=" ++ parameter ++ ")";
}

pub fn member(comptime prefix: []const u8, comptime parameter: []const u8) []const u8 {
    const root = comptime resolved(parameter);
    return "(" ++ prefix ++ "lineage_id=" ++ root ++ " OR (" ++ prefix ++ "run_id=" ++ root ++
        " AND (" ++ prefix ++ "lineage_id IS NULL OR " ++ prefix ++ "lineage_id=" ++ root ++ ")))";
}

pub fn validOptions(id: []const u8, input: model.CreateRequest) bool {
    const options = input.options;
    if (options.parent_run_id) |parent| {
        if (!model.identifier(parent)) return false;
    }
    if (options.lineage_id) |root| {
        if (!model.identifier(root) or !model.validTime(options.round_ordinal orelse return false)) return false;
        return !input.inherit_round_limit or !std.mem.eql(u8, root, id);
    }
    return options.round_ordinal == null and !input.inherit_round_limit;
}

pub fn create(tx: *Tx, id: []const u8, now: i64, input: model.CreateRequest, max_state_bytes: usize) Error!void {
    const sql = if (tx.writer.client.dialect == .postgres) postgres else sqlite;
    const options = input.options;
    const run: Value = .{ .text = id };
    const parent: Value = if (options.parent_run_id) |value| .{ .text = value } else .null;
    const root: Value = if (options.lineage_id) |value| .{ .text = value } else .null;
    const ordinal: Value = if (options.round_ordinal) |value| .{ .integer = value } else .null;
    if (options.lineage_id) |lineage_id| {
        if (!std.mem.eql(u8, lineage_id, id)) {
            // The outer durable transaction already owns the database write lock.
            // Let duplicate IDs reach the INSERT's constraint, like RunStore.create.
            const admitted = try lease.integer(tx, sql.admit, &.{ run, root, parent, ordinal });
            if (admitted == null) return error.InvalidRun;
            if (admitted == 1 and input.inherit_round_limit) {
                try checkLimit(tx, sql, root, ordinal.integer, input.state_json, max_state_bytes);
            }
        }
    }
    const args = [_]Value{ run, .{ .integer = now }, .{ .text = input.state_json }, parent, root, ordinal };
    // Keep the parent foreign-key invariant with SQLite connections that did
    // not enable foreign_keys. The schema still enforces it on PostgreSQL.
    if (try lease.integer(tx, sql.insert, &args) != 1) return error.Constraint;
}

fn checkLimit(tx: *Tx, sql: Queries, root: Value, ordinal: i64, next_json: []const u8, max_bytes: usize) Error!void {
    var limit: Limit = .{ .allocator = tx.writer.allocator, .max_bytes = max_bytes };
    _ = tx.execute(sql.root_state, &.{ root, .{ .integer = @intCast(max_bytes) } }, .{ .context = &limit, .row = Limit.capture }) catch |err| {
        if (err == error.InvalidStatement and limit.invalid) return error.DecodeFailed;
        return err;
    };
    if (!limit.found) return error.DecodeFailed;
    const next = roundLimit(tx.writer.allocator, next_json, max_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.DecodeFailed => return error.InvalidRun,
    };
    if (next != limit.rounds or (limit.rounds != null and ordinal >= limit.rounds.?)) return error.InvalidRun;
}

const Limit = struct {
    allocator: std.mem.Allocator,
    max_bytes: usize,
    rounds: ?i64 = null,
    found: bool = false,
    invalid: bool = false,

    fn capture(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const limit: *Limit = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (limit.found or fields.len != 1) return error.InvalidStatement;
        limit.found = true;
        if (fields[0].value != .text) {
            limit.invalid = true;
            return error.InvalidStatement;
        }
        limit.rounds = roundLimit(limit.allocator, fields[0].value.text, limit.max_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DecodeFailed => {
                limit.invalid = true;
                return error.InvalidStatement;
            },
        };
    }
};

fn roundLimit(allocator: std.mem.Allocator, raw: []const u8, max_bytes: usize) (std.mem.Allocator.Error || error{DecodeFailed})!?i64 {
    // RunState v1 records a lineage budget as an optional positive safe integer.
    // Its payload and authority are interpreted by the engine that opens it.
    const state = canonical.parseLegacyDocument(allocator, raw, .{ .max_bytes = max_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    defer state.deinit();
    if (state.value != .object) return error.DecodeFailed;
    const envelope = state.value.object;
    const version = envelope.get("version") orelse return error.DecodeFailed;
    if (safeInteger(version) != 1) return error.DecodeFailed;
    const name = envelope.get("flowName") orelse return error.DecodeFailed;
    if (name != .string or name.string.len == 0 or !envelope.contains("payload")) return error.DecodeFailed;
    const value = envelope.get("maxRounds") orelse return null;
    const max = safeInteger(value) orelse return error.DecodeFailed;
    if (max == 0) return error.DecodeFailed;
    return max;
}

fn safeInteger(value: std.json.Value) ?i64 {
    return switch (value) {
        .integer => |n| if (model.validTime(n)) n else null,
        .float => |n| if (n >= 0 and n <= model.max_safe and @floor(n) == n) @intFromFloat(n) else null,
        else => null,
    };
}

const Queries = struct { admit: []const u8, insert: []const u8, root_state: []const u8 };
const sqlite = queries("?", "length(CAST(state_json AS BLOB))");
const postgres = queries("$", "octet_length(state_json)");

fn queries(comptime p: []const u8, comptime bytes: []const u8) Queries {
    const root = p ++ "2";
    const membership = comptime member("m.", root);
    return .{
        .admit = "SELECT CASE WHEN r.run_id=" ++ p ++ "1 THEN 2 ELSE 1 END FROM flows_runs r WHERE r.run_id=" ++ p ++ "1" ++
            " OR (r.run_id=" ++ root ++ " AND (r.lineage_id IS NULL OR r.lineage_id=" ++ root ++ ")" ++
            " AND EXISTS (SELECT 1 FROM flows_runs m WHERE m.run_id=" ++ p ++ "3 AND " ++ membership ++ ")" ++
            " AND " ++ p ++ "4>(SELECT MAX(COALESCE(m.round_ordinal,0)) FROM flows_runs m WHERE " ++ membership ++ "))" ++
            " ORDER BY 1 DESC LIMIT 1",
        .insert = "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json,parent_run_id,lineage_id,round_ordinal)" ++
            " SELECT " ++ p ++ "1,'pending'," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4," ++ p ++ "5," ++ p ++ "6" ++
            " WHERE CAST(" ++ p ++ "4 AS TEXT) IS NULL OR " ++ p ++ "4=" ++ p ++ "1" ++
            " OR EXISTS(SELECT 1 FROM flows_runs WHERE run_id=" ++ p ++ "4) RETURNING 1",
        .root_state = "SELECT CASE WHEN " ++ bytes ++ "<=" ++ p ++ "2 THEN state_json END FROM flows_runs WHERE run_id=" ++ p ++ "1",
    };
}
