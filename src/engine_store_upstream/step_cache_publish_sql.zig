//! Transaction-local pinned SqlCacheStore receipt, head, and source-slot operations.
const std = @import("std");
const cache = @import("../step_cache/model.zig");
const db = @import("../database.zig");
const journal = @import("../journal/model.zig");
const canonical = @import("../canonical.zig");

const Tx = db.Transaction;
const Value = db.Value;
const DbError = db.DatabaseError;
const Allocator = std.mem.Allocator;

pub fn generation(tx: *Tx, run: []const u8) DbError!u53 {
    const query = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT COALESCE((SELECT generation FROM flows_journal_generations WHERE run_id=?1 AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB)),0)",
        .postgres => "SELECT COALESCE((SELECT generation FROM flows_journal_generations WHERE run_id=$1 AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8')),0)::bigint",
    };
    return (try number(tx, query, &.{.{ .text = run }})) orelse error.Schema;
}

pub fn put(tx: *Tx, row: cache.Record) DbError!cache.PutResult {
    const sql = queries(tx);
    const params = [_]Value{
        .{ .text = row.key_digest },                 .{ .text = row.result_json },        .{ .text = row.meta_json },
        .{ .integer = @intCast(row.created_at_ms) }, .{ .text = row.recorded_by.run_id }, .{ .integer = @intCast(row.recorded_by.event_seq) },
    };
    const ledger = try tx.execute(sql.insert_ledger, &params, null);
    if (ledger > 1) return error.Schema;
    if (ledger == 0 and try number(tx, sql.match_ledger, &params) != 1) return .conflict;
    const head = try tx.execute(sql.insert_head, &params, null);
    if (head > 1) return error.Schema;
    if (head == 1) return .inserted;
    return if (try number(tx, sql.match_result, params[0..2]) == 1) .existing_same else .conflict;
}

pub fn evict(tx: *Tx, ref: cache.RecordedRef) DbError!bool {
    const affected = try tx.execute(queries(tx).evict, &.{
        .{ .text = ref.key_digest }, .{ .text = ref.recorded_by.run_id }, .{ .integer = @intCast(ref.recorded_by.event_seq) },
    }, null);
    if (affected > 1) return error.Schema;
    return affected == 1;
}

/// Reads the exact live producer slot in the held journal snapshot. Compacted
/// content never proves convergence unless the regular journal dedup hash agrees.
pub fn sameSlot(
    tx: *Tx,
    allocator: Allocator,
    run: []const u8,
    source: []const u8,
    event_type: []const u8,
    action: []const u8,
    ref: cache.RecordedRef,
    max_bytes: usize,
) (DbError || journal.JournalError)!?u53 {
    var slot: Slot = .{ .allocator = allocator };
    defer if (slot.bytes) |bytes| allocator.free(bytes);
    const query = queries(tx).slot;
    _ = try tx.execute(query, &.{
        .{ .text = run }, .{ .text = source }, .{ .text = event_type }, .{ .integer = @intCast(max_bytes) },
    }, .{ .context = &slot, .row = Slot.read });
    const bytes = slot.bytes orelse return null;
    const parsed = canonical.parseLegacyDocument(allocator, bytes, .{ .max_bytes = max_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const fields = parsed.value.object;
    if (!textEquals(fields.get("keyDigest"), ref.key_digest) or !textEquals(fields.get("action"), action) or
        !textEquals(fields.get("recordedRunId"), ref.recorded_by.run_id)) return null;
    const seq = fields.get("recordedEventSeq") orelse return null;
    const expected: f64 = @floatFromInt(ref.recorded_by.event_seq);
    const coordinate: f64 = switch (seq) {
        .integer => |integer| @floatFromInt(integer),
        .float => |float| float,
        .number_string => |raw| std.fmt.parseFloat(f64, raw) catch return null,
        else => return null,
    };
    return if (coordinate == expected) slot.seq else null;
}

fn textEquals(value: ?std.json.Value, want: []const u8) bool {
    const present = value orelse return false;
    return present == .string and std.mem.eql(u8, present.string, want);
}

const Slot = struct {
    allocator: Allocator,
    seq: ?u53 = null,
    bytes: ?[]u8 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const slot: *Slot = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (slot.seq != null or fields.len != 2 or fields[0].value != .integer or fields[1].value != .text) return error.Schema;
        const seq = std.math.cast(u53, fields[0].value.integer) orelse return error.Schema;
        if (seq > journal.max_sequence) return error.Schema;
        slot.bytes = try slot.allocator.dupe(u8, fields[1].value.text);
        slot.seq = seq;
    }
};

fn number(tx: *Tx, query: []const u8, params: []const Value) DbError!?u53 {
    var result: ?u53 = null;
    _ = try tx.execute(query, params, .{ .context = &result, .row = readNumber });
    return result;
}

fn readNumber(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const result: *?u53 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (result.* != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
    result.* = std.math.cast(u53, fields[0].value.integer) orelse return error.Schema;
}

const columns = "(key_digest,result_json,meta_json,created_at_ms,recorded_run_id,recorded_event_seq)";
const Queries = struct { insert_ledger: []const u8, insert_head: []const u8, match_ledger: []const u8, match_result: []const u8, evict: []const u8, slot: []const u8 };

fn queries(tx: *Tx) Queries {
    return switch (tx.writer.client.dialect) {
        .sqlite => comptime build(.sqlite, "?"),
        .postgres => comptime build(.postgres, "$"),
    };
}

fn build(comptime dialect: db.Dialect, comptime p: []const u8) Queries {
    const key = eq(dialect, "key_digest", p ++ "1");
    const values = " VALUES(" ++ p ++ "1," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4," ++ p ++ "5," ++ p ++ "6)";
    const run = eq(dialect, "run_id", p ++ "1");
    const size = if (dialect == .sqlite) "length(CAST(payload_json AS BLOB))" else "octet_length(payload_json)";
    return .{
        .insert_ledger = "INSERT INTO flows_step_cache_recorded " ++ columns ++ values ++ " ON CONFLICT(key_digest,recorded_run_id,recorded_event_seq) DO NOTHING",
        .insert_head = "INSERT INTO flows_step_cache " ++ columns ++ values ++ " ON CONFLICT(key_digest) DO NOTHING",
        .match_ledger = "SELECT 1 FROM flows_step_cache_recorded WHERE " ++ key ++ " AND " ++
            eq(dialect, "recorded_run_id", p ++ "5") ++ " AND recorded_event_seq=" ++ p ++ "6 AND " ++
            eq(dialect, "result_json", p ++ "2") ++ " AND " ++ eq(dialect, "meta_json", p ++ "3") ++ " AND created_at_ms=" ++ p ++ "4",
        .match_result = "SELECT 1 FROM flows_step_cache WHERE " ++ key ++ " AND " ++ eq(dialect, "result_json", p ++ "2"),
        .evict = "DELETE FROM flows_step_cache WHERE " ++ key ++ " AND " ++ eq(dialect, "recorded_run_id", p ++ "2") ++ " AND recorded_event_seq=" ++ p ++ "3",
        .slot = "SELECT seq,payload_json FROM flows_journal_events WHERE " ++ run ++ " AND " ++
            eq(dialect, "source_id", p ++ "2") ++ " AND source_seq=0 AND " ++ eq(dialect, "event_type", p ++ "3") ++ " AND " ++ size ++ "<=" ++ p ++ "4",
    };
}

fn eq(comptime dialect: db.Dialect, comptime column: []const u8, comptime parameter: []const u8) []const u8 {
    return column ++ "=" ++ parameter ++ " AND " ++ switch (dialect) {
        .sqlite => "CAST(" ++ column ++ " AS BLOB)=CAST(" ++ parameter ++ " AS BLOB)",
        .postgres => "pg_catalog.convert_to(" ++ column ++ ",'UTF8')=pg_catalog.convert_to(" ++ parameter ++ ",'UTF8')",
    };
}
