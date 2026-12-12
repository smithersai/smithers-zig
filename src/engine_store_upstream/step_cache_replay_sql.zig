//! A replay snapshot ties the mutable head to its immutable recording.
const std = @import("std");
const db = @import("../database.zig");
const cache = @import("../step_cache/model.zig");
const journal = @import("../journal/model.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DbError = db.DatabaseError;

pub const Head = union(enum) {
    absent,
    unavailable,
    ready: Ready,
};

pub const Ready = struct {
    row: cache.Record,
    recording_payload: []const u8,
    origin_generation: u53,

    pub fn eql(left: Ready, right: Ready) bool {
        return right.origin_generation == left.origin_generation and
            right.row.recorded_by.eql(left.row.recorded_by) and
            cache.Record.sameProvenanceContent(left.row, right.row) and
            std.mem.eql(u8, left.recording_payload, right.recording_payload);
    }
};

pub fn head(tx: *Tx, allocator: Allocator, key: []const u8) DbError!Head {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => comptime select(.sqlite, "?"),
        .postgres => comptime select(.postgres, "$"),
    };
    var row: Capture = .{ .allocator = allocator, .key = key };
    _ = try tx.execute(sql, &.{
        .{ .text = key }, .{ .integer = cache.maximum_json_bytes }, .{ .integer = 8 * 1024 },
    }, .{ .context = &row, .row = Capture.read });
    return row.head;
}

const Capture = struct {
    allocator: Allocator,
    key: []const u8,
    head: Head = .absent,

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (capture.head != .absent or fields.len != 8) return error.Schema;
        capture.head = .unavailable;
        if (fields[0].value != .text or fields[1].value != .text or fields[2].value != .integer or
            fields[3].value != .text or fields[4].value != .integer or fields[5].value != .integer or
            fields[5].value.integer != 1 or fields[6].value != .text or fields[7].value != .integer) return;
        const created_at = std.math.cast(u53, fields[2].value.integer) orelse return;
        const seq = std.math.cast(u53, fields[4].value.integer) orelse return;
        const generation = std.math.cast(u53, fields[7].value.integer) orelse return;
        const by: cache.RecordedBy = .{ .run_id = fields[3].value.text, .event_seq = seq };
        if (seq > journal.max_sequence) return;
        cache.validateRecordedBy(by) catch return;
        capture.head = .{ .ready = .{
            .row = .{
                .key_digest = capture.key,
                .result_json = try capture.allocator.dupe(u8, fields[0].value.text),
                .meta_json = try capture.allocator.dupe(u8, fields[1].value.text),
                .created_at_ms = created_at,
                .recorded_by = .{ .run_id = try capture.allocator.dupe(u8, by.run_id), .event_seq = seq },
            },
            .recording_payload = try capture.allocator.dupe(u8, fields[6].value.text),
            .origin_generation = generation,
        } };
    }
};

fn select(comptime dialect: db.Dialect, comptime p: []const u8) []const u8 {
    const limit = p ++ "2";
    return "SELECT " ++ bounded(dialect, "h.result_json", limit) ++ "," ++ bounded(dialect, "h.meta_json", limit) ++
        "," ++ numeric(dialect, "h.created_at_ms") ++ ",h.recorded_run_id," ++ numeric(dialect, "h.recorded_event_seq") ++
        ",CASE WHEN " ++ bytesEqual(dialect, "h.result_json", "r.result_json") ++ " AND " ++ bytesEqual(dialect, "h.meta_json", "r.meta_json") ++
        " AND h.created_at_ms=r.created_at_ms THEN 1 ELSE 0 END," ++ bounded(dialect, "e.payload_json", p ++ "3") ++
        "," ++ numeric(dialect, "COALESCE(g.generation,0)") ++
        " FROM flows_step_cache h LEFT JOIN flows_step_cache_recorded r ON " ++ bytesEqual(dialect, "h.key_digest", "r.key_digest") ++
        " AND " ++ bytesEqual(dialect, "h.recorded_run_id", "r.recorded_run_id") ++ " AND h.recorded_event_seq=r.recorded_event_seq" ++
        " LEFT JOIN flows_journal_events e ON " ++ bytesEqual(dialect, "e.run_id", "h.recorded_run_id") ++
        " AND e.seq=h.recorded_event_seq AND e.event_type='flows.engine.cache-provenance' AND e.source_seq=0" ++
        " LEFT JOIN flows_journal_generations g ON " ++ bytesEqual(dialect, "g.run_id", "h.recorded_run_id") ++
        " WHERE " ++ bytesEqual(dialect, "h.key_digest", p ++ "1");
}

fn bounded(comptime dialect: db.Dialect, comptime field: []const u8, comptime limit: []const u8) []const u8 {
    const size = switch (dialect) {
        .sqlite => "length(CAST(" ++ field ++ " AS BLOB))",
        .postgres => "octet_length(" ++ field ++ ")",
    };
    return "CASE WHEN " ++ size ++ "<=" ++ limit ++ " THEN " ++ field ++ " END";
}

fn numeric(comptime dialect: db.Dialect, comptime field: []const u8) []const u8 {
    return if (dialect == .sqlite) field else field ++ "::bigint";
}

fn bytesEqual(comptime dialect: db.Dialect, comptime left: []const u8, comptime right: []const u8) []const u8 {
    return left ++ "=" ++ right ++ " AND " ++ switch (dialect) {
        .sqlite => "CAST(" ++ left ++ " AS BLOB)=CAST(" ++ right ++ " AS BLOB)",
        .postgres => "pg_catalog.convert_to(" ++ left ++ ",'UTF8')=pg_catalog.convert_to(" ++ right ++ ",'UTF8')",
    };
}
