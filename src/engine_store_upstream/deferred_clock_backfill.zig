//! The pinned 3009 backfill. Existing facts and sequence reservations are
//! staged only on this transaction's connection.
const std = @import("std");
const db = @import("../database.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Err = db.DatabaseError;
const Value = db.Value;
const Json = std.json.Value;

const page_size = 32;
const safe_integer_max = (1 << 53) - 1;
const digest = crypto.Digest.standard;
const seen_table = "smithers_engine_3009_seen";
const seq_table = "smithers_engine_3009_seq";
const address_table = "smithers_engine_3009_address";

const Event = enum {
    clock_scheduled,
    clock_completed,
    deferred_completed,
    deferred_consumed,

    fn text(event: Event) []const u8 {
        return switch (event) {
            .clock_scheduled => "flows.engine.clock-scheduled",
            .clock_completed => "flows.engine.clock-completed",
            .deferred_completed => "flows.engine.deferred-completed",
            .deferred_consumed => "flows.engine.deferred-consumed",
        };
    }

    fn from(text_value: []const u8) ?Event {
        inline for (std.enums.values(Event)) |event| {
            if (std.mem.eql(u8, event.text(), text_value)) return event;
        }
        return null;
    }
};

const Key = struct {
    execution: []const u8,
    flow: []const u8,
    name: []const u8,

    fn copy(key: Key, allocator: Allocator) Err!Key {
        return .{
            .execution = try allocator.dupe(u8, key.execution),
            .flow = try allocator.dupe(u8, key.flow),
            .name = try allocator.dupe(u8, key.name),
        };
    }
};

const Existing = struct { run: []const u8, seq: i64, identity: ?[64]u8 };
const Clock = struct { key: Key, deferred: []const u8, due: i64, completed: ?i64 };
const Deferred = struct { key: Key, completed: i64, consumed: ?i64, exit_digest: [64]u8, metadata_digest: ?[64]u8 };

const Scan = enum { existing, clocks, deferreds };

pub fn run(tx: *Tx) Err!void {
    const sql = if (tx.writer.client.dialect == .postgres) postgres else sqlite;
    _ = try tx.execute("CREATE TEMP TABLE " ++ seen_table ++ " (identity TEXT PRIMARY KEY NOT NULL)", &.{}, null);
    _ = try tx.execute("CREATE TEMP TABLE " ++ seq_table ++ " (run_id TEXT PRIMARY KEY NOT NULL, next_seq BIGINT NOT NULL)", &.{}, null);
    _ = try tx.execute("CREATE TEMP TABLE " ++ address_table ++ " (execution_id TEXT NOT NULL,flow_name TEXT NOT NULL,name TEXT NOT NULL,PRIMARY KEY(execution_id,flow_name,name))", &.{}, null);
    try backfill(.existing, tx, sql);
    _ = try tx.execute(sql.stage_clocks, &.{}, null);
    try backfill(.clocks, tx, sql);
    _ = try tx.execute(sql.clear_addresses, &.{}, null);
    _ = try tx.execute(sql.stage_deferreds, &.{}, null);
    try backfill(.deferreds, tx, sql);
    _ = try tx.execute(sql.drop_addresses, &.{}, null);
    _ = try tx.execute(sql.drop_sequence, &.{}, null);
    _ = try tx.execute(sql.drop_seen, &.{}, null);
}

fn backfill(comptime scan: Scan, tx: *Tx, sql: Queries) Err!void {
    var cursor_arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
    defer cursor_arena.deinit();
    const Cursor = if (scan == .existing) struct { run: []const u8, seq: i64 } else Key;
    var cursor: ?Cursor = null;
    while (true) {
        var arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer arena.deinit();
        var page: Page(scan) = .{ .scratch = arena.allocator(), .parse_allocator = tx.writer.allocator };
        const statements = switch (scan) {
            .existing => sql.existing,
            .clocks => sql.clocks,
            .deferreds => sql.deferreds,
        };
        const sink: db.RowSink = .{ .context = &page, .row = Page(scan).capture };
        if (cursor) |position| {
            const args: []const Value = if (scan == .existing)
                &.{ .{ .text = position.run }, .{ .integer = position.seq } }
            else
                &.{ .{ .text = position.execution }, .{ .text = position.flow }, .{ .text = position.name } };
            _ = try tx.execute(statements.after, args, sink);
        } else {
            _ = try tx.execute(statements.first, &.{}, sink);
        }
        for (page.rows[0..page.len]) |row| {
            var row_arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
            defer row_arena.deinit();
            switch (scan) {
                .existing => if (row.identity) |fingerprint| {
                    _ = try remember(tx, sql, &fingerprint);
                },
                .clocks => try emitClock(tx, sql, row_arena.allocator(), row),
                .deferreds => try emitDeferred(tx, sql, row_arena.allocator(), row),
            }
        }
        if (page.len < page_size) return;
        const last = page.rows[page.len - 1];
        _ = cursor_arena.reset(.free_all);
        const scratch = cursor_arena.allocator();
        cursor = if (scan == .existing)
            .{ .run = try scratch.dupe(u8, last.run), .seq = last.seq }
        else
            try last.key.copy(scratch);
    }
}

fn Page(comptime scan: Scan) type {
    const Row = switch (scan) {
        .existing => Existing,
        .clocks => Clock,
        .deferreds => Deferred,
    };
    return struct {
        scratch: Allocator,
        parse_allocator: Allocator,
        rows: [page_size]Row = undefined,
        len: usize = 0,

        fn capture(context: ?*anyopaque, fields: []const db.Field) Err!void {
            const page: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            const wanted: usize = switch (scan) {
                .existing => 4,
                .clocks => 6,
                .deferreds => 7,
            };
            if (fields.len != wanted or page.len == page.rows.len) return error.Schema;
            page.rows[page.len] = switch (scan) {
                .existing => .{
                    .run = try page.scratch.dupe(u8, try text(fields[0].value)),
                    .seq = try number(fields[1].value),
                    .identity = try existingIdentity(page.parse_allocator, try text(fields[2].value), try text(fields[3].value)),
                },
                .clocks => .{
                    .key = try readKey(page.scratch, fields),
                    .deferred = try page.scratch.dupe(u8, try text(fields[3].value)),
                    .due = try number(fields[4].value),
                    .completed = try optionalNumber(fields[5].value),
                },
                .deferreds => .{
                    .key = try readKey(page.scratch, fields),
                    .exit_digest = try hash(try text(fields[3].value)),
                    .metadata_digest = if (fields[4].value == .null) null else try hash(try text(fields[4].value)),
                    .completed = try number(fields[5].value),
                    .consumed = try optionalNumber(fields[6].value),
                },
            };
            page.len += 1;
        }
    };
}

fn readKey(allocator: Allocator, fields: []const db.Field) Err!Key {
    const value: Key = .{
        .execution = try text(fields[0].value),
        .flow = try text(fields[1].value),
        .name = try text(fields[2].value),
    };
    return value.copy(allocator);
}

fn emitClock(tx: *Tx, sql: Queries, scratch: Allocator, row: Clock) Err!void {
    try append(tx, sql, scratch, .clock_scheduled, row.key, row.completed orelse row.due, .{
        .flowName = row.key.flow,
        .executionId = row.key.execution,
        .clockName = row.key.name,
        .deferredName = row.deferred,
        .dueAtMs = row.due,
    });
    if (row.completed) |completed| {
        try append(tx, sql, scratch, .clock_completed, row.key, completed, .{
            .flowName = row.key.flow,
            .executionId = row.key.execution,
            .clockName = row.key.name,
            .completedAtMs = completed,
        });
    }
}

fn emitDeferred(tx: *Tx, sql: Queries, scratch: Allocator, row: Deferred) Err!void {
    try append(tx, sql, scratch, .deferred_completed, row.key, row.completed, .{
        .flowName = row.key.flow,
        .executionId = row.key.execution,
        .deferredName = row.key.name,
        .completedAtMs = row.completed,
        .exitDigest = @as([]const u8, &row.exit_digest),
        .metadataDigest = if (row.metadata_digest) |*metadata| @as(?[]const u8, metadata) else null,
    });
    if (row.consumed) |consumed| {
        try append(tx, sql, scratch, .deferred_consumed, row.key, consumed, .{
            .flowName = row.key.flow,
            .executionId = row.key.execution,
            .deferredName = row.key.name,
            .consumedAtMs = consumed,
        });
    }
}

fn existingIdentity(allocator: Allocator, tag: []const u8, payload: []const u8) Err!?[64]u8 {
    const event = Event.from(tag) orelse return error.Schema;
    const decoded = canonical.parseLegacyDocument(allocator, payload, .{ .max_bytes = payload.len }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Schema,
    };
    defer decoded.deinit();
    if (decoded.value == .null) return error.Schema;
    if (decoded.value != .object) return null;
    const object = decoded.value.object;
    const flow = memberText(object, "flowName") orelse return null;
    const execution = memberText(object, "executionId") orelse return null;
    const field = switch (event) {
        .clock_scheduled, .clock_completed => "clockName",
        .deferred_completed, .deferred_consumed => "deferredName",
    };
    const name = memberText(object, field) orelse return null;
    return try identity(allocator, event, .{ .flow = flow, .execution = execution, .name = name });
}

fn memberText(object: std.json.ObjectMap, field: []const u8) ?[]const u8 {
    const value = object.get(field) orelse return null;
    if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return null;
    return value.string;
}

fn identity(allocator: Allocator, event: Event, address: Key) Err![64]u8 {
    const encoded = try std.json.Stringify.valueAlloc(allocator, [_][]const u8{ event.text(), address.flow, address.execution, address.name }, .{});
    defer allocator.free(encoded);
    return hash(encoded);
}

fn remember(tx: *Tx, sql: Queries, key_value: []const u8) Err!bool {
    const affected = try tx.execute(sql.remember, &.{.{ .text = key_value }}, null);
    if (affected > 1) return error.InvalidTransaction;
    return affected == 1;
}

fn append(tx: *Tx, sql: Queries, scratch: Allocator, event: Event, address: Key, at: i64, payload: anytype) Err!void {
    const fingerprint = try identity(scratch, event, address);
    if (!try remember(tx, sql, &fingerprint)) return;
    const source_id: []const u8 = "flows.engine.backfill:" ++ fingerprint;
    const run_size = try utf16Length(address.execution);
    const id = try std.fmt.allocPrint(scratch, "flows:event:{d}:{s}{d}:{s}0", .{ run_size, address.execution, source_id.len, source_id });
    const encoded = try std.json.Stringify.valueAlloc(scratch, payload, .{});
    const lineage = try provenance.journalLineage(scratch, address.execution);
    const meta = try std.json.Stringify.valueAlloc(scratch, .{ .lineageId = lineage }, .{});
    var seq: ?i64 = null;
    _ = try tx.execute(sql.take_sequence, &.{.{ .text = address.execution }}, .{ .context = &seq, .row = sequence });
    _ = try tx.execute(sql.insert_event, &.{
        .{ .text = address.execution }, .{ .integer = seq orelse return error.InvalidTransaction },
        .{ .text = id },                .{ .text = source_id },
        .{ .integer = at },             .{ .text = event.text() },
        .{ .text = encoded },           .{ .text = meta },
    }, null);
}

fn sequence(context: ?*anyopaque, fields: []const db.Field) Err!void {
    const output: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (output.* != null or fields.len != 1) return error.Schema;
    output.* = try number(fields[0].value);
}

fn utf16Length(value: []const u8) Err!usize {
    const view = std.unicode.Utf8View.init(value) catch return error.Schema;
    var points = view.iterator();
    var count: usize = 0;
    while (points.nextCodepoint()) |codepoint| count += if (codepoint <= 0xffff) @as(usize, 1) else 2;
    return count;
}

fn hash(value: []const u8) Err![64]u8 {
    return digest.digest(value) catch return error.InvalidStatement;
}

fn text(value: Value) Err![]const u8 {
    if (value != .text or !std.unicode.utf8ValidateSlice(value.text)) return error.Schema;
    return value.text;
}

fn number(value: Value) Err!i64 {
    if (value != .integer or value.integer < 0 or value.integer > safe_integer_max) return error.Schema;
    return value.integer;
}

fn optionalNumber(value: Value) Err!?i64 {
    return if (value == .null) null else try number(value);
}

const Statements = struct { first: []const u8, after: []const u8 };
const Queries = struct {
    existing: Statements,
    clocks: Statements,
    deferreds: Statements,
    stage_clocks: []const u8,
    stage_deferreds: []const u8,
    clear_addresses: []const u8,
    remember: []const u8,
    take_sequence: []const u8,
    insert_event: []const u8,
    drop_sequence: []const u8,
    drop_seen: []const u8,
    drop_addresses: []const u8,
};
const sqlite = queries("?", "temp.");
const postgres = queries("$", "pg_temp.");

fn queries(comptime p: []const u8, comptime temporary: []const u8) Queries {
    const events = "SELECT run_id,seq,event_type,payload_json FROM flows_journal_events WHERE event_type IN (" ++
        "'flows.engine.clock-scheduled','flows.engine.clock-completed','flows.engine.deferred-completed','flows.engine.deferred-consumed')";
    const event_order = std.fmt.comptimePrint(" ORDER BY run_id,seq LIMIT {d}", .{page_size});
    const stage = temporary ++ address_table;
    return .{
        .existing = .{ .first = events ++ event_order, .after = events ++ " AND (run_id,seq)>(" ++ p ++ "1," ++ p ++ "2)" ++ event_order },
        .clocks = waitStatements(p, stage, "flows_clock_deadlines", "clock_name", "s.deferred_name,s.due_at_ms,s.completed_at_ms"),
        .deferreds = waitStatements(p, stage, "flows_deferred_completions", "deferred_name", "s.exit_json,s.metadata_json,s.completed_at_ms,s.consumed_at_ms"),
        .stage_clocks = "INSERT INTO " ++ stage ++ " SELECT execution_id,flow_name,clock_name FROM flows_clock_deadlines",
        .stage_deferreds = "INSERT INTO " ++ stage ++ " SELECT execution_id,flow_name,deferred_name FROM flows_deferred_completions",
        .clear_addresses = "DELETE FROM " ++ stage,
        .remember = "INSERT INTO " ++ temporary ++ seen_table ++ " (identity) VALUES (" ++ p ++ "1) ON CONFLICT(identity) DO NOTHING",
        .take_sequence = "INSERT INTO " ++ temporary ++ seq_table ++ " (run_id,next_seq) SELECT " ++ p ++ "1,COALESCE(MAX(seq)+2,1)" ++
            " FROM flows_journal_events WHERE run_id=" ++ p ++ "1 ON CONFLICT(run_id) DO UPDATE SET next_seq=" ++ seq_table ++
            ".next_seq+1 RETURNING next_seq-1",
        .insert_event = "INSERT INTO flows_journal_events (run_id,seq,event_id,source_id,source_seq,emitted_at_ms,event_type,payload_json,meta_json)" ++
            " VALUES (" ++ p ++ "1," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4,0," ++ p ++ "5," ++ p ++ "6," ++ p ++ "7," ++ p ++ "8)",
        .drop_sequence = "DROP TABLE " ++ temporary ++ seq_table,
        .drop_seen = "DROP TABLE " ++ temporary ++ seen_table,
        .drop_addresses = "DROP TABLE " ++ stage,
    };
}

fn waitStatements(comptime p: []const u8, comptime stage: []const u8, comptime table: []const u8, comptime name: []const u8, comptime columns: []const u8) Statements {
    // Legacy tables key flow first. Index just their addresses in execution
    // order once, and join each bounded page back to the original rows.
    const first = "WITH batch AS (SELECT execution_id,flow_name,name FROM " ++ stage;
    const order = " ORDER BY execution_id,flow_name,name" ++ std.fmt.comptimePrint(" LIMIT {d}", .{page_size});
    const joined = ") SELECT b.execution_id,b.flow_name,b.name," ++ columns ++ " FROM batch b JOIN " ++ table ++
        " s ON s.flow_name=b.flow_name AND s.execution_id=b.execution_id AND s." ++ name ++ "=b.name ORDER BY b.execution_id,b.flow_name,b.name";
    return .{
        .first = first ++ order ++ joined,
        .after = first ++ " WHERE (execution_id,flow_name,name)>(" ++ p ++ "1," ++ p ++ "2," ++ p ++ "3)" ++ order ++ joined,
    };
}
