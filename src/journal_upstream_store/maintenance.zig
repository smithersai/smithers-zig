//! Checkpoint and compaction mutations on the pinned durable journal schema.
const std = @import("std");
const db = @import("../database.zig");
const model = @import("../journal/model.zig");
const crypto = @import("../crypto.zig");
const append = @import("append.zig");

const Allocator = std.mem.Allocator;
const Error = model.JournalError;
const DbError = db.DatabaseError;
const Tx = db.Transaction;
const Value = db.Value;
const Refusal = error{ FenceLost, CheckpointInvalid, ReaderBehind, DecodeFailed, ReadFailed, SinkFailed };

/// Runs within the writer lease. A tracker must exclude new local readers for
/// this run through compact's return and obey the writer's lock order.
pub const ReaderGuard = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, std.Io, model.RunId, model.Seq) DbError!bool,

    /// Explicit choice for an adapter with no tracked in-process readers.
    pub const none: ReaderGuard = .{ .context = null, .check = allow };

    fn allow(_: ?*anyopaque, _: std.Io, _: model.RunId, _: model.Seq) DbError!bool {
        return true;
    }
};

pub const Retirement = struct {
    allocator: Allocator,
    readers: ReaderGuard,
    digest: crypto.Digest,
    max_events: usize,
    max_row_bytes: usize,
    page_rows: usize,
};

pub fn checkpoint(writer: *db.DurableWriter, tx: ?*Tx, allocator: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, consensus: append.Consensus, now: model.TimestampMs, detail: ?*model.ErrorDetail) (DbError || Error)!model.Checkpoint {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const run = try arena.allocator().dupe(u8, options.run_id);
    const state = try arena.allocator().dupe(u8, options.state_json);
    var request: Mutation = .{
        .run = run,
        .owner = owner,
        .consensus = consensus,
        .now = now,
        .detail = detail,
        .action = .{ .checkpoint = .{ .seq = options.seq, .json = state } },
    };
    try request.perform(writer, tx);
    return .{ .arena = arena, .run_id = run, .seq = options.seq, .state_json = state, .created_at_ms = now };
}

pub fn compact(writer: *db.DurableWriter, options: model.CompactOptions, owner: model.OwnerId, consensus: append.Consensus, now: model.TimestampMs, retirement: Retirement, detail: ?*model.ErrorDetail) Error!model.Compacted {
    var request: Mutation = .{
        .run = options.run_id,
        .owner = owner,
        .consensus = consensus,
        .now = now,
        .detail = detail,
        .action = .{ .compact = .{ .up_to = options.up_to, .retirement = retirement } },
    };
    request.perform(writer, null) catch |err| return mapWriteError(err);
    return request.compacted orelse error.SinkFailed;
}

pub fn checkpointAndCompact(writer: *db.DurableWriter, snapshot: model.CheckpointOptions, owner: model.OwnerId, consensus: append.Consensus, now: model.TimestampMs, retirement: Retirement) Error!void {
    var request: Mutation = .{
        .run = snapshot.run_id,
        .owner = owner,
        .consensus = consensus,
        .now = now,
        .detail = null,
        .action = .{ .checkpoint = .{ .seq = snapshot.seq, .json = snapshot.state_json, .retirement = retirement } },
    };
    request.perform(writer, null) catch |err| return mapWriteError(err);
}

pub fn count(writer: *db.DurableWriter, run: model.RunId) Error!u64 {
    const sql = if (writer.client.dialect == .postgres) pg_queries else sqlite_queries;
    return (try readNumber(writer, sql.count, &.{.{ .text = run }})) orelse error.ReadFailed;
}

pub fn candidate(writer: *db.DurableWriter, run: model.RunId, limit: u32) Error!?model.Seq {
    const sql = if (writer.client.dialect == .postgres) pg_queries else sqlite_queries;
    return readNumber(writer, sql.candidate, &.{ .{ .text = run }, .{ .integer = @as(i64, limit) + 1 } });
}

fn readNumber(writer: *db.DurableWriter, sql: []const u8, args: []const Value) Error!?u64 {
    var value: Scalar = .{};
    writer.query(sql, args, .{ .context = &value, .row = Scalar.read }) catch |err| return switch (err) {
        error.OutOfMemory, error.Canceled => |cause| cause,
        else => error.ReadFailed,
    };
    if (!value.seen) return error.ReadFailed;
    return value.value;
}

pub fn mapWriteError(err: (DbError || Error)) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.FenceLost, error.CheckpointInvalid, error.ReaderBehind, error.DecodeFailed, error.ReadFailed, error.InvalidEvent => |cause| cause,
        else => error.SinkFailed,
    };
}

const Mutation = struct {
    run: model.RunId,
    owner: model.OwnerId,
    consensus: append.Consensus,
    now: model.TimestampMs,
    detail: ?*model.ErrorDetail,
    action: union(enum) {
        checkpoint: struct { seq: model.Seq, json: []const u8, retirement: ?Retirement = null },
        compact: struct { up_to: ?model.Seq, retirement: Retirement },
    },
    refusal: ?Refusal = null,
    compacted: ?model.Compacted = null,

    fn perform(request: *Mutation, writer: *db.DurableWriter, tx: ?*Tx) (DbError || Refusal)!void {
        const op: db.Body = .{ .context = request, .run = apply };
        const options: db.WriteOptions = .{ .partition = if (request.consensus.run_partitioned) request.run else null };
        const result = if (tx) |scope| scope.savepointWithOptions(op, options) else writer.writeWithOptions(op, options);
        result catch |err| {
            if (err == error.InvalidStatement) {
                if (request.refusal) |cause| return cause;
            }
            return err;
        };
    }

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const request: *Mutation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        request.refusal = null;
        request.compacted = null;
        if (request.detail) |out| out.* = .{};
        request.write(tx) catch |err| switch (err) {
            error.FenceLost, error.CheckpointInvalid, error.ReaderBehind, error.DecodeFailed, error.ReadFailed, error.SinkFailed => |cause| {
                request.refusal = cause;
                return error.InvalidStatement;
            },
            else => |cause| return cause,
        };
    }

    fn write(request: *Mutation, tx: *Tx) (DbError || Refusal)!void {
        if (!try request.consensus.guard(request.consensus.context, tx, request.run, request.owner)) return error.FenceLost;
        const sql = if (tx.writer.client.dialect == .postgres) pg_queries else sqlite_queries;
        const run: Value = .{ .text = request.run };
        switch (request.action) {
            .checkpoint => |save| {
                const target: [2]Value = .{ run, .{ .integer = @intCast(save.seq) } };
                const existing = if (save.retirement != null) try findTarget(tx, sql, run, save.seq) else null;
                if (existing) |checkpoint_value| if (checkpoint_value.compacted) return;
                if (save.retirement) |options| {
                    if (!try options.readers.check(options.readers.context, tx.writer.io, request.run, save.seq)) return error.ReaderBehind;
                }
                if (try scalar(tx, sql.entry, &target) == null) return error.CheckpointInvalid;
                if (try scalar(tx, sql.floor, &.{run})) |floor| {
                    if (save.seq <= floor) {
                        if (request.detail) |out| out.checkpoint_seq = floor;
                        return error.CheckpointInvalid;
                    }
                }
                if (existing == null) {
                    const saved = try scalar(tx, sql.save, &.{ target[0], target[1], .{ .text = save.json }, .{ .integer = @intCast(request.now) } });
                    if (saved != save.seq) return error.CheckpointInvalid;
                }
                if (save.retirement) |options| _ = try retire(tx, sql, run, save.seq, request.now, options);
            },
            .compact => |trim| {
                const selected = (try findTarget(tx, sql, run, trim.up_to)) orelse return error.CheckpointInvalid;
                if (selected.compacted) {
                    request.compacted = .{ .checkpoint_seq = selected.seq, .deleted = 0 };
                    return;
                }
                if (try scalar(tx, sql.floor, &.{run})) |floor| {
                    if (selected.seq <= floor) {
                        if (request.detail) |out| out.checkpoint_seq = floor;
                        return error.CheckpointInvalid;
                    }
                }
                if (!try trim.retirement.readers.check(trim.retirement.readers.context, tx.writer.io, request.run, selected.seq)) {
                    if (request.detail) |out| out.checkpoint_seq = selected.seq;
                    return error.ReaderBehind;
                }
                if (try scalar(tx, sql.entry, &.{ run, .{ .integer = @intCast(selected.seq) } }) == null) return error.CheckpointInvalid;
                const removed = try retire(tx, sql, run, selected.seq, request.now, trim.retirement);
                request.compacted = .{ .checkpoint_seq = selected.seq, .deleted = removed };
            },
        }
    }
};

pub fn latest(writer: *db.DurableWriter, allocator: Allocator, run: model.RunId, max_state_bytes: usize) Error!?model.Checkpoint {
    const sql = if (writer.client.dialect == .postgres) pg_queries else sqlite_queries;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var selected: Latest = .{ .allocator = arena.allocator(), .run = run };
    writer.query(sql.latest, &.{ .{ .text = run }, .{ .integer = @intCast(max_state_bytes) } }, .{ .context = &selected, .row = Latest.read }) catch |err| return switch (err) {
        error.OutOfMemory, error.Canceled => |cause| cause,
        else => selected.issue orelse error.ReadFailed,
    };
    var checkpoint_value = selected.checkpoint orelse {
        arena.deinit();
        return null;
    };
    checkpoint_value.arena = arena;
    return checkpoint_value;
}

const Latest = struct {
    allocator: Allocator,
    run: model.RunId,
    checkpoint: ?model.Checkpoint = null,
    issue: ?error{ ReadFailed, DecodeFailed } = null,

    fn read(context: ?*anyopaque, row: []const db.Field) DbError!void {
        const state: *Latest = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 5 or state.checkpoint != null) return error.InvalidStatement;
        if (row[2].value == .null) {
            state.issue = error.ReadFailed;
            return error.InvalidStatement;
        }
        state.checkpoint = state.decode(row) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DecodeFailed => {
                state.issue = error.DecodeFailed;
                return error.InvalidStatement;
            },
        };
    }

    fn decode(state: Latest, row: []const db.Field) (Allocator.Error || error{DecodeFailed})!model.Checkpoint {
        const run = text(row[0].value) orelse return error.DecodeFailed;
        const seq = uint(row[1].value, model.max_sequence) orelse return error.DecodeFailed;
        const json = text(row[2].value) orelse return error.DecodeFailed;
        const created = uint(row[3].value, model.max_timestamp) orelse return error.DecodeFailed;
        const compacted = if (row[4].value == .null) null else uint(row[4].value, model.max_timestamp) orelse return error.DecodeFailed;
        if (!std.mem.eql(u8, run, state.run) or !try std.json.validate(state.allocator, json)) return error.DecodeFailed;
        return .{
            .arena = undefined,
            .run_id = try state.allocator.dupe(u8, run),
            .seq = seq,
            .state_json = try state.allocator.dupe(u8, json),
            .created_at_ms = created,
            .compacted_at_ms = compacted,
        };
    }
};

const Target = struct {
    seq: model.Seq,
    compacted: bool,
};

const TargetRow = struct {
    value: ?Target = null,

    fn read(context: ?*anyopaque, row: []const db.Field) DbError!void {
        const target: *TargetRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 2 or target.value != null) return error.InvalidStatement;
        target.value = .{
            .seq = uint(row[0].value, model.max_sequence) orelse return error.InvalidStatement,
            .compacted = row[1].value != .null,
        };
    }
};

fn findTarget(tx: *Tx, sql: Queries, run: Value, seq: ?model.Seq) DbError!?Target {
    var found: TargetRow = .{};
    const sink: db.RowSink = .{ .context = &found, .row = TargetRow.read };
    if (seq) |value| {
        _ = try tx.execute(sql.at, &.{ run, .{ .integer = @intCast(value) } }, sink);
    } else {
        _ = try tx.execute(sql.newest, &.{run}, sink);
    }
    return found.value;
}

fn retire(tx: *Tx, sql: Queries, run: Value, cutoff: model.Seq, now: model.TimestampMs, options: Retirement) (DbError || Refusal)!usize {
    const end: Value = .{ .integer = @intCast(cutoff) };
    const target = [_]Value{ run, end };
    const total = (try scalar(tx, sql.doomed, &.{ run, end, .{ .integer = @intCast(options.max_events + 1) } })) orelse return error.SinkFailed;
    if (total > options.max_events) return error.SinkFailed;

    var retained: usize = 0;
    var after: i64 = -1;
    while (retained < total) {
        var arena: std.heap.ArenaAllocator = .init(options.allocator);
        defer arena.deinit();
        var entries: Retiring = .{ .arena = arena.allocator() };
        _ = try tx.execute(sql.retiring, &.{ run, end, .{ .integer = after }, .{ .integer = @intCast(options.page_rows) }, .{ .integer = @intCast(options.max_row_bytes) } }, .{ .context = &entries, .row = Retiring.read });
        if (entries.oversized) return error.ReadFailed;
        if (entries.rows.items.len == 0 or entries.rows.items.len > total - retained) return error.SinkFailed;
        for (entries.rows.items) |entry| {
            if (entry.seq <= after or entry.seq >= @as(i64, @intCast(cutoff))) return error.DecodeFailed;
            const content = try append.contentFingerprint(arena.allocator(), options.digest, entry.event_type, entry.payload, entry.meta);
            const saved = try scalar(tx, sql.retain, &.{
                run, .{ .text = entry.source }, .{ .integer = entry.source_seq }, .{ .text = entry.event_id }, .{ .integer = entry.seq }, .{ .text = &content },
            });
            if (saved != @as(u64, @intCast(entry.seq))) return error.SinkFailed;
            after = entry.seq;
            retained += 1;
        }
    }
    if (try tx.execute(sql.erase_events, &target, null) != retained) return error.SinkFailed;
    _ = try tx.execute(sql.erase_checkpoints, &target, null);
    if (try scalar(tx, sql.mark, &.{ run, end, .{ .integer = @intCast(now) } }) != cutoff) return error.CheckpointInvalid;
    return retained;
}

const Retiring = struct {
    const Row = struct {
        seq: i64,
        event_id: []const u8,
        source: []const u8,
        source_seq: i64,
        event_type: []const u8,
        payload: []const u8,
        meta: []const u8,
    };

    arena: Allocator,
    rows: std.ArrayList(Row) = .empty,
    oversized: bool = false,

    fn read(context: ?*anyopaque, row: []const db.Field) DbError!void {
        const page: *Retiring = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 7) return error.InvalidStatement;
        if (row[1].value == .null) {
            page.oversized = true;
            return;
        }
        const bytes = page.arena;
        try page.rows.append(bytes, .{
            .seq = @intCast(uint(row[0].value, model.max_sequence) orelse return error.InvalidStatement),
            .event_id = try bytes.dupe(u8, text(row[1].value) orelse return error.InvalidStatement),
            .source = try bytes.dupe(u8, text(row[2].value) orelse return error.InvalidStatement),
            .source_seq = @intCast(uint(row[3].value, model.max_sequence) orelse return error.InvalidStatement),
            .event_type = try bytes.dupe(u8, text(row[4].value) orelse return error.InvalidStatement),
            .payload = try bytes.dupe(u8, text(row[5].value) orelse return error.InvalidStatement),
            .meta = try bytes.dupe(u8, text(row[6].value) orelse return error.InvalidStatement),
        });
    }
};

const Queries = struct {
    entry: []const u8,
    floor: []const u8,
    count: []const u8,
    candidate: []const u8,
    save: []const u8,
    latest: []const u8,
    at: []const u8,
    newest: []const u8,
    doomed: []const u8,
    retiring: []const u8,
    retain: []const u8,
    erase_events: []const u8,
    erase_checkpoints: []const u8,
    mark: []const u8,
};
const sqlite_queries = queries(.sqlite);
const pg_queries = queries(.postgres);

fn queries(comptime backend: db.Dialect) Queries {
    const p = if (backend == .postgres) "$" else "?";
    const for_run = " WHERE run_id = " ++ p ++ "1";
    const at_seq = for_run ++ " AND seq = " ++ p ++ "2";
    const before_seq = for_run ++ " AND seq < " ++ p ++ "2";
    const target = "SELECT seq, compacted_at_ms FROM flows_journal_checkpoints";
    const floor = "SELECT MAX(seq) FROM flows_journal_checkpoints" ++ for_run ++ " AND compacted_at_ms IS NOT NULL";
    const row_width = width(backend, "event_id") ++ " + " ++ width(backend, "source_id") ++ " + " ++ width(backend, "event_type") ++
        " + " ++ width(backend, "payload_json") ++ " + " ++ width(backend, "meta_json");
    return .{
        .entry = "SELECT 1 FROM flows_journal_events" ++ at_seq,
        .floor = floor,
        .count = "SELECT COUNT(*) FROM flows_journal_events" ++ for_run,
        .candidate = "SELECT MAX(seq) FROM (SELECT seq FROM flows_journal_events" ++ for_run ++ " ORDER BY seq ASC LIMIT " ++ p ++ "2) AS bounded WHERE seq > COALESCE((" ++ floor ++ "), -1)",
        .save = "INSERT INTO flows_journal_checkpoints (run_id,seq,state_json,created_at_ms) VALUES (" ++ p ++ "1," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4) " ++
            "ON CONFLICT (run_id,seq) DO UPDATE SET state_json=excluded.state_json, created_at_ms=excluded.created_at_ms " ++
            "WHERE flows_journal_checkpoints.compacted_at_ms IS NULL RETURNING seq",
        .latest = "SELECT run_id,seq,CASE WHEN " ++ width(backend, "state_json") ++ " <= " ++ p ++ "2 THEN state_json ELSE NULL END," ++
            "created_at_ms,compacted_at_ms FROM flows_journal_checkpoints" ++ for_run ++ " ORDER BY seq DESC LIMIT 1",
        .at = target ++ at_seq,
        .newest = target ++ for_run ++ " ORDER BY seq DESC LIMIT 1",
        .doomed = "SELECT COUNT(*) FROM (SELECT 1 FROM flows_journal_events" ++ before_seq ++ " LIMIT " ++ p ++ "3) AS bounded",
        .retiring = "SELECT retiring.seq, event.event_id,event.source_id,event.source_seq,event.event_type,event.payload_json,event.meta_json FROM " ++
            "(SELECT seq," ++ row_width ++ " AS byte_count FROM flows_journal_events" ++ before_seq ++ " AND seq > " ++ p ++ "3 ORDER BY seq ASC LIMIT " ++ p ++ "4) AS retiring " ++
            "LEFT JOIN flows_journal_events AS event ON retiring.byte_count <= " ++ p ++ "5 AND event.run_id = " ++ p ++ "1 AND event.seq = retiring.seq ORDER BY retiring.seq ASC",
        .retain = "INSERT INTO flows_journal_dedup (run_id,source_id,source_seq,event_id,seq,content_hash) VALUES (" ++ p ++ "1," ++ p ++ "2," ++
            p ++ "3," ++ p ++ "4," ++ p ++ "5," ++ p ++ "6) RETURNING seq",
        .erase_events = "DELETE FROM flows_journal_events" ++ before_seq,
        .erase_checkpoints = "DELETE FROM flows_journal_checkpoints" ++ before_seq,
        .mark = "UPDATE flows_journal_checkpoints SET compacted_at_ms=" ++ p ++ "3" ++ at_seq ++ " AND compacted_at_ms IS NULL RETURNING seq",
    };
}

fn width(comptime backend: db.Dialect, comptime name: []const u8) []const u8 {
    return if (backend == .postgres) "CAST(octet_length(" ++ name ++ ") AS BIGINT)" else "length(CAST(" ++ name ++ " AS BLOB))";
}

const Scalar = struct {
    value: ?u64 = null,
    seen: bool = false,

    fn read(context: ?*anyopaque, row: []const db.Field) DbError!void {
        const result: *Scalar = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 1 or result.seen) return error.InvalidStatement;
        result.seen = true;
        if (row[0].value != .null) result.value = uint(row[0].value, model.max_timestamp) orelse return error.InvalidStatement;
    }
};

fn scalar(tx: *Tx, sql: []const u8, args: []const Value) DbError!?u64 {
    var value: Scalar = .{};
    _ = try tx.execute(sql, args, .{ .context = &value, .row = Scalar.read });
    return value.value;
}

fn uint(value: Value, limit: u64) ?u64 {
    if (value != .integer or value.integer < 0 or value.integer > limit) return null;
    return @intCast(value.integer);
}

fn text(value: Value) ?[]const u8 {
    if (value != .text or !std.unicode.utf8ValidateSlice(value.text)) return null;
    return value.text;
}
