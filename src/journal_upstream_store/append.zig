const std = @import("std");
const database = @import("../database.zig");
const model = @import("../journal/model.zig");
const crypto = @import("../crypto.zig");
const reservations = @import("reservations.zig");

const Allocator = std.mem.Allocator;
const Error = model.JournalError;
const DbError = database.DatabaseError;
const Value = database.Value;
const Transaction = database.Transaction;

/// The outer transaction owns settlement. Receipt identities can still roll back.
pub const StagedReceipt = union(enum) { accepted: model.Accepted, duplicate: model.Accepted };

pub const Settlement = struct {
    context: *const anyopaque,
    attach: *const fn (*const anyopaque, *Transaction, model.RunId, model.Fence) DbError!void,
};

pub const Options = struct {
    consensus: Consensus,
    digest: crypto.Digest,
    settlement: ?Settlement = null,
    reservations: ?*reservations.Reservations = null,
    queued_sequence: ?model.Seq = null,
    detail: ?*model.ErrorDetail = null,
};

/// A consensus guard joins the append's transaction and must serialize with its lease mutations.
pub const Consensus = struct {
    context: ?*anyopaque,
    guard: *const fn (?*anyopaque, *Transaction, model.RunId, model.OwnerId) DbError!bool,
    /// The strategy reads only the named run's lease rows.
    run_partitioned: bool = false,

    pub const sql: Consensus = .{ .context = null, .guard = sqlGuard, .run_partitioned = true };

    fn sqlGuard(_: ?*anyopaque, tx: *Transaction, id: model.RunId, owner: model.OwnerId) DbError!bool {
        if (owner.pid > model.max_timestamp) return false;
        const query = if (tx.writer.client.dialect == .postgres) postgres.guard else sqlite.guard;
        const held = try number(tx, query, &.{ .{ .text = id }, .{ .text = owner.host_id }, .{ .integer = @intCast(owner.pid) }, .{ .text = owner.nonce } });
        return held == 1;
    }
};

pub fn append(writer: *database.DurableWriter, allocator: Allocator, input: model.PreparedAppend, fence: model.Fence, options: Options) Error!model.DurableReceipt {
    var request: Request = .{ .allocator = allocator, .input = input, .fence = fence, .options = options };
    writer.writeWithOptions(.{ .context = &request, .run = Request.apply }, request.writeOptions()) catch |err| {
        return switch (err) {
            error.OutOfMemory, error.Canceled => |cause| cause,
            error.InvalidStatement => request.refusal orelse error.SinkFailed,
            else => error.SinkFailed,
        };
    };
    return request.receipt orelse error.SinkFailed;
}

pub fn inTransaction(tx: *Transaction, allocator: Allocator, input: model.PreparedAppend, fence: model.Fence, options: Options) (DbError || Error)!StagedReceipt {
    var request: Request = .{ .allocator = allocator, .input = input, .fence = fence, .options = options };
    tx.savepointWithOptions(.{ .context = &request, .run = Request.apply }, request.writeOptions()) catch |err| {
        if (err == error.InvalidStatement) {
            if (request.refusal) |cause| return cause;
        }
        return err;
    };
    const receipt = request.receipt orelse return error.InvalidTransaction;
    return switch (receipt) {
        .accepted => |saved| .{ .accepted = saved },
        .duplicate => |saved| .{ .duplicate = .{ .seq = saved.seq, .source_seq = saved.source_seq } },
    };
}

const Refusal = error{ FenceLost, InvalidEvent, IdempotencyConflict, SinkFailed, QueueOverflow, Compacted };
const Request = struct {
    allocator: Allocator,
    input: model.PreparedAppend,
    fence: model.Fence,
    options: Options,
    receipt: ?model.DurableReceipt = null,
    refusal: ?Refusal = null,

    fn writeOptions(request: *const Request) database.WriteOptions {
        return .{ .partition = if (request.fence == .unfenced or request.options.consensus.run_partitioned) request.input.run_id else null };
    }

    fn apply(context: ?*anyopaque, tx: *Transaction) DbError!void {
        const request: *Request = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        request.refusal = null;
        request.receipt = null;
        if (request.options.detail) |detail| detail.* = .{};
        const receipt = request.write(tx) catch |err| switch (err) {
            error.FenceLost, error.InvalidEvent, error.IdempotencyConflict, error.SinkFailed, error.QueueOverflow, error.Compacted => |cause| {
                request.refusal = cause;
                return error.InvalidStatement;
            },
            else => |cause| return cause,
        };
        if (receipt == .accepted) {
            if (request.options.settlement) |settlement| try settlement.attach(settlement.context, tx, request.input.run_id, request.fence);
        }
        request.receipt = receipt;
    }

    fn write(request: *const Request, tx: *Transaction) (DbError || Refusal)!model.DurableReceipt {
        const query = if (tx.writer.client.dialect == .postgres) postgres else sqlite;
        const event = request.input;
        const run: Value = .{ .text = event.run_id };
        const source: Value = .{ .text = event.source_id };
        const reserved = if (request.options.reservations) |cache| claim: {
            const run_floor = try next(tx, query.run_tail, &.{run});
            const source_floor = if (event.source_seq == null) try next(tx, query.source_tail, &.{ run, source }) else null;
            break :claim try cache.reserve(tx.writer.io, event.run_id, event.source_id, event.source_seq, .{ .seq = run_floor, .source_seq = source_floor });
        } else null;
        const consensus = request.options.consensus;
        if (request.fence == .owned and !try consensus.guard(consensus.context, tx, event.run_id, request.fence.owned)) return error.FenceLost;
        const source_seq = if (reserved) |claimed| claimed.source_seq else event.source_seq orelse try next(tx, query.source_tail, &.{ run, source });
        if (source_seq > model.max_sequence) return error.InvalidEvent;
        var arena: std.heap.ArenaAllocator = .init(request.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const event_id = model.makeEventId(scratch, event.run_id, event.source_id, source_seq) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return error.InvalidEvent,
        };
        const identity: [4]Value = .{ .{ .text = event_id }, run, source, .{ .integer = @intCast(source_seq) } };
        if (try request.duplicate(tx, scratch, query.existing, identity, source_seq)) |receipt| return receipt;

        const seq = if (request.options.queued_sequence) |provisional| rebased: {
            if (try number(tx, query.compaction_floor, &.{run})) |floor| {
                if (provisional <= floor) {
                    if (request.options.detail) |detail| detail.checkpoint_seq = floor;
                    return error.Compacted;
                }
            }
            break :rebased @max(provisional, try next(tx, query.run_tail, &.{run}));
        } else if (reserved) |claimed| claimed.seq else try next(tx, query.run_tail, &.{run});
        if (seq > model.max_sequence) return error.InvalidEvent;
        const inserted = try number(tx, query.insert, &.{
            run,                           .{ .integer = @intCast(seq) },   identity[0],
            source,                        identity[3],                     .{ .integer = @intCast(event.emitted_at_ms) },
            .{ .text = event.event_type }, .{ .text = event.payload_json }, .{ .text = event.meta_json },
        });
        if (inserted) |value| {
            if (value != seq) return error.InvalidStatement;
            return .{ .accepted = .{ .seq = seq, .source_seq = source_seq } };
        }
        return (try request.duplicate(tx, scratch, query.existing, identity, source_seq)) orelse error.InvalidEvent;
    }

    fn duplicate(request: *const Request, tx: *Transaction, scratch: Allocator, sql: []const u8, identity: [4]Value, source_seq: model.SourceSeq) (DbError || Refusal)!?model.DurableReceipt {
        var found: Existing = .{};
        const input = request.input;
        _ = try tx.execute(sql, &(identity ++ [_]Value{
            .{ .text = input.event_type }, .{ .text = input.payload_json }, .{ .text = input.meta_json },
        }), .{ .context = &found, .row = Existing.read });
        const seq = found.seq orelse return null;
        if (seq > model.max_sequence or !found.same_identity or found.ambiguous) return error.IdempotencyConflict;
        if (input.dedupe == .content) {
            if (found.has_hash) {
                const digest = try contentFingerprint(scratch, request.options.digest, input.event_type, input.payload_json, input.meta_json);
                if (!std.mem.eql(u8, &digest, &found.hash)) return error.IdempotencyConflict;
            } else if (!found.same_content) return error.IdempotencyConflict;
        }
        return .{ .duplicate = .{ .seq = seq, .source_seq = source_seq } };
    }
};

pub fn contentFingerprint(allocator: Allocator, digest: crypto.Digest, event_type: []const u8, payload: []const u8, meta: []const u8) (Allocator.Error || error{SinkFailed})![64]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    std.json.Stringify.value([_]([]const u8){ event_type, payload, meta }, .{}, &output.writer) catch return error.OutOfMemory;
    return digest.digest(output.written()) catch return error.SinkFailed;
}

const Statements = struct { guard: []const u8, source_tail: []const u8, run_tail: []const u8, compaction_floor: []const u8, existing: []const u8, insert: []const u8 };
const sqlite = statements("?");
const postgres = statements("$");

fn statements(comptime p: []const u8) Statements {
    const sql_run = "run_id = " ++ p ++ "1";
    const sql_source = sql_run ++ " AND source_id = " ++ p ++ "2";
    const sql_identity = "run_id = " ++ p ++ "2 AND source_id = " ++ p ++ "3 AND source_seq = " ++ p ++ "4";
    const matches = " WHERE event_id = " ++ p ++ "1 OR (" ++ sql_identity ++ ")";
    return .{
        .guard = "SELECT 1 FROM flows_consensus_leases WHERE " ++ sql_run ++
            " AND owner_host_id = " ++ p ++ "2 AND owner_pid = " ++ p ++ "3 AND owner_nonce = " ++ p ++ "4",
        .source_tail = "SELECT MAX(tail) FROM (SELECT MAX(source_seq) AS tail FROM flows_journal_events WHERE " ++ sql_source ++
            " UNION ALL SELECT MAX(source_seq) AS tail FROM flows_journal_dedup WHERE " ++ sql_source ++ ") AS sequences",
        .run_tail = "SELECT MAX(tail) FROM (SELECT MAX(seq) AS tail FROM flows_journal_events WHERE " ++ sql_run ++
            " UNION ALL SELECT MAX(seq) AS tail FROM flows_journal_checkpoints WHERE " ++ sql_run ++ " AND compacted_at_ms IS NOT NULL) AS sequences",
        .compaction_floor = "SELECT MAX(seq) FROM flows_journal_checkpoints WHERE " ++ sql_run ++ " AND compacted_at_ms IS NOT NULL",
        .existing = "SELECT seq, CASE WHEN " ++ sql_identity ++ " THEN 1 ELSE 0 END, CASE WHEN event_type = " ++ p ++ "5 AND payload_json = " ++ p ++ "6 AND meta_json = " ++ p ++ "7 THEN 1 ELSE 0 END, NULL FROM flows_journal_events" ++ matches ++
            " UNION ALL SELECT seq, CASE WHEN " ++ sql_identity ++ " THEN 1 ELSE 0 END, 0, CASE WHEN length(content_hash) = 64 THEN content_hash ELSE 'invalid' END FROM flows_journal_dedup" ++ matches ++
            " ORDER BY 1 ASC LIMIT 2",
        .insert = "INSERT INTO flows_journal_events (run_id,seq,event_id,source_id,source_seq,emitted_at_ms,event_type,payload_json,meta_json) VALUES (" ++
            p ++ "1," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4," ++ p ++ "5," ++ p ++ "6," ++ p ++ "7," ++ p ++ "8," ++ p ++ "9) ON CONFLICT DO NOTHING RETURNING seq",
    };
}

const Existing = struct {
    seq: ?u64 = null,
    same_identity: bool = false,
    same_content: bool = false,
    ambiguous: bool = false,
    has_hash: bool = false,
    hash: [64]u8 = undefined,

    fn read(context: ?*anyopaque, fields: []const database.Field) DbError!void {
        const found: *Existing = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (found.seq != null) {
            found.ambiguous = true;
            return;
        }
        if (fields.len != 4) return error.InvalidStatement;
        found.seq = try safeNumber(fields[0].value);
        found.same_identity = (try safeNumber(fields[1].value)) == 1;
        found.same_content = (try safeNumber(fields[2].value)) == 1;
        const hash = fields[3].value;
        found.has_hash = hash != .null;
        if (!found.has_hash) return;
        if (hash != .text or hash.text.len != found.hash.len) return error.InvalidStatement;
        @memcpy(&found.hash, hash.text);
    }
};

const Number = struct {
    value: ?u64 = null,
    seen: bool = false,

    fn read(context: ?*anyopaque, fields: []const database.Field) DbError!void {
        const result: *Number = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or result.seen) return error.InvalidStatement;
        result.seen = true;
        if (fields[0].value != .null) result.value = try safeNumber(fields[0].value);
    }
};

fn number(tx: *Transaction, query: []const u8, args: []const Value) DbError!?u64 {
    return readNumber(tx.writer, tx, query, args);
}

fn readNumber(writer: *database.DurableWriter, tx: ?*Transaction, query: []const u8, args: []const Value) DbError!?u64 {
    var result: Number = .{};
    try writer.queryScoped(tx, query, args, .{ .context = &result, .row = Number.read });
    return result.value;
}

fn next(tx: *Transaction, query: []const u8, args: []const Value) DbError!u64 {
    return if (try number(tx, query, args)) |tail| tail + 1 else 0;
}

pub fn floors(writer: *database.DurableWriter, tx: ?*Transaction, event: model.PreparedAppend) DbError!reservations.LowerBounds {
    const query = if (writer.client.dialect == .postgres) postgres else sqlite;
    const run: Value = .{ .text = event.run_id };
    const last = try readNumber(writer, tx, query.run_tail, &.{run});
    const producer = if (event.source_seq == null) try readNumber(writer, tx, query.source_tail, &.{ run, .{ .text = event.source_id } }) else null;
    return .{ .seq = if (last) |seq| seq + 1 else 0, .source_seq = if (event.source_seq == null) if (producer) |seq| seq + 1 else 0 else null };
}

fn safeNumber(value: Value) DbError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > model.max_timestamp) return error.InvalidStatement;
    return @intCast(value.integer);
}
