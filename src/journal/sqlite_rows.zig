//! SQLite journal operations inside a caller-owned exclusive transaction.
const std = @import("std");
const db = @import("../database.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Error = model.JournalError;
pub const columns = "run_id, seq, event_id, source_id, source_seq, emitted_at_ms, event_type, payload_json, meta_json";

pub const Rows = struct {
    tx: *db.Transaction,
    db_error: ?db.DatabaseError = null,

    pub fn execute(rows: *Rows, sql: []const u8, args: []const db.Value, reader: ?db.RowSink, fallback: Error) Error!u64 {
        return rows.tx.execute(sql, args, reader) catch |err| {
            rows.db_error = err;
            return mapError(err, fallback);
        };
    }

    pub fn maximum(rows: *Rows, sql: []const u8, args: []const db.Value, fallback: Error) Error!?u64 {
        var reader: NumberReader = .{};
        _ = try rows.execute(sql, args, .{ .context = &reader, .row = NumberReader.read }, fallback);
        return reader.value;
    }

    pub fn floor(rows: *Rows, id: model.RunId) Error!?model.Seq {
        return rows.maximum("SELECT MAX(seq) FROM flows_journal_checkpoints WHERE run_id = ?1 AND compacted_at_ms IS NOT NULL", &.{.{ .text = id }}, error.ReadFailed);
    }

    pub fn tail(rows: *Rows, id: model.RunId, fallback: Error) Error!?model.Seq {
        return rows.maximum("SELECT MAX(seq) FROM flows_journal_events WHERE run_id = ?1 UNION ALL " ++
            "SELECT MAX(seq) FROM flows_journal_checkpoints WHERE run_id = ?1 AND compacted_at_ms IS NOT NULL", &.{.{ .text = id }}, fallback);
    }

    pub fn append(rows: *Rows, allocator: Allocator, event: model.PreparedAppend, fingerprint: ?model.Fingerprint) Error!model.DurableReceipt {
        const source_seq = event.source_seq orelse blk: {
            const high = try rows.maximum("SELECT MAX(source_seq) FROM flows_journal_events WHERE run_id = ?1 AND source_id = ?2 UNION ALL " ++
                "SELECT MAX(source_seq) FROM flows_journal_dedup WHERE run_id = ?1 AND source_id = ?2", &.{ .{ .text = event.run_id }, .{ .text = event.source_id } }, error.SinkFailed);
            break :blk if (high) |previous| previous + 1 else 0;
        };
        if (source_seq > model.max_sequence) return error.InvalidEvent;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const id = try model.makeEventId(scratch, event.run_id, event.source_id, source_seq);
        const known = try rows.existing(scratch, id, event.run_id, event.source_id, source_seq, error.ReadFailed);
        if (known.seq) |saved| {
            if (event.dedupe == .content) try known.compare(event, fingerprint orelse return error.SinkFailed);
            return .{ .duplicate = .{ .seq = saved, .source_seq = source_seq } };
        }
        return rows.insert(event, id, source_seq);
    }

    pub fn existing(rows: *Rows, allocator: Allocator, id: []const u8, run_id: model.RunId, source_id: model.SourceId, source_seq: model.Seq, fallback: Error) Error!Existing {
        const identity: []const db.Value = &.{ .{ .text = id }, .{ .text = run_id }, .{ .text = source_id }, .{ .integer = @intCast(source_seq) } };
        var known: Existing = .{ .allocator = allocator };
        const match = " WHERE event_id = ?1 OR (run_id = ?2 AND source_id = ?3 AND source_seq = ?4)";
        _ = try rows.execute("SELECT seq, event_type, payload_json, meta_json, NULL FROM flows_journal_events" ++ match ++
            " UNION ALL SELECT seq, NULL, NULL, NULL, content_hash FROM flows_journal_dedup" ++ match ++
            " ORDER BY 1 ASC LIMIT 1", identity, .{ .context = &known, .row = Existing.read }, fallback);
        return known;
    }

    pub fn insert(rows: *Rows, event: model.PreparedAppend, id: []const u8, source_seq: model.SourceSeq) Error!model.DurableReceipt {
        const sequence = if (try rows.tail(event.run_id, error.SinkFailed)) |prior| prior + 1 else 0;
        if (sequence > model.max_sequence) return error.SequenceConflict;
        const changed = try rows.execute("INSERT INTO flows_journal_events (" ++ columns ++ ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", &.{
            .{ .text = event.run_id },     .{ .integer = @intCast(sequence) },   .{ .text = id },
            .{ .text = event.source_id },  .{ .integer = @intCast(source_seq) }, .{ .integer = @intCast(event.emitted_at_ms) },
            .{ .text = event.event_type }, .{ .text = event.payload_json },      .{ .text = event.meta_json },
        }, null, error.SinkFailed);
        if (changed != 1) return error.SequenceConflict;
        return .{ .accepted = .{ .seq = sequence, .source_seq = source_seq } };
    }

    pub fn page(rows: *Rows, allocator: Allocator, options: model.EntriesOptions, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
        const compacted = try rows.floor(options.run_id);
        return rows.pageFrom(allocator, options, compacted, detail);
    }

    pub fn pageFrom(rows: *Rows, allocator: Allocator, options: model.EntriesOptions, compacted: ?model.Seq, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
        try options.validate();
        if (options.order == .asc) try checkFloor(compacted, options.after, detail);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var args: std.ArrayList(db.Value) = .empty;
        try args.appendSlice(scratch, &.{ .{ .text = options.run_id }, .{ .integer = if (options.after) |seq| @intCast(seq) else -1 } });
        var query: std.Io.Writer.Allocating = .init(scratch);
        defer query.deinit();
        query.writer.writeAll("SELECT " ++ columns ++ " FROM flows_journal_events WHERE run_id = ? AND seq > ?") catch return error.OutOfMemory;
        if (options.event_types) |types| {
            query.writer.writeAll(" AND event_type IN (") catch return error.OutOfMemory;
            for (types, 0..) |event_type, index| {
                query.writer.writeAll(if (index == 0) "?" else ", ?") catch return error.OutOfMemory;
                try args.append(scratch, .{ .text = event_type });
            }
            query.writer.writeByte(')') catch return error.OutOfMemory;
        }
        query.writer.writeAll(if (options.order == .asc) " ORDER BY seq ASC LIMIT ?" else " ORDER BY seq DESC LIMIT ?") catch return error.OutOfMemory;
        try args.append(scratch, .{ .integer = @intCast(options.limit + 1) });
        var reader: PageReader = .{ .allocator = scratch };
        _ = try rows.execute(query.written(), args.items, .{ .context = &reader, .row = PageReader.read }, error.ReadFailed);
        const more = reader.rows.items.len > options.limit;
        if (options.order == .desc and !more) try checkFloor(compacted, options.after, detail);
        return .{ .arena = arena, .entries = reader.rows.items[0..@min(reader.rows.items.len, options.limit)], .has_more = more };
    }

    pub fn checkPoint(rows: *Rows, allocator: Allocator, options: model.CheckpointOptions, now: model.TimestampMs, detail: ?*model.ErrorDetail) Error!model.Checkpoint {
        if (try rows.floor(options.run_id)) |compacted| {
            if (options.seq <= compacted) {
                if (detail) |out| out.checkpoint_seq = compacted;
                return error.CheckpointInvalid;
            }
        }
        const id: []const db.Value = &.{ .{ .text = options.run_id }, .{ .integer = @intCast(options.seq) } };
        if (try rows.maximum("SELECT seq FROM flows_journal_events WHERE run_id = ?1 AND seq = ?2", id, error.ReadFailed) == null) return error.CheckpointInvalid;
        const written = try rows.execute("INSERT INTO flows_journal_checkpoints (run_id, seq, state_json, created_at_ms) VALUES (?1, ?2, ?3, ?4) " ++
            "ON CONFLICT(run_id, seq) DO UPDATE SET state_json = excluded.state_json, created_at_ms = excluded.created_at_ms WHERE compacted_at_ms IS NULL", &.{
            id[0], id[1], .{ .text = options.state_json }, .{ .integer = @intCast(now) },
        }, null, error.SinkFailed);
        if (written != 1) return error.CheckpointInvalid;
        return (try rows.checkpointAt(allocator, options.run_id, options.seq)) orelse error.CheckpointInvalid;
    }

    pub fn checkpointAt(rows: *Rows, allocator: Allocator, id: model.RunId, seq: ?model.Seq) Error!?model.Checkpoint {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var reader: CheckpointReader = .{ .arena = &arena };
        const select = "SELECT run_id, seq, state_json, created_at_ms, compacted_at_ms FROM flows_journal_checkpoints WHERE run_id = ?1";
        const sink: db.RowSink = .{ .context = &reader, .row = CheckpointReader.read };
        if (seq) |value| {
            _ = try rows.execute(select ++ " AND seq = ?2", &.{ .{ .text = id }, .{ .integer = @intCast(value) } }, sink, error.ReadFailed);
        } else {
            _ = try rows.execute(select ++ " ORDER BY seq DESC LIMIT 1", &.{.{ .text = id }}, sink, error.ReadFailed);
        }
        var result = reader.value orelse {
            arena.deinit();
            return null;
        };
        result.arena = arena;
        return result;
    }

    pub fn retire(rows: *Rows, allocator: Allocator, checkpoint: model.Checkpoint, now: model.TimestampMs, fingerprint: model.Fingerprint) Error!model.Compacted {
        const id = checkpoint.run_id;
        const seq: i64 = @intCast(checkpoint.seq);
        var deleted: usize = 0;
        while (true) {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            const scratch = arena.allocator();
            var reader: PageReader = .{ .allocator = scratch };
            _ = try rows.execute("SELECT " ++ columns ++ " FROM flows_journal_events WHERE run_id = ?1 AND seq < ?2 ORDER BY seq ASC LIMIT 16", &.{ .{ .text = id }, .{ .integer = seq } }, .{ .context = &reader, .row = PageReader.read }, error.ReadFailed);
            if (reader.rows.items.len == 0) break;
            for (reader.rows.items) |entry| {
                const fingerprint_bytes = try fingerprint.hash(scratch, entry.event_type, entry.payload_json, entry.meta_json);
                const hex = std.fmt.bytesToHex(fingerprint_bytes, .lower);
                const kept = try rows.execute("INSERT INTO flows_journal_dedup (run_id, source_id, source_seq, event_id, seq, content_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", &.{
                    .{ .text = id }, .{ .text = entry.source_id }, .{ .integer = @intCast(entry.source_seq) }, .{ .text = entry.event_id }, .{ .integer = @intCast(entry.seq) }, .{ .text = &hex },
                }, null, error.SinkFailed);
                if (kept != 1) return error.SequenceConflict;
            }
            const through = reader.rows.items[reader.rows.items.len - 1].seq;
            const removed = try rows.execute("DELETE FROM flows_journal_events WHERE run_id = ?1 AND seq <= ?2", &.{ .{ .text = id }, .{ .integer = @intCast(through) } }, null, error.SinkFailed);
            if (removed != reader.rows.items.len) return error.SequenceConflict;
            deleted = std.math.add(usize, deleted, @intCast(removed)) catch return error.SequenceConflict;
        }
        const marked = try rows.execute("UPDATE flows_journal_checkpoints SET compacted_at_ms = ?3 WHERE run_id = ?1 AND seq = ?2 AND compacted_at_ms IS NULL", &.{
            .{ .text = id }, .{ .integer = seq }, .{ .integer = @intCast(now) },
        }, null, error.SinkFailed);
        if (marked != 1) return error.CheckpointInvalid;
        _ = try rows.execute("DELETE FROM flows_journal_checkpoints WHERE run_id = ?1 AND seq < ?2", &.{ .{ .text = id }, .{ .integer = seq } }, null, error.SinkFailed);
        return .{ .checkpoint_seq = checkpoint.seq, .deleted = deleted };
    }
};

pub fn checkFloor(floor: ?model.Seq, after: ?model.Seq, detail: ?*model.ErrorDetail) Error!void {
    const boundary = floor orelse return;
    if (!behind(after, boundary)) return;
    if (detail) |out| out.checkpoint_seq = boundary;
    return error.Compacted;
}

pub fn behind(after: ?model.Seq, floor: model.Seq) bool {
    return (if (after) |sequence| sequence + 1 else 0) < floor;
}

pub fn mapError(err: db.DatabaseError, fallback: Error) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |preserved| preserved,
        else => fallback,
    };
}

pub const Existing = struct {
    allocator: Allocator,
    seq: ?model.Seq = null,
    event_type: []const u8 = "",
    payload: []const u8 = "",
    meta: []const u8 = "",
    hash: ?[]const u8 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const record: *Existing = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 5 or record.seq != null) return error.InvalidStatement;
        record.seq = try number(fields[0].value);
        if (fields[4].value != .null) {
            record.hash = try record.allocator.dupe(u8, try text(fields[4].value));
            return;
        }
        record.event_type = try record.allocator.dupe(u8, try text(fields[1].value));
        record.payload = try record.allocator.dupe(u8, try text(fields[2].value));
        record.meta = try record.allocator.dupe(u8, try text(fields[3].value));
    }

    fn compare(existing: Existing, event: model.PreparedAppend, fingerprint: model.Fingerprint) Error!void {
        if (existing.hash) |hash| {
            const digest = try fingerprint.hash(existing.allocator, event.event_type, event.payload_json, event.meta_json);
            if (!std.mem.eql(u8, hash, &std.fmt.bytesToHex(digest, .lower))) return error.IdempotencyConflict;
            return;
        }
        if (!std.mem.eql(u8, existing.event_type, event.event_type) or !std.mem.eql(u8, existing.payload, event.payload_json) or
            !std.mem.eql(u8, existing.meta, event.meta_json)) return error.IdempotencyConflict;
    }
};

const NumberReader = struct {
    value: ?u64 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *NumberReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1) return error.InvalidStatement;
        if (fields[0].value != .null) reader.value = @max(reader.value orelse 0, try number(fields[0].value));
    }
};

const PageReader = struct {
    allocator: Allocator,
    rows: std.ArrayList(model.Entry) = .empty,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *PageReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 9) return error.InvalidStatement;
        const entry: model.Entry = .{
            .run_id = try text(fields[0].value),
            .seq = try number(fields[1].value),
            .event_id = try text(fields[2].value),
            .source_id = try text(fields[3].value),
            .source_seq = try number(fields[4].value),
            .emitted_at_ms = try number(fields[5].value),
            .event_type = try text(fields[6].value),
            .payload_json = try text(fields[7].value),
            .meta_json = try text(fields[8].value),
        };
        try reader.rows.append(reader.allocator, try entry.clone(reader.allocator));
    }
};

const CheckpointReader = struct {
    arena: *std.heap.ArenaAllocator,
    value: ?model.Checkpoint = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *CheckpointReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 5 or reader.value != null) return error.InvalidStatement;
        const allocator = reader.arena.allocator();
        reader.value = .{
            .arena = undefined,
            .run_id = try allocator.dupe(u8, try text(fields[0].value)),
            .seq = try number(fields[1].value),
            .state_json = try allocator.dupe(u8, try text(fields[2].value)),
            .created_at_ms = try number(fields[3].value),
            .compacted_at_ms = if (fields[4].value == .null) null else try number(fields[4].value),
        };
    }
};

fn number(value: db.Value) db.DatabaseError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > model.max_timestamp) return error.InvalidStatement;
    return @intCast(value.integer);
}

fn text(value: db.Value) db.DatabaseError![]const u8 {
    if (value != .text) return error.InvalidStatement;
    return value.text;
}
