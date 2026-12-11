//! Journal suffix archival and the generation evidence used during rewind recovery.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store.zig");
const attempts = @import("../attempt_store.zig");
const travel = @import("../time_travel.zig");
const migrations = @import("archive_migrations.zig");
const sql = @import("rewind_store.zig").sql;

const Allocator = std.mem.Allocator;
const Error = travel.TimeTravelError;
const max_safe_integer = travel.max_safe_integer;

pub const Tail = struct {
    seq: journal.Seq,
    event_id: []const u8,

    fn equal(left: ?Tail, right: ?Tail) bool {
        const a = left orelse return right == null;
        const b = right orelse return false;
        return a.seq == b.seq and std.mem.eql(u8, a.event_id, b.event_id);
    }
};

pub const History = struct {
    generation: u64 = 0,
    after_seq: ?i64 = null,
    tail: ?Tail = null,
};

pub const ObservedHistory = struct {
    allocator: Allocator,
    value: History,

    pub fn deinit(observed: *ObservedHistory) void {
        if (observed.value.tail) |record| observed.allocator.free(record.event_id);
        observed.* = undefined;
    }
};

pub const ArchiveRequest = struct {
    position: travel.Position,
    observed: History,
    owner: runs.OwnerId,
    max_history_entries: usize = travel.default_max_history_entries,
};

pub const ArchiveSuffix = struct {
    archived: u64,
    previous_generation: u64,
    generation: u64,
};

pub const SqlJournalArchive = struct {
    writer: *db.DurableWriter,
    clock: runs.Clock,
    fence: attempts.RunFence,

    pub fn initialize(store: SqlJournalArchive) Error!void {
        store.writer.write(.{ .context = null, .run = migrations.initialize }) catch |err| return fromDatabase(err);
    }

    pub fn observe(store: SqlJournalArchive, allocator: Allocator, run_id: journal.RunId) Error!ObservedHistory {
        if (!validId(run_id)) return error.Invalid;
        var reader: HistoryReader = .{ .allocator = allocator };
        errdefer if (reader.history) |history| if (history.tail) |tail| allocator.free(tail.event_id);
        store.writer.query(sql(observe_sql, store.writer.client.dialect), &.{.{ .text = run_id }}, reader.sink()) catch |err| return fromDatabase(err);
        return .{ .allocator = allocator, .value = reader.history orelse return error.Unknown };
    }

    /// A generation-qualified record remains proof after the live sequence is reused.
    pub fn archivedAt(store: SqlJournalArchive, run_id: journal.RunId, seq: journal.Seq, generation: ?u64) Error!bool {
        if (!validId(run_id) or seq > max_safe_integer or (generation orelse 0) > max_safe_integer) return error.Invalid;
        var found = false;
        const sink: db.RowSink = .{ .context = &found, .row = migrations.setFlag };
        const args = [_]db.Value{ .{ .text = run_id }, .{ .integer = @intCast(seq) } };
        const dialect = store.writer.client.dialect;
        if (generation) |value| {
            store.writer.query(sql("SELECT 1 FROM flows_time_travel_archive " ++
                "WHERE run_id = ?1 AND seq = ?2 AND generation = ?3 LIMIT 1", dialect), &(args ++ [_]db.Value{.{ .integer = @intCast(value) }}), sink) catch |err| return fromDatabase(err);
        } else {
            store.writer.query(sql("SELECT 1 FROM flows_time_travel_archive WHERE run_id = ?1 AND seq = ?2 LIMIT 1", dialect), &args, sink) catch |err| return fromDatabase(err);
        }
        return found;
    }

    /// The caller stages run, attempt, lineage, and audit changes in this transaction.
    /// A failed archive rolls back this savepoint even if the caller handles the error.
    pub fn archiveSuffixIn(store: SqlJournalArchive, tx: *db.Transaction, request: ArchiveRequest, detail: ?*travel.ErrorDetail) Error!ArchiveSuffix {
        if (detail) |result| result.* = .{};
        if (tx.writer != store.writer or !validRequest(request)) return error.Invalid;
        var operation: Archive = .{ .store = store, .request = request };
        tx.savepoint(.{ .context = &operation, .run = Archive.execute }) catch |err| {
            if (err == error.InvalidStatement) {
                if (detail) |out| out.checkpoint_seq = operation.checkpoint;
                if (operation.refusal) |refusal| return refusal;
            }
            return fromDatabase(err);
        };
        return operation.result orelse error.Unknown;
    }
};

/// The upstream run row's lock also prevents an ownership change at archive commit.
pub const sql_run_fence: attempts.RunFence = .{ .context = null, .check_fn = checkSqlOwner };

fn checkSqlOwner(_: ?*const anyopaque, tx: *db.Transaction, run_id: []const u8, owner: runs.OwnerId) db.DatabaseError!attempts.FenceStatus {
    var found = false;
    const pid = std.math.cast(i64, owner.pid) orelse return .lost;
    const args = [_]db.Value{ .{ .text = run_id }, .{ .text = owner.host_id }, .{ .integer = pid }, .{ .text = owner.nonce } };
    _ = try tx.execute(switch (tx.writer.client.dialect) {
        .sqlite => "SELECT 1 FROM flows_runs WHERE run_id = ?1 AND owner_host_id = ?2 AND owner_pid = ?3 AND owner_nonce = ?4",
        .postgres => "SELECT 1 FROM flows_runs WHERE run_id = $1 AND owner_host_id = $2 AND owner_pid = $3 AND owner_nonce = $4 FOR UPDATE",
    }, &args, .{ .context = &found, .row = migrations.setFlag });
    return if (found) .owned else .lost;
}

const observe_sql = "SELECT COALESCE((SELECT generation FROM flows_journal_generations WHERE run_id = ?1), 0), " ++
    "(SELECT after_seq FROM flows_journal_generations WHERE run_id = ?1), event.seq, event.event_id " ++
    "FROM (SELECT 1) AS anchor LEFT JOIN flows_journal_events AS event ON event.run_id = ?1 AND " ++
    "event.seq = (SELECT MAX(seq) FROM flows_journal_events WHERE run_id = ?1)";

const HistoryReader = struct {
    allocator: Allocator,
    history: ?History = null,

    fn sink(reader: *HistoryReader) db.RowSink {
        return .{ .context = reader, .row = read };
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *HistoryReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 4 or reader.history != null) return error.InvalidStatement;
        const generation = try number(fields[0].value);
        const after: ?i64 = switch (fields[1].value) {
            .null => null,
            .integer => |value| if (value >= -1 and value <= max_safe_integer) value else return error.InvalidStatement,
            else => return error.InvalidStatement,
        };
        if ((generation == 0) != (after == null)) return error.InvalidStatement;
        const tail: ?Tail = blk: {
            if (fields[2].value == .null and fields[3].value == .null) break :blk null;
            if (fields[3].value != .text or !validId(fields[3].value.text)) return error.InvalidStatement;
            break :blk .{ .seq = try number(fields[2].value), .event_id = try reader.allocator.dupe(u8, fields[3].value.text) };
        };
        reader.history = .{ .generation = generation, .after_seq = after, .tail = tail };
    }
};

const Archive = struct {
    store: SqlJournalArchive,
    request: ArchiveRequest,
    checkpoint: ?journal.Seq = null,
    refusal: ?Error = null,
    result: ?ArchiveSuffix = null,

    fn refuse(operation: *Archive, reason: Error) db.DatabaseError {
        operation.refusal = reason;
        return error.InvalidStatement;
    }

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *Archive = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const request = operation.request;
        const id = request.position.run_id;
        const frame = request.position.frame;
        const fence = operation.store.fence;
        switch (try fence.check_fn(fence.context, tx, id, request.owner)) {
            .owned => {},
            .lost, .run_not_found => return operation.refuse(error.FenceLost),
            .corrupt => return error.InvalidStatement,
        }
        const dialect = tx.writer.client.dialect;
        if (dialect == .postgres) {
            _ = try tx.execute("LOCK TABLE flows_journal_events, flows_journal_checkpoints, flows_journal_generations " ++
                "IN SHARE ROW EXCLUSIVE MODE", &.{}, null);
        }

        var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const args = [_]db.Value{.{ .text = id }};
        var floor: NumberRow = .{};
        _ = try tx.execute(sql("SELECT MAX(seq) FROM flows_journal_checkpoints " ++
            "WHERE run_id = ?1 AND compacted_at_ms IS NOT NULL", dialect), &args, floor.sink());
        if (floor.value) |checkpoint| {
            operation.checkpoint = checkpoint;
            return operation.refuse(error.NotFound);
        }
        var head: HistoryReader = .{ .allocator = arena };
        _ = try tx.execute(sql(observe_sql, dialect), &args, head.sink());
        const current = head.history orelse return error.InvalidStatement;
        if (!Tail.equal(current.tail, request.observed.tail)) return operation.refuse(error.Busy);

        const boundary = args ++ [_]db.Value{.{ .integer = @intCast(frame.seq) }};
        if (frame.seq != 0) {
            var frame_record: FrameReader = .{ .allocator = arena, .lineage_id = frame.lineage_id };
            _ = try tx.execute(sql("SELECT meta_json FROM flows_journal_events WHERE run_id = ?1 AND seq = ?2", dialect), &boundary, .{ .context = &frame_record, .row = FrameReader.read });
            if (frame_record.addressed != true) return operation.refuse(error.NotFound);
        }
        if (current.generation != request.observed.generation or current.after_seq != request.observed.after_seq) return operation.refuse(error.Busy);
        if (current.generation == max_safe_integer) return operation.refuse(error.LimitExceeded);

        var suffix: NumberRow = .{};
        // The subquery stops at one entry beyond the scan bound.
        _ = try tx.execute(sql("SELECT COUNT(*) FROM (SELECT 1 FROM flows_journal_events WHERE run_id = ?1 AND seq > ?2 LIMIT ?3) AS bounded_suffix", dialect), &(boundary ++ [_]db.Value{.{ .integer = @as(i64, @intCast(request.max_history_entries)) + 1 }}), suffix.sink());
        const count = suffix.value orelse return error.InvalidStatement;
        if (count > request.max_history_entries) return operation.refuse(error.LimitExceeded);
        const now = operation.store.clock.now_ms(operation.store.clock.context, tx.writer.io);
        if (now < 0 or now > max_safe_integer) return error.InvalidStatement;
        operation.result = try truncate(tx, boundary, current.generation, count, now);
    }
};

fn truncate(tx: *db.Transaction, boundary: [2]db.Value, generation: u64, count: u64, now: i64) db.DatabaseError!ArchiveSuffix {
    const dialect = tx.writer.client.dialect;
    const archived = try tx.execute(sql("INSERT INTO flows_time_travel_archive " ++
        "(run_id, generation, seq, event_id, source_id, source_seq, emitted_at_ms, event_type, payload_json, meta_json, archived_at_ms) " ++
        "SELECT run_id, ?3, seq, event_id, source_id, source_seq, emitted_at_ms, event_type, payload_json, meta_json, ?4 " ++
        "FROM flows_journal_events WHERE run_id = ?1 AND seq > ?2", dialect), &(boundary ++ [_]db.Value{ .{ .integer = @intCast(generation) }, .{ .integer = now } }), null);
    if (archived != count) return error.InvalidStatement;
    const next = generation + 1;
    _ = try tx.execute(sql("INSERT INTO flows_journal_generations (run_id, generation, after_seq) VALUES (?1, ?3, ?2) " ++
        "ON CONFLICT (run_id) DO UPDATE SET generation = excluded.generation, after_seq = excluded.after_seq", dialect), &(boundary ++ [_]db.Value{.{ .integer = @intCast(next) }}), null);
    _ = try tx.execute(sql("DELETE FROM flows_journal_checkpoints WHERE run_id = ?1 AND seq > ?2", dialect), &boundary, null);
    var snapshots = false;
    _ = try tx.execute(switch (dialect) {
        .sqlite => "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'flows_time_travel_snapshots'",
        .postgres => "SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'flows_time_travel_snapshots'",
    }, &.{}, .{ .context = &snapshots, .row = migrations.setFlag });
    if (snapshots) {
        _ = try tx.execute(sql("DELETE FROM flows_time_travel_snapshots WHERE run_id = ?1 AND seq > ?2", dialect), &boundary, null);
    }
    const deleted = try tx.execute(sql("DELETE FROM flows_journal_events WHERE run_id = ?1 AND seq > ?2", dialect), &boundary, null);
    if (deleted != archived) return error.InvalidStatement;
    return .{ .archived = archived, .previous_generation = generation, .generation = next };
}

const NumberRow = struct {
    value: ?u64 = null,
    found: bool = false,

    fn sink(reader: *NumberRow) db.RowSink {
        return .{ .context = reader, .row = read };
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *NumberRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or reader.found) return error.InvalidStatement;
        reader.found = true;
        if (fields[0].value != .null) reader.value = try number(fields[0].value);
    }
};

const FrameReader = struct {
    allocator: Allocator,
    lineage_id: []const u8,
    addressed: ?bool = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *FrameReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or reader.addressed != null or fields[0].value != .text) return error.InvalidStatement;
        const meta = std.json.parseFromSliceLeaky(std.json.Value, reader.allocator, fields[0].value.text, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
        reader.addressed = true;
        if (meta == .object) {
            if (meta.object.get("lineageId")) |id| {
                if (id == .string and id.string.len != 0) reader.addressed = std.mem.eql(u8, id.string, reader.lineage_id);
            }
        }
    }
};

fn number(value: db.Value) db.DatabaseError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > max_safe_integer) return error.InvalidStatement;
    return @intCast(value.integer);
}

fn validRequest(request: ArchiveRequest) bool {
    if (!validId(request.position.run_id) or !validId(request.position.frame.lineage_id) or request.position.frame.seq > max_safe_integer) return false;
    if (!validId(request.owner.host_id) or !validId(request.owner.nonce) or request.owner.pid > max_safe_integer) return false;
    if (request.observed.generation > max_safe_integer or request.max_history_entries == 0 or request.max_history_entries > max_safe_integer) return false;
    if (request.observed.after_seq) |seq| if (seq < -1 or seq > max_safe_integer) return false;
    if (request.observed.tail) |tail| if (tail.seq > max_safe_integer or !validId(tail.event_id)) return false;
    return true;
}

fn validId(id: []const u8) bool {
    return id.len != 0 and id.len <= 4096 and std.unicode.utf8ValidateSlice(id) and std.mem.indexOfScalar(u8, id, 0) == null;
}

fn fromDatabase(err: db.DatabaseError) Error {
    return switch (err) {
        error.Busy, error.OutOfMemory, error.Canceled => |failure| failure,
        else => error.Unknown,
    };
}
