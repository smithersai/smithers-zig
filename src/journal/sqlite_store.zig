//! Persistent journal adapter with transactional fencing and cross-connection following.
const std = @import("std");
const db = @import("../database.zig");
const model = @import("model.zig");
const sql = @import("sqlite_rows.zig");
const schema = @import("sqlite_schema.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.JournalError;
const Rows = sql.Rows;

/// Consensus checks use the caller's transaction, beside the journal write.
pub const Consensus = struct {
    context: ?*anyopaque,
    guard: *const fn (?*anyopaque, *db.Transaction, model.RunId, model.OwnerId) db.DatabaseError!bool,
};

pub const SqliteStore = struct {
    writer: *db.DurableWriter,
    consensus: Consensus,
    poll_interval_ms: u32 = 1000,
    reader_mutex: Io.Mutex = .init,
    readers: std.ArrayList(*Reader) = .empty,

    const Reader = struct { owner: *SqliteStore, options: model.EntriesOptions };
    const methods: model.Store.Vtable = .{
        .append = append,
        .entries = entries,
        .head = head,
        .retained_count = retainedCount,
        .automatic_compaction = .{ .candidate = compactionCandidate, .commit = checkpointAndCompact },
        .checkpoint = checkpoint,
        .latest_checkpoint = latestCheckpoint,
        .compact = compact,
        .subscribe = subscribe,
        .follow = follow,
        .unsubscribe = unsubscribe,
    };

    pub fn initialize(store: SqliteStore) Error!void {
        if (store.writer.client.dialect != .sqlite or store.poll_interval_ms == 0) return error.InvalidEvent;
        store.writer.write(.{ .context = null, .run = schema.initialize }) catch |err| return sql.mapError(err, error.SinkFailed);
    }

    pub fn service(store: *SqliteStore) model.Store {
        return .{ .context = store, .vtable = &methods };
    }

    /// Close all followers before deinitializing the store.
    pub fn deinit(store: *SqliteStore) Error!void {
        const io = store.writer.io;
        store.reader_mutex.lockUncancelable(io);
        defer store.reader_mutex.unlock(io);
        if (store.readers.items.len != 0) return error.ReaderBehind;
        store.readers.deinit(store.writer.allocator);
        store.readers = .empty;
    }

    fn append(context: *anyopaque, _: Io, event: model.PreparedAppend, fence: model.Fence, fingerprint: model.Fingerprint) Error!model.DurableReceipt {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        return store.transact(.write, appendTx, .{ store, event, fence, fingerprint }, error.SinkFailed, null);
    }

    /// Adds a prepared event to the caller's write transaction on this store.
    /// The caller rolls back its transaction on a failed append.
    pub fn appendInTransaction(store: *SqliteStore, tx: *db.Transaction, event: model.PreparedAppend, fence: model.Fence, fingerprint: model.Fingerprint) Error!model.DurableReceipt {
        if (tx.writer != store.writer or store.writer.client.dialect != .sqlite or store.writer.client.read_only)
            return error.InvalidEvent;
        var rows: Rows = .{ .tx = tx };
        return appendTx(&rows, store, event, fence, fingerprint);
    }

    fn appendTx(rows: *Rows, store: *SqliteStore, event: model.PreparedAppend, fence: model.Fence, fingerprint: model.Fingerprint) Error!model.DurableReceipt {
        switch (fence) {
            .unfenced => {},
            .owned => |owner| try store.guard(rows, event.run_id, owner),
        }
        return rows.append(store.writer.allocator, event, fingerprint);
    }

    fn entries(context: *anyopaque, _: Io, allocator: Allocator, options: model.EntriesOptions, detail: ?*model.ErrorDetail) Error!model.EntriesPage {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        return store.transact(.read, Rows.page, .{ allocator, options, detail }, error.ReadFailed, model.EntriesPage.deinit);
    }

    fn head(context: *anyopaque, _: Io, id: model.RunId) Error!model.Head {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        return store.transact(.read, headTx, .{id}, error.ReadFailed, null);
    }

    fn retainedCount(context: *anyopaque, _: Io, id: model.RunId) Error!u64 {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        return store.transact(.read, retainedCountTx, .{id}, error.ReadFailed, null);
    }

    fn retainedCountTx(rows: *Rows, id: model.RunId) Error!u64 {
        return (try rows.maximum("SELECT COUNT(*) FROM flows_journal_events WHERE run_id = ?1", &.{.{ .text = id }}, error.ReadFailed)) orelse error.ReadFailed;
    }

    fn headTx(rows: *Rows, id: model.RunId) Error!model.Head {
        const floor = try rows.floor(id);
        return .{ .after_seq = if (floor) |seq| if (seq == 0) null else seq - 1 else null, .max_seq = try rows.tail(id, error.ReadFailed) };
    }

    fn checkpoint(
        context: *anyopaque,
        _: Io,
        allocator: Allocator,
        options: model.CheckpointOptions,
        owner: model.OwnerId,
        now: model.TimestampMs,
        detail: ?*model.ErrorDetail,
    ) Error!model.Checkpoint {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        return store.transact(.write, checkpointTx, .{ store, allocator, options, owner, now, detail }, error.SinkFailed, model.Checkpoint.deinit);
    }

    fn checkpointTx(rows: *Rows, store: *SqliteStore, allocator: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, now: model.TimestampMs, detail: ?*model.ErrorDetail) Error!model.Checkpoint {
        try store.guard(rows, options.run_id, owner);
        return rows.checkPoint(allocator, options, now, detail);
    }

    fn latestCheckpoint(context: *anyopaque, _: Io, allocator: Allocator, id: model.RunId) Error!?model.Checkpoint {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        return store.transact(.read, Rows.checkpointAt, .{ allocator, id, null }, error.ReadFailed, discardCheckpoint);
    }

    fn discardCheckpoint(result: *?model.Checkpoint) void {
        if (result.*) |*checkpoint_result| checkpoint_result.deinit();
    }

    fn compact(
        context: *anyopaque,
        io: Io,
        options: model.CompactOptions,
        owner: model.OwnerId,
        now: model.TimestampMs,
        fingerprint: model.Fingerprint,
        detail: ?*model.ErrorDetail,
    ) Error!model.Compacted {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        try store.reader_mutex.lock(io);
        defer store.reader_mutex.unlock(io);
        return store.transact(.write, compactTx, .{ store, options, owner, now, fingerprint, detail }, error.SinkFailed, null);
    }

    fn compactTx(rows: *Rows, store: *SqliteStore, options: model.CompactOptions, owner: model.OwnerId, now: model.TimestampMs, fingerprint: model.Fingerprint, detail: ?*model.ErrorDetail) Error!model.Compacted {
        try store.guard(rows, options.run_id, owner);
        const allocator = store.writer.allocator;
        var saved = (try rows.checkpointAt(allocator, options.run_id, options.up_to)) orelse return error.CheckpointInvalid;
        defer saved.deinit();
        if (saved.compacted_at_ms != null) return .{ .checkpoint_seq = saved.seq, .deleted = 0 };
        try store.requireReaders(options.run_id, saved.seq, detail);
        return rows.retire(allocator, saved, now, fingerprint);
    }

    fn requireReaders(store: *const SqliteStore, id: model.RunId, target: model.Seq, detail: ?*model.ErrorDetail) Error!void {
        for (store.readers.items) |reader| {
            if (!std.mem.eql(u8, id, reader.options.run_id) or !model.cursorBehind(reader.options.after, target)) continue;
            if (detail) |out| out.checkpoint_seq = target;
            return error.ReaderBehind;
        }
    }

    fn compactionCandidate(context: *anyopaque, io: Io, id: model.RunId, max_retired: u32) Error!?model.Seq {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        try store.reader_mutex.lock(io);
        defer store.reader_mutex.unlock(io);
        return store.transact(.read, candidateTx, .{ store, id, max_retired }, error.ReadFailed, null);
    }

    fn candidateTx(rows: *Rows, store: *SqliteStore, id: model.RunId, max_retired: u32) Error!?model.Seq {
        const tail = (try rows.tail(id, error.ReadFailed)) orelse return null;
        const seq = model.compactionTarget(try rows.floor(id), tail, max_retired) orelse return null;
        try store.requireReaders(id, seq, null);
        return seq;
    }

    fn checkpointAndCompact(context: *anyopaque, io: Io, allocator: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, now: model.TimestampMs, fingerprint: model.Fingerprint) Error!model.Compacted {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        try store.reader_mutex.lock(io);
        defer store.reader_mutex.unlock(io);
        return store.transact(.write, checkpointAndCompactTx, .{ store, allocator, options, owner, now, fingerprint }, error.SinkFailed, null);
    }

    fn checkpointAndCompactTx(rows: *Rows, store: *SqliteStore, allocator: Allocator, options: model.CheckpointOptions, owner: model.OwnerId, now: model.TimestampMs, fingerprint: model.Fingerprint) Error!model.Compacted {
        try store.guard(rows, options.run_id, owner);
        try store.requireReaders(options.run_id, options.seq, null);
        var saved = (try rows.checkpointAt(allocator, options.run_id, options.seq)) orelse try rows.checkPoint(allocator, options, now, null);
        defer saved.deinit();
        if (saved.compacted_at_ms != null) return .{ .checkpoint_seq = saved.seq, .deleted = 0 };
        return rows.retire(allocator, saved, now, fingerprint);
    }

    fn subscribe(context: *anyopaque, io: Io, options: model.StreamOptions, detail: ?*model.ErrorDetail) Error!*anyopaque {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        const allocator = store.writer.allocator;
        try store.reader_mutex.lock(io);
        defer store.reader_mutex.unlock(io);
        if (store.readers.items.len >= std.math.maxInt(u16)) return error.QueueOverflow;
        const boundary = try store.transact(.read, Rows.floor, .{options.run_id}, error.ReadFailed, null);
        try model.requirePageHistory(boundary, options.after_sequence, .asc, false, detail);
        const reader = try allocator.create(Reader);
        errdefer allocator.destroy(reader);
        const id = try allocator.dupe(u8, options.run_id);
        errdefer allocator.free(id);
        reader.* = .{ .owner = store, .options = options.entries() };
        reader.options.run_id = id;
        try store.readers.append(allocator, reader);
        return reader;
    }

    fn follow(context: *anyopaque, io: Io, handle: *anyopaque, allocator: Allocator, timeout: Io.Timeout, detail: ?*model.ErrorDetail) Error!?model.EntriesPage {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        const reader: *Reader = @ptrCast(@alignCast(handle));
        if (reader.owner != store) return error.InvalidEvent;
        const deadline = timeout.toDeadline(io);
        while (true) {
            const ready = try store.readFollower(io, reader, allocator, detail);
            if (ready) |page| return page;
            const poll = Io.Duration.fromMilliseconds(store.poll_interval_ms);
            const sleep: Io.Clock.Duration = if (deadline.toDurationFromNow(io)) |remaining| blk: {
                if (remaining.raw.nanoseconds <= 0) return null;
                break :blk .{ .raw = .{ .nanoseconds = @min(remaining.raw.nanoseconds, poll.nanoseconds) }, .clock = remaining.clock };
            } else .{ .raw = poll, .clock = .awake };
            try sleep.sleep(io);
        }
    }

    fn readFollower(store: *SqliteStore, io: Io, reader: *Reader, allocator: Allocator, detail: ?*model.ErrorDetail) Error!?model.EntriesPage {
        try store.reader_mutex.lock(io);
        defer store.reader_mutex.unlock(io);
        var page = try entries(store, io, allocator, reader.options, detail);
        if (page.entries.len != 0) {
            reader.options.after = page.entries[page.entries.len - 1].seq;
            return page;
        }
        page.deinit();
        return null;
    }

    fn unsubscribe(context: *anyopaque, io: Io, handle: *anyopaque) void {
        const store: *SqliteStore = @ptrCast(@alignCast(context));
        const reader: *Reader = @ptrCast(@alignCast(handle));
        store.reader_mutex.lockUncancelable(io);
        defer store.reader_mutex.unlock(io);
        for (store.readers.items, 0..) |active, position| {
            if (reader != active) continue;
            _ = store.readers.swapRemove(position);
            const allocator = store.writer.allocator;
            allocator.free(reader.options.run_id);
            allocator.destroy(reader);
            return;
        }
    }

    fn guard(store: *SqliteStore, rows: *Rows, id: model.RunId, owner: model.OwnerId) Error!void {
        const current = store.consensus.guard(store.consensus.context, rows.tx, id, owner) catch |err| {
            rows.db_error = err;
            return sql.mapError(err, error.SinkFailed);
        };
        if (!current) return error.FenceLost;
    }

    const Access = enum { read, write };

    fn transact(store: *SqliteStore, comptime access: Access, comptime operation: anytype, args: anytype, fallback: Error, comptime release: anytype) @typeInfo(@TypeOf(operation)).@"fn".return_type.? {
        const Result = @typeInfo(@typeInfo(@TypeOf(operation)).@"fn".return_type.?).error_union.payload;
        const Job = struct {
            arguments: @TypeOf(args),
            result: ?Result = null,
            failure: ?Error = null,

            fn reset(job: *@This()) void {
                if (@TypeOf(release) != @TypeOf(null)) {
                    if (job.result) |*value| release(value);
                }
                job.result = null;
                job.failure = null;
            }

            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const job: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
                job.reset();
                var rows: Rows = .{ .tx = tx };
                job.result = @call(.auto, operation, .{&rows} ++ job.arguments) catch |err| {
                    job.failure = err;
                    return rows.db_error orelse error.InvalidStatement;
                };
            }
        };
        if (store.writer.client.dialect != .sqlite or store.poll_interval_ms == 0) return error.InvalidEvent;
        var job: Job = .{ .arguments = args };
        errdefer job.reset();
        const body: db.Body = .{ .context = &job, .run = Job.run };
        const result = if (access == .read and store.writer.client.read_only) store.writer.readSnapshot(body) else store.writer.write(body);
        result catch |err| {
            if (err != error.RollbackFailed) if (job.failure) |failure| return failure;
            return sql.mapError(err, fallback);
        };
        return job.result orelse fallback;
    }
};
