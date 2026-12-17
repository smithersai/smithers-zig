//! Caller-pumped fenced deferred journal admissions.
const std = @import("std");
const db = @import("../database.zig");
const model = @import("../journal/model.zig");
const native = @import("../journal_upstream_store.zig");
const automatic = @import("automatic.zig");

const Allocator = std.mem.Allocator;
const Error = model.JournalError;
const DbError = db.DatabaseError;
const Tx = db.Transaction;

pub const Limits = struct {
    events: usize = 256,
    bytes: usize = 32 * 1024 * 1024,
};

pub const Loss = struct {
    ticket: u64,
    code: model.JournalErrorCode,
};

/// A stable, caller-owned queue bound to one writer. SQL always precedes the
/// admission mutex. Close flushes accepted entries, and deinit releases memory.
pub const Queue = struct {
    allocator: Allocator,
    store: native.Store,
    append: native.AppendServices,
    limits: Limits,
    pending: std.ArrayList(*Entry),
    mutex: std.Io.Mutex = .init,
    bytes: usize = 0,
    serial: u64 = 0,
    first_loss: ?Loss = null,
    admitting: bool = true,
    inflight: usize = 0,
    disposed: bool = false,

    pub fn init(allocator: Allocator, store: native.Store, services: native.AppendServices, limits: Limits) Error!Queue {
        if (limits.events == 0 or limits.events > 4096 or limits.bytes == 0) return error.InvalidEvent;
        return .{ .allocator = allocator, .store = store, .append = services, .limits = limits, .pending = try .initCapacity(allocator, limits.events) };
    }

    /// Detaches admission bytes. This operation performs no database work.
    pub fn emitDeferred(queue: *Queue, allocator: Allocator, input: model.Input, owner: model.OwnerId) Error!u64 {
        try validOwner(owner);
        try queue.checkOpen();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const prepared = try queue.store.prepare(scratch.allocator(), input, .{ .owned = owner }, queue.append);
        const sizes = [_]usize{ prepared.run_id.len, prepared.source_id.len, prepared.event_type.len, prepared.payload_json.len, prepared.meta_json.len, owner.host_id.len, owner.nonce.len };
        var size: usize = 0;
        for (sizes) |len| size = std.math.add(usize, size, len) catch return error.QueueOverflow;
        const cost = std.math.add(usize, size, @sizeOf(Entry)) catch return error.QueueOverflow;

        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (!queue.admitting or queue.disposed) return error.JournalClosed;
        if (queue.pending.items.len >= queue.limits.events or cost > queue.limits.bytes - queue.bytes) return error.QueueOverflow;
        const ticket = std.math.add(u64, queue.serial, 1) catch return error.QueueOverflow;
        const entry = try queue.allocator.create(Entry);
        errdefer queue.allocator.destroy(entry);
        const storage = try queue.allocator.alloc(u8, size);
        errdefer queue.allocator.free(storage);
        var tail = storage;
        entry.* = .{ .storage = storage, .cost = cost, .ticket = ticket, .event = prepared, .owner = owner };
        entry.event.run_id = detach(&tail, prepared.run_id);
        entry.event.source_id = detach(&tail, prepared.source_id);
        entry.event.event_type = detach(&tail, prepared.event_type);
        entry.event.payload_json = detach(&tail, prepared.payload_json);
        entry.event.meta_json = detach(&tail, prepared.meta_json);
        entry.owner.host_id = detach(&tail, owner.host_id);
        entry.owner.nonce = detach(&tail, owner.nonce);
        queue.pending.appendAssumeCapacity(entry);
        queue.bytes += cost;
        queue.serial = ticket;
        return ticket;
    }

    /// In an open transaction, deferred admission joins immediately after the
    /// run's pending entries. Both writes share one rollback boundary.
    pub fn emitInTransaction(queue: *Queue, tx: *Tx, allocator: Allocator, input: model.Input, owner: model.OwnerId) native.TransactionError!native.StagedReceipt {
        try validOwner(owner);
        try queue.checkOpen();
        try queue.validateTx(tx);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const prepared = try queue.store.prepare(scratch, input, .{ .owned = owner }, queue.append);
        var immediate: Immediate = .{ .queue = queue, .allocator = scratch, .event = prepared, .owner = owner };
        var op: Partition = .{ .queue = queue, .run = prepared.run_id, .body = .{ .context = &immediate, .run = Immediate.apply } };
        tx.savepointWithOptions(.{ .context = &op, .run = Partition.apply }, queue.writeOptions(prepared.run_id)) catch |err| {
            if (err == error.InvalidStatement) {
                if (immediate.refusal) |cause| return cause;
            }
            return err;
        };
        return immediate.receipt orelse error.InvalidTransaction;
    }

    /// Flushes this run ahead of a host write in a single transaction.
    /// The host body uses only rows belonging to this run.
    pub fn writeRun(queue: *Queue, run: model.RunId, body: db.Body) native.TransactionError!void {
        _ = try model.identifierLength(run);
        try queue.checkOpen();
        var op: Partition = .{ .queue = queue, .run = run, .body = body };
        try queue.store.writer.writeWithOptions(.{ .context = &op, .run = Partition.apply }, queue.writeOptions(run));
    }

    /// Flushes this run ahead of the host body in one savepoint of its writer.
    /// The host body uses only rows belonging to this run.
    pub fn writeRunInTransaction(queue: *Queue, tx: *Tx, run: model.RunId, body: db.Body) native.TransactionError!void {
        _ = try model.identifierLength(run);
        try queue.checkOpen();
        try queue.validateTx(tx);
        var op: Partition = .{ .queue = queue, .run = run, .body = body };
        try tx.savepointWithOptions(.{ .context = &op, .run = Partition.apply }, queue.writeOptions(run));
    }

    /// Pumps the runs present at entry, in first-admission order. Each uses its
    /// own transaction. An infrastructure failure leaves its entries and the
    /// first committed loss available to the next successful pump.
    pub fn flush(queue: *Queue, allocator: Allocator) native.TransactionError!?Loss {
        try queue.drain(allocator);
        return queue.takeLoss();
    }

    fn drain(queue: *Queue, allocator: Allocator) native.TransactionError!void {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const partitions = try queue.runs(arena.allocator());
        var failure: ?DbError = null;
        for (partitions) |run| {
            var op: Partition = .{ .queue = queue, .run = run };
            queue.store.writer.writeWithOptions(.{ .context = &op, .run = Partition.apply }, queue.writeOptions(run)) catch |err| {
                if (err == error.Canceled) return error.Canceled;
                if (failure == null) failure = err;
            };
        }
        if (failure) |err| return err;
    }

    fn writeOptions(queue: *const Queue, run: model.RunId) db.WriteOptions {
        return .{ .partition = if (queue.store.consensus.run_partitioned) run else null };
    }

    /// Stops admission and drains the queue. A failed drain can be retried.
    pub fn close(queue: *Queue, allocator: Allocator) native.TransactionError!?Loss {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        queue.admitting = false;
        queue.mutex.unlock(io);
        try queue.drain(allocator);
        if (queue.pendingCount() != 0) return error.Busy;
        return queue.takeLoss();
    }

    /// Releases owned admission bytes. Call close first when they must persist.
    /// The queue cannot be released while it owns registered transaction work.
    pub fn deinit(queue: *Queue) Error!void {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (queue.inflight != 0) return error.ReaderBehind;
        if (queue.disposed) return;
        queue.admitting = false;
        queue.disposed = true;
        for (queue.pending.items) |entry| queue.releaseEntry(entry);
        queue.pending.deinit(queue.allocator);
        queue.pending = .empty;
    }

    pub fn pendingCount(queue: *Queue) usize {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        return queue.pending.items.len;
    }

    /// Returns the first outstanding committed loss once. The ticket contains
    /// no journal payload, source identifier, or owner information.
    pub fn takeLoss(queue: *Queue) ?Loss {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        const loss = queue.first_loss;
        queue.first_loss = null;
        return loss;
    }

    fn validateTx(queue: *Queue, tx: *const Tx) DbError!void {
        if (tx.writer != queue.store.writer or tx.writer.client.read_only or tx.poisoned) return error.InvalidTransaction;
    }

    fn checkOpen(queue: *Queue) Error!void {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (!queue.admitting or queue.disposed) return error.JournalClosed;
    }

    fn runs(queue: *Queue, arena: Allocator) Error![]const []const u8 {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (queue.disposed) return error.JournalClosed;
        var result: std.ArrayList([]const u8) = .empty;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        for (queue.pending.items) |entry| {
            if (entry.batch != null) continue;
            if ((try seen.getOrPut(arena, entry.event.run_id)).found_existing) continue;
            try result.append(arena, try arena.dupe(u8, entry.event.run_id));
        }
        return result.items;
    }

    fn batchOf(queue: *Queue, run: model.RunId) DbError!?*Batch {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (queue.disposed) return error.InvalidTransaction;
        var count: usize = 0;
        for (queue.pending.items) |entry| {
            if (entry.batch == null and std.mem.eql(u8, entry.event.run_id, run)) count += 1;
        }
        if (count == 0) return null;
        const batch = try queue.allocator.create(Batch);
        errdefer queue.allocator.destroy(batch);
        const items = try queue.allocator.alloc(Item, count);
        batch.* = .{ .queue = queue, .items = items };
        var index: usize = 0;
        for (queue.pending.items) |entry| {
            if (entry.batch != null or !std.mem.eql(u8, entry.event.run_id, run)) continue;
            entry.batch = batch;
            items[index] = .{ .entry = entry };
            index += 1;
        }
        queue.inflight += 1;
        return batch;
    }

    fn reserve(queue: *Queue, tx: *Tx, entry: *Entry) DbError!?model.SourceSeq {
        if (entry.assigned) |seq| return seq;
        const prior = if (entry.event.source_seq == null) try sourceTail(tx, entry.event.run_id, entry.event.source_id) else null;
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        var seq: model.SourceSeq = entry.event.source_seq orelse (if (prior) |last| last + 1 else 0);
        if (entry.event.source_seq == null) {
            for (queue.pending.items) |other| {
                const reserved = other.assigned orelse continue;
                if (std.mem.eql(u8, entry.event.run_id, other.event.run_id) and std.mem.eql(u8, entry.event.source_id, other.event.source_id)) seq = @max(seq, reserved + 1);
            }
        }
        if (seq > model.max_sequence) return null;
        entry.assigned = seq;
        return seq;
    }

    fn releaseEntry(queue: *Queue, entry: *Entry) void {
        queue.bytes -= entry.cost;
        queue.allocator.free(entry.storage);
        queue.allocator.destroy(entry);
    }
};

const Entry = struct {
    storage: []u8,
    cost: usize,
    ticket: u64,
    event: model.PreparedAppend,
    owner: model.OwnerId,
    assigned: ?model.SourceSeq = null,
    batch: ?*Batch = null,
};

const Item = struct {
    entry: *Entry,
    disposition: union(enum) { pending, committed, stale, loss: model.JournalErrorCode } = .pending,
};

const Batch = struct {
    queue: *Queue,
    items: []Item,
    accepted: u64 = 0,
    representative: ?*Entry = null,

    fn stage(batch: *Batch, tx: *Tx) DbError!void {
        for (batch.items, 0..) |*item, index| {
            const entry = item.entry;
            if (!try batch.guard(tx, index, entry)) {
                item.disposition = .stale;
                continue;
            }
            const receipt = batch.stageEntry(tx, entry) catch |err| {
                switch (err) {
                    error.InvalidEvent => item.disposition = .{ .loss = .invalid_event },
                    error.IdempotencyConflict => item.disposition = .{ .loss = .idempotency_conflict },
                    error.SinkFailed => item.disposition = .{ .loss = .sink_failed },
                    error.QueueOverflow => return error.Busy,
                    else => return databaseCause(err),
                }
                continue;
            };
            if (receipt == .accepted) {
                batch.accepted += 1;
                batch.representative = entry;
            }
            item.disposition = .committed;
        }
    }

    fn stageEntry(batch: *Batch, tx: *Tx, entry: *Entry) native.TransactionError!native.StagedReceipt {
        const queue = batch.queue;
        var event = entry.event;
        if (queue.store.reservations) |cache| {
            event.source_seq = entry.assigned orelse event.source_seq;
            const durable = try queue.store.allocationFloors(tx, event);
            const coordinate = try cache.reserve(tx.writer.io, event.run_id, event.source_id, event.source_seq, durable);
            entry.assigned = coordinate.source_seq;
            event.source_seq = coordinate.source_seq;
            return queue.store.stageReserved(tx, queue.allocator, event, coordinate.seq, queue.append.digest);
        }
        event.source_seq = (try queue.reserve(tx, entry)) orelse return error.InvalidEvent;
        // The owned batch reports one committed count after its outer commit.
        var store = queue.store;
        store.compaction = null;
        store.wakes = null;
        return store.appendPreparedInTransaction(tx, queue.allocator, event, .unfenced, queue.append.digest);
    }

    fn guard(batch: *const Batch, tx: *Tx, index: usize, entry: *const Entry) DbError!bool {
        for (batch.items[0..index]) |previous| {
            if (previous.entry.owner.eql(entry.owner)) return previous.disposition != .stale;
        }
        const consensus = batch.queue.store.consensus;
        return consensus.guard(consensus.context, tx, entry.event.run_id, entry.owner);
    }

    fn commit(context: ?*anyopaque, _: std.Io) DbError!void {
        const batch: *Batch = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        try batch.finish(true);
    }

    fn rollback(context: ?*anyopaque, _: std.Io) DbError!void {
        const batch: *Batch = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        try batch.finish(false);
    }

    fn finish(batch: *Batch, committed: bool) DbError!void {
        const queue = batch.queue;
        const representative = if (committed and queue.store.observesCommits()) batch.representative else null;
        batch.settleEntries(committed, representative);
        defer batch.release(representative);
        if (representative) |entry| try automatic.notifyCancellable(queue.store, entry.event.run_id, batch.accepted, .{ .owned = entry.owner });
    }

    fn release(batch: *Batch, representative: ?*Entry) void {
        const queue = batch.queue;
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (representative) |entry| queue.releaseEntry(entry);
        queue.inflight -= 1;
        queue.allocator.free(batch.items);
        queue.allocator.destroy(batch);
    }

    fn settleEntries(batch: *Batch, committed: bool, representative: ?*Entry) void {
        const queue = batch.queue;
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (committed) {
            var batch_index: usize = 0;
            var kept: usize = 0;
            // Both lists retain admission order, so settlement is a single scan.
            for (queue.pending.items) |entry| {
                if (entry.batch == batch) {
                    const item = batch.items[batch_index];
                    batch_index += 1;
                    if (item.disposition != .pending) {
                        if (item.disposition == .loss and queue.first_loss == null) {
                            queue.first_loss = .{ .ticket = entry.ticket, .code = item.disposition.loss };
                        }
                        if (representative != entry) queue.releaseEntry(entry);
                        continue;
                    }
                    entry.batch = null;
                }
                queue.pending.items[kept] = entry;
                kept += 1;
            }
            queue.pending.items.len = kept;
        } else {
            for (batch.items) |item| item.entry.batch = null;
        }
    }
};

const Partition = struct {
    queue: *Queue,
    run: model.RunId,
    body: ?db.Body = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const operation: *Partition = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (try operation.queue.batchOf(operation.run)) |batch| {
            tx.afterRollback(.{ .context = batch, .run = Batch.rollback }) catch |err| {
                try batch.finish(false);
                return err;
            };
            try tx.afterCommit(.{ .context = batch, .run = Batch.commit, .cancellable = true });
            try batch.stage(tx);
        }
        if (operation.body) |body| try body.run(body.context, tx);
    }
};

const Immediate = struct {
    queue: *Queue,
    allocator: Allocator,
    event: model.PreparedAppend,
    owner: model.OwnerId,
    receipt: ?native.StagedReceipt = null,
    refusal: ?native.TransactionError = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const write: *Immediate = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        write.receipt = write.queue.store.appendPreparedInTransaction(tx, write.allocator, write.event, .{ .owned = write.owner }, write.queue.append.digest) catch |err| {
            const cause = databaseCause(err);
            if (cause == error.InvalidStatement) write.refusal = err;
            return cause;
        };
    }
};

fn sourceTail(tx: *Tx, run: []const u8, source: []const u8) DbError!?u64 {
    const prefix = "SELECT MAX(tail) FROM (SELECT MAX(source_seq) AS tail FROM flows_journal_events WHERE ";
    const union_prefix = " UNION ALL SELECT MAX(source_seq) AS tail FROM flows_journal_dedup WHERE ";
    const posix = "run_id = ?1 AND source_id = ?2";
    const pg = "run_id = $1 AND source_id = $2";
    const sql = if (tx.writer.client.dialect == .postgres) prefix ++ pg ++ union_prefix ++ pg ++ ") AS producer" else prefix ++ posix ++ union_prefix ++ posix ++ ") AS producer";
    var seq: ?u64 = null;
    _ = try tx.execute(sql, &.{ .{ .text = run }, .{ .text = source } }, .{ .context = &seq, .row = readTail });
    return seq;
}

fn readTail(context: ?*anyopaque, row: []const db.Field) DbError!void {
    if (row.len != 1) return error.InvalidStatement;
    const seq: *?u64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (row[0].value == .null) return;
    if (row[0].value != .integer or row[0].value.integer < 0 or row[0].value.integer > model.max_timestamp) return error.InvalidStatement;
    seq.* = @intCast(row[0].value.integer);
}

fn databaseCause(err: native.TransactionError) DbError {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| cause,
        else => error.InvalidStatement,
    };
}

fn validOwner(owner: model.OwnerId) Error!void {
    _ = try model.identifierLength(owner.host_id);
    _ = try model.identifierLength(owner.nonce);
    if (owner.pid > model.max_timestamp) return error.InvalidEvent;
}

fn detach(buffer: *[]u8, source: []const u8) []const u8 {
    const owned = buffer.*[0..source.len];
    @memcpy(owned, source);
    buffer.* = buffer.*[source.len..];
    return owned;
}
