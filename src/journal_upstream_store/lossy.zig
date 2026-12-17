//! Bounded ownerless admissions with a scoped background SQL writer.
const std = @import("std");
const database = @import("../database.zig");
const model = @import("../journal/model.zig");
const native = @import("../journal_upstream_store.zig");
const reservations = @import("reservations.zig");
const settlement = @import("automatic.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.JournalError;
const Tx = database.Transaction;

pub const Receipt = union(enum) {
    accepted: struct { seq: model.Seq, source_seq: model.SourceSeq, evicted: bool = false },
    duplicate: struct { seq: model.Seq, source_seq: model.SourceSeq, status: enum { pending, committed } },
    dropped: model.Accepted,
};

pub const Loss = struct { code: model.JournalErrorCode, count: usize };

pub const Options = struct {
    capacity: usize = 256,
    bytes: usize = 32 * 1024 * 1024,
    batch_size: usize = 32,
    history_entries: usize = 256,
    history_bytes: usize = 8 * 1024 * 1024,
    overflow: enum { reject, drop_newest, drop_oldest } = .reject,
    observer: struct {
        context: ?*anyopaque = null,
        /// Called before a failed batch settles. Use a bounded observer that
        /// does not wait on this queue's writer or drain.
        lost: *const fn (?*anyopaque, Loss) void,
    },
};

/// Keep the queue at a stable address from start through close. Call close
/// and join its producers before deinit. The writer and reservations outlive
/// it. The queue shares its allocator between admissions and settlement.
pub const Queue = struct {
    allocator: Allocator,
    store: native.Store,
    services: native.AppendServices,
    floors: *reservations.Reservations,
    options: Options,
    mutex: Io.Mutex = .init,
    condition: Io.Condition = .init,
    state: enum { idle, open, closing, closed } = .idle,
    worker: ?Io.Future(void) = null,
    pending: std.ArrayList(*Entry),
    active: std.ArrayList(*Entry),
    history: std.ArrayList(*Entry),
    pending_bytes: usize = 0,
    retained_bytes: usize = 0,
    loss: ?Loss = null,

    pub fn init(allocator: Allocator, store: native.Store, services: native.AppendServices, options: Options) Error!Queue {
        if (store.writer.client.read_only or options.capacity == 0 or options.capacity > 4096 or options.bytes == 0 or
            options.batch_size == 0 or options.batch_size > 256 or options.history_entries > 4096) return error.InvalidEvent;
        const floors = store.reservations orelse return error.InvalidEvent;
        var pending: std.ArrayList(*Entry) = try .initCapacity(allocator, options.capacity);
        errdefer pending.deinit(allocator);
        var active: std.ArrayList(*Entry) = try .initCapacity(allocator, @min(options.capacity, options.batch_size));
        errdefer active.deinit(allocator);
        const history: std.ArrayList(*Entry) = try .initCapacity(allocator, options.history_entries);
        return .{ .allocator = allocator, .store = store, .services = services, .floors = floors, .options = options, .pending = pending, .active = active, .history = history };
    }

    pub fn start(queue: *Queue) Error!void {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (queue.state == .open) return;
        if (queue.state != .idle) return error.JournalClosed;
        queue.worker = io.concurrent(run, .{queue}) catch return error.SinkFailed;
        queue.state = .open;
    }

    pub fn emitLossy(queue: *Queue, allocator: Allocator, input: model.Input) Error!Receipt {
        return queue.admit(null, allocator, input);
    }

    /// An enclosing transaction supplies the cold allocation read. The queued
    /// telemetry owns its own later commit even when that transaction rolls back.
    pub fn emitLossyInTransaction(queue: *Queue, tx: *Tx, allocator: Allocator, input: model.Input) Error!Receipt {
        if (tx.writer != queue.store.writer or tx.poisoned) return error.InvalidEvent;
        return queue.admit(tx, allocator, input);
    }

    fn admit(queue: *Queue, tx: ?*Tx, allocator: Allocator, input: model.Input) Error!Receipt {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const event = try queue.store.prepare(scratch.allocator(), input, .unfenced, queue.services);
        if (try queue.indexed(event)) |result| return result;
        const io = queue.store.writer.io;
        const durable = (try queue.floors.cachedFloors(io, event.run_id, event.source_id, event.source_seq)) orelse
            queue.store.allocationFloors(tx, event) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |cause| return cause,
            else => return error.SinkFailed,
        };

        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (queue.state != .open) return error.JournalClosed;
        if (try queue.lookup(event)) |result| return result;
        const allocation = try queue.floors.reserve(io, event.run_id, event.source_id, event.source_seq, durable);
        const size = event.run_id.len + event.source_id.len + event.event_type.len + event.payload_json.len + event.meta_json.len;
        const cost = size + @sizeOf(Entry);
        if (cost > queue.options.bytes) return error.QueueOverflow;
        const full = queue.pending.items.len == queue.options.capacity;
        const available = queue.options.bytes - queue.pending_bytes;
        var evicted = false;
        if (full or cost > available) {
            switch (queue.options.overflow) {
                .reject => return error.QueueOverflow,
                .drop_newest => return .{ .dropped = .{ .seq = allocation.seq, .source_seq = allocation.source_seq } },
                .drop_oldest => {
                    if (queue.pending.items.len == 0 or cost > available + queue.pending.items[0].cost) {
                        return .{ .dropped = .{ .seq = allocation.seq, .source_seq = allocation.source_seq } };
                    }
                    evicted = true;
                },
            }
        }

        const entry = try Entry.create(queue.allocator, event, size, cost, allocation);
        if (evicted) {
            const discarded = queue.pending.orderedRemove(0);
            queue.pending_bytes -= discarded.cost;
            discarded.destroy(queue.allocator);
        }
        queue.pending.appendAssumeCapacity(entry);
        queue.pending_bytes += cost;
        queue.condition.broadcast(io);
        return .{ .accepted = .{ .seq = allocation.seq, .source_seq = allocation.source_seq, .evicted = evicted } };
    }

    fn indexed(queue: *Queue, event: model.PreparedAppend) Error!?Receipt {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (queue.state != .open) return error.JournalClosed;
        return queue.lookup(event);
    }

    fn lookup(queue: *const Queue, event: model.PreparedAppend) Error!?Receipt {
        const seq = event.source_seq orelse return null;
        for ([_][]const *Entry{ queue.active.items, queue.pending.items, queue.history.items }, 0..) |entries, group| {
            for (entries) |entry| {
                const known = entry.event;
                if (known.source_seq != seq or !equal(event.run_id, known.run_id) or !equal(event.source_id, known.source_id)) continue;
                if (event.dedupe == .content and (!equal(event.event_type, known.event_type) or
                    !equal(event.payload_json, known.payload_json) or !equal(event.meta_json, known.meta_json))) return error.IdempotencyConflict;
                return .{ .duplicate = .{ .seq = entry.seq, .source_seq = seq, .status = if (group == 2) .committed else .pending } };
            }
        }
        return null;
    }

    /// Waits for admissions and their publication. Each committed report of
    /// loss is consumed by a single flush or close caller.
    pub fn flush(queue: *Queue) Error!?Loss {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        while (queue.pending.items.len != 0 or queue.active.items.len != 0) try queue.condition.wait(io, &queue.mutex);
        return queue.takeLoss();
    }

    /// Drains admitted work and joins the worker before releasing the
    /// injected writer or reservations. Concurrent callers share the join.
    pub fn close(queue: *Queue) ?Loss {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        while (queue.state == .closing) queue.condition.waitUncancelable(io, &queue.mutex);
        if (queue.state == .closed) {
            const loss = queue.takeLoss();
            queue.mutex.unlock(io);
            return loss;
        }
        const worker = queue.worker;
        queue.worker = null;
        queue.state = .closing;
        queue.condition.broadcast(io);
        queue.mutex.unlock(io);
        if (worker) |running| {
            var task = running;
            task.await(io);
        }
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        queue.state = .closed;
        queue.condition.broadcast(io);
        return queue.takeLoss();
    }

    pub fn deinit(queue: *Queue) Error!void {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (queue.state == .open or queue.state == .closing) return error.ReaderBehind;
        for (queue.history.items) |entry| entry.destroy(queue.allocator);
        queue.history.deinit(queue.allocator);
        queue.active.deinit(queue.allocator);
        queue.pending.deinit(queue.allocator);
        queue.history = .empty;
        queue.active = .empty;
        queue.pending = .empty;
        queue.state = .closed;
    }

    fn takeLoss(queue: *Queue) ?Loss {
        const loss = queue.loss;
        queue.loss = null;
        return loss;
    }

    fn run(queue: *Queue) void {
        while (queue.takeBatch()) {
            const result = queue.store.writer.writeWithOptions(.{ .context = queue, .run = persist }, .{ .partition = queue.batchPartition() });
            if (result) |_| {
                queue.finish(null);
            } else |err| {
                queue.finish(if (err == error.Canceled) .journal_closed else .sink_failed);
            }
        }
    }

    fn batchPartition(queue: *const Queue) ?model.RunId {
        const id = queue.active.items[0].event.run_id;
        for (queue.active.items[1..]) |entry| if (!equal(id, entry.event.run_id)) return null;
        return id;
    }

    fn takeBatch(queue: *Queue) bool {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        while (queue.pending.items.len == 0) {
            if (queue.state == .closing) return false;
            queue.condition.waitUncancelable(io, &queue.mutex);
        }
        const count = @min(queue.options.batch_size, queue.pending.items.len);
        queue.active.appendSliceAssumeCapacity(queue.pending.items[0..count]);
        const rest = queue.pending.items[count..];
        std.mem.copyForwards(*Entry, queue.pending.items[0..rest.len], rest);
        queue.pending.items.len = rest.len;
        queue.condition.broadcast(io);
        return true;
    }

    fn persist(context: ?*anyopaque, tx: *Tx) database.DatabaseError!void {
        const queue: *Queue = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        for (queue.active.items) |entry| {
            const result = queue.store.stageReserved(tx, queue.allocator, entry.event, entry.seq, queue.services.digest) catch |err| {
                switch (err) {
                    error.InvalidEvent => entry.settled = .{ .lost = .invalid_event },
                    error.IdempotencyConflict => entry.settled = .{ .lost = .idempotency_conflict },
                    error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| return cause,
                    else => entry.settled = .{ .lost = .sink_failed },
                }
                continue;
            };
            entry.settled = switch (result) {
                .accepted => |receipt| .{ .accepted = receipt.seq },
                .duplicate => |receipt| .{ .duplicate = receipt.seq },
            };
        }
    }

    fn finish(queue: *Queue, failed_batch: ?model.JournalErrorCode) void {
        const io = queue.store.writer.io;
        var lost: ?Loss = null;
        if (failed_batch) |code| {
            const loss: Loss = .{ .code = code, .count = queue.active.items.len };
            lost = loss;
            queue.options.observer.lost(queue.options.observer.context, loss);
        } else {
            for (queue.active.items) |entry| {
                switch (entry.settled) {
                    .accepted => |seq| {
                        queue.floors.observe(io, entry.event.run_id, seq);
                        settlement.notify(queue.store, entry.event.run_id, 1, .unfenced);
                    },
                    .duplicate => |seq| queue.floors.observe(io, entry.event.run_id, seq),
                    .lost => |code| {
                        queue.options.observer.lost(queue.options.observer.context, .{ .code = code, .count = 1 });
                        if (lost) |*earlier| earlier.count += 1 else lost = .{ .code = code, .count = 1 };
                    },
                }
            }
        }
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (lost) |loss| {
            if (queue.loss) |*first| first.count +|= loss.count else queue.loss = loss;
        }
        for (queue.active.items) |entry| {
            queue.pending_bytes -= entry.cost;
            if (failed_batch == null) {
                switch (entry.settled) {
                    .accepted => |seq| {
                        queue.retain(entry, seq);
                        continue;
                    },
                    .duplicate => |seq| if (entry.event.dedupe == .content) {
                        queue.retain(entry, seq);
                        continue;
                    },
                    .lost => {},
                }
            }
            entry.destroy(queue.allocator);
        }
        queue.active.clearRetainingCapacity();
        queue.condition.broadcast(io);
    }

    fn retain(queue: *Queue, entry: *Entry, seq: model.Seq) void {
        if (queue.options.history_entries == 0 or entry.cost > queue.options.history_bytes) {
            entry.destroy(queue.allocator);
            return;
        }
        while (queue.history.items.len == queue.options.history_entries or entry.cost > queue.options.history_bytes - queue.retained_bytes) {
            const discarded = queue.history.orderedRemove(0);
            queue.retained_bytes -= discarded.cost;
            discarded.destroy(queue.allocator);
        }
        entry.seq = seq;
        queue.retained_bytes += entry.cost;
        queue.history.appendAssumeCapacity(entry);
    }

    pub const testing = if (@import("builtin").is_test) struct {
        pub fn waitForBatch(queue: *Queue, count: usize) (Io.Cancelable || Io.Timeout.Error)!void {
            const io = queue.store.writer.io;
            const deadline: Io.Timeout = .{ .deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) }) };
            try queue.mutex.lock(io);
            defer queue.mutex.unlock(io);
            while (queue.active.items.len != count) try queue.condition.waitTimeout(io, &queue.mutex, deadline);
        }
    } else void;
};

const Entry = struct {
    event: model.PreparedAppend,
    storage: []u8,
    cost: usize,
    seq: model.Seq,
    settled: union(enum) { accepted: model.Seq, duplicate: model.Seq, lost: model.JournalErrorCode } = .{ .lost = .sink_failed },

    fn create(allocator: Allocator, event: model.PreparedAppend, size: usize, cost: usize, reservation: reservations.Reservation) Allocator.Error!*Entry {
        const entry = try allocator.create(Entry);
        errdefer allocator.destroy(entry);
        const storage = try allocator.alloc(u8, size);
        var tail = storage;
        entry.* = .{ .event = event, .storage = storage, .cost = cost, .seq = reservation.seq };
        entry.event.run_id = detach(&tail, event.run_id);
        entry.event.source_id = detach(&tail, event.source_id);
        entry.event.event_type = detach(&tail, event.event_type);
        entry.event.payload_json = detach(&tail, event.payload_json);
        entry.event.meta_json = detach(&tail, event.meta_json);
        entry.event.source_seq = reservation.source_seq;
        return entry;
    }

    fn destroy(entry: *Entry, allocator: Allocator) void {
        allocator.free(entry.storage);
        allocator.destroy(entry);
    }
};

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn detach(tail: *[]u8, value: []const u8) []const u8 {
    const bytes = tail.*[0..value.len];
    @memcpy(bytes, value);
    tail.* = tail.*[value.len..];
    return bytes;
}
