//! Bounded ownerless admissions with a scoped background SQL writer.
const std = @import("std");
const builtin = @import("builtin");
const database = @import("../database.zig");
const model = @import("../journal/model.zig");
const policy = @import("../journal/compaction_policy.zig");
const native = @import("../journal_upstream_store.zig");
const reservations = @import("reservations.zig");
const settlement = @import("automatic.zig");
const maintenance = @import("maintenance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.JournalError;
pub const CompactionError = Error || error{CompactionDrainTimedOut};
const Tx = database.Transaction;

pub const Receipt = union(enum) {
    accepted: struct { seq: model.Seq, source_seq: model.SourceSeq, evicted: bool = false },
    duplicate: struct { seq: model.Seq, source_seq: model.SourceSeq, status: enum { pending, committed } },
    dropped: model.Accepted,
};

pub const Loss = struct { code: model.JournalErrorCode, count: usize, checkpoint_seq: ?model.Seq = null };

pub const Options = struct {
    capacity: usize = 256,
    bytes: usize = 32 * 1024 * 1024,
    batch_size: usize = 32,
    history_entries: usize = 256,
    history_bytes: usize = 8 * 1024 * 1024,
    drain_timeout_ms: u32 = 5_000,
    overflow: enum { reject, drop_newest, drop_oldest } = .reject,
    observer: struct {
        context: ?*anyopaque = null,
        /// Called before a failed batch settles. Use a bounded observer that
        /// does not wait on this queue's writer or drain.
        lost: *const fn (?*anyopaque, Loss) void,
    },
};

/// Keep the queue at a stable address from start through close. Call close
/// and join its producers and any enclosing compaction transactions before
/// deinit. The writer and reservations outlive it. The queue shares its
/// allocator between admissions and settlement.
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
    compacting: ?model.RunId = null,
    active_settled: bool = false,
    compactions: usize = 0,
    protections: usize = 0,
    test_sync: if (builtin.is_test) ?*testing.Sync else void = if (builtin.is_test) null else {},

    pub fn init(allocator: Allocator, store: native.Store, services: native.AppendServices, options: Options) Error!Queue {
        if (store.writer.client.read_only or options.capacity == 0 or options.capacity > 4096 or options.bytes == 0 or
            options.batch_size == 0 or options.batch_size > 256 or options.history_entries > 4096 or
            options.drain_timeout_ms == 0 or options.drain_timeout_ms > 30_000) return error.InvalidEvent;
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

    /// Writes through this store also drain queued work before automatic
    /// checkpoint retirement. Join all uses of the returned store, including
    /// enclosing write transactions, before closing and destroying the queue.
    pub fn coordinatedStore(queue: *Queue) native.Store {
        var store = queue.store;
        if (store.compaction) |*options| options.commit = .{
            .context = queue,
            .run = Compaction.checkpoint,
            .retain = retainCoordinator,
            .release = releaseCoordinator,
        };
        return store;
    }

    fn retainCoordinator(context: *anyopaque, io: Io) bool {
        const queue: *Queue = @ptrCast(@alignCast(context));
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (queue.state != .open) return false;
        queue.protections = std.math.add(usize, queue.protections, 1) catch return false;
        return true;
    }

    fn releaseCoordinator(context: *anyopaque, io: Io) void {
        const queue: *Queue = @ptrCast(@alignCast(context));
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        queue.protections -= 1;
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
        if (try queue.indexed(event, tx != null)) |result| return result;
        const io = queue.store.writer.io;
        const durable = (try queue.floors.cachedFloors(io, event.run_id, event.source_id, event.source_seq)) orelse
            queue.store.allocationFloors(tx, event) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |cause| return cause,
            else => return error.SinkFailed,
        };

        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        try queue.waitAdmission(event.run_id, tx != null);
        if (try queue.lookup(event)) |result| return result;
        const allocation = try queue.floors.reserve(io, event.run_id, event.source_id, event.source_seq, durable);
        const size = event.run_id.len + event.source_id.len + event.event_type.len + event.payload_json.len + event.meta_json.len;
        const cost = size + @sizeOf(Entry);
        if (cost > queue.options.bytes) return error.QueueOverflow;
        const full = queue.pending.items.len == queue.options.capacity;
        const available = queue.options.bytes - queue.pending_bytes;
        var eviction: ?usize = null;
        if (full or cost > available) {
            switch (queue.options.overflow) {
                .reject => return error.QueueOverflow,
                .drop_newest => return .{ .dropped = .{ .seq = allocation.seq, .source_seq = allocation.source_seq } },
                .drop_oldest => {
                    const index = queue.oldestEvictable() orelse return .{ .dropped = .{ .seq = allocation.seq, .source_seq = allocation.source_seq } };
                    if (cost > available + queue.pending.items[index].cost) {
                        return .{ .dropped = .{ .seq = allocation.seq, .source_seq = allocation.source_seq } };
                    }
                    eviction = index;
                },
            }
        }

        const entry = try Entry.create(queue.allocator, event, size, cost, allocation);
        if (eviction) |index| {
            const discarded = queue.pending.orderedRemove(index);
            queue.pending_bytes -= discarded.cost;
            discarded.destroy(queue.allocator);
        }
        queue.pending.appendAssumeCapacity(entry);
        queue.pending_bytes += cost;
        queue.condition.broadcast(io);
        return .{ .accepted = .{ .seq = allocation.seq, .source_seq = allocation.source_seq, .evicted = eviction != null } };
    }

    fn oldestEvictable(queue: *const Queue) ?usize {
        for (queue.pending.items, 0..) |entry, index| {
            if (entry.pins == 0 and entry.inline_receipt == null) return index;
        }
        return null;
    }

    fn indexed(queue: *Queue, event: model.PreparedAppend, scoped: bool) Error!?Receipt {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        try queue.waitAdmission(event.run_id, scoped);
        return queue.lookup(event);
    }

    fn waitAdmission(queue: *Queue, run_id: model.RunId, scoped: bool) Error!void {
        const io = queue.store.writer.io;
        while (queue.state == .open) {
            if (queue.compacting) |id| {
                if (equal(run_id, id)) {
                    if (scoped) return error.ReaderBehind;
                    try queue.condition.wait(io, &queue.mutex);
                    continue;
                }
            }
            return;
        }
        return error.JournalClosed;
    }

    fn lookup(queue: *const Queue, event: model.PreparedAppend) Error!?Receipt {
        const seq = event.source_seq orelse return null;
        for ([_][]const *Entry{ queue.active.items, queue.pending.items, queue.history.items }, 0..) |entries, group| {
            for (entries) |entry| {
                const known = entry.event;
                if (known.source_seq != seq or !equal(event.run_id, known.run_id) or !equal(event.source_id, known.source_id)) continue;
                if (event.dedupe == .content and (!equal(event.event_type, known.event_type) or
                    !equal(event.payload_json, known.payload_json) or !equal(event.meta_json, known.meta_json))) return error.IdempotencyConflict;
                return .{ .duplicate = .{
                    .seq = entry.inline_receipt orelse entry.seq,
                    .source_seq = seq,
                    .status = if (group == 2 or entry.inline_receipt != null) .committed else .pending,
                } };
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

    /// Drains admitted events in this run before advancing its retention floor.
    /// Call outside a writer transaction so the queued batch can acquire SQL.
    pub fn compact(queue: *Queue, allocator: Allocator, options: model.CompactOptions, owner: model.OwnerId, services: native.CompactServices, detail: ?*model.ErrorDetail) CompactionError!model.Compacted {
        if (detail) |out| out.* = .{};
        _ = try model.identifierLength(options.run_id);
        var request: Compaction = .{ .queue = queue, .allocator = allocator, .action = .{ .retire = options }, .owner = owner, .services = services, .detail = detail };
        return (try request.run()).compacted;
    }

    /// Stages pending work and retirement in a savepoint of the caller's
    /// writer. The background worker settles the same identities afterward.
    /// The caller keeps reader-registration exclusion through settlement.
    pub fn compactInTransaction(queue: *Queue, tx: *Tx, allocator: Allocator, options: model.CompactOptions, owner: model.OwnerId, services: native.CompactServices, detail: ?*model.ErrorDetail) native.TransactionError!model.Compacted {
        if (detail) |out| out.* = .{};
        if (tx.writer != queue.store.writer or tx.poisoned) return error.InvalidTransaction;
        _ = try model.identifierLength(options.run_id);
        try queue.beginCompaction();
        defer queue.endCompaction();
        const partition = if (queue.store.consensus.run_partitioned) options.run_id else null;
        var request: Compaction = .{ .queue = queue, .allocator = allocator, .action = .{ .retire = options }, .owner = owner, .services = services, .detail = detail, .scoped = true };
        tx.savepointWithOptions(.{ .context = &request, .run = Compaction.apply }, .{ .partition = partition }) catch |err| {
            if (err == error.InvalidStatement) if (request.refusal) |refusal| return refusal;
            return err;
        };
        const result = request.outcome orelse return error.InvalidTransaction;
        return result.compacted;
    }

    fn beginCompaction(queue: *Queue) Error!void {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        if (queue.state != .open) return error.JournalClosed;
        queue.compactions = std.math.add(usize, queue.compactions, 1) catch return error.QueueOverflow;
    }

    fn endCompaction(queue: *Queue) void {
        const io = queue.store.writer.io;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        queue.compactions -= 1;
    }

    fn drainRun(queue: *Queue, run_id: model.RunId, deadline: Io.Clock.Timestamp) CompactionError!void {
        const io = queue.store.writer.io;
        try queue.mutex.lock(io);
        defer queue.mutex.unlock(io);
        while (queue.state == .open) {
            if (queue.compacting == null and !queue.hasWork(run_id)) return;
            if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.CompactionDrainTimedOut;
            if (comptime builtin.is_test) if (queue.test_sync) |sync| sync.draining.set(io);
            queue.condition.waitTimeout(io, &queue.mutex, .{ .deadline = deadline }) catch |err| switch (err) {
                error.Timeout => return error.CompactionDrainTimedOut,
                error.Canceled => return error.Canceled,
            };
        }
        return error.JournalClosed;
    }

    fn hasWork(queue: *const Queue, run_id: model.RunId) bool {
        for (queue.active.items) |entry| if (equal(run_id, entry.event.run_id)) return true;
        for (queue.pending.items) |entry| if (equal(run_id, entry.event.run_id)) return true;
        return false;
    }

    /// Drains admitted work and joins the worker before releasing the
    /// injected writer or reservations. Call outside the writer while work
    /// remains queued. Concurrent callers share the join.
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
        if (queue.state == .open or queue.state == .closing or queue.compactions != 0 or queue.protections != 0) return error.ReaderBehind;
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
            if (comptime builtin.is_test) testing.awaitPermission(queue);
            const result = queue.store.writer.writeWithOptions(.{ .context = queue, .run = persist }, .{
                .partition = queue.batchPartition(),
                .before_unlock = .{ .context = queue, .run = settleBatch },
            });
            if (result) |_| {
                queue.finish(null);
            } else |err| {
                queue.finish(if (err == error.Canceled) .journal_closed else .sink_failed);
            }
        }
    }

    fn settleBatch(context: *anyopaque, io: Io) void {
        const queue: *Queue = @ptrCast(@alignCast(context));
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        queue.active_settled = true;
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
        const selected = queue.pending.items[0..count];
        queue.active_settled = false;
        queue.active.appendSliceAssumeCapacity(selected);
        const rest = queue.pending.items[count..];
        std.mem.copyForwards(*Entry, queue.pending.items[0..rest.len], rest);
        queue.pending.items.len = rest.len;
        queue.condition.broadcast(io);
        return true;
    }

    fn persist(context: ?*anyopaque, tx: *Tx) database.DatabaseError!void {
        const queue: *Queue = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        for (queue.active.items) |entry| {
            if (entry.inline_receipt != null) continue;
            var detail: model.ErrorDetail = .{};
            const result = queue.store.stageReservedWithDetail(tx, queue.allocator, entry.event, entry.seq, queue.services.digest, &detail) catch |err| {
                switch (err) {
                    error.Compacted => {
                        const floor = detail.checkpoint_seq orelse return error.InvalidTransaction;
                        queue.floors.observe(tx.writer.io, entry.event.run_id, floor);
                        entry.settled = .{ .lost = .{ .code = .compacted, .count = 1, .checkpoint_seq = floor } };
                    },
                    error.InvalidEvent => entry.settled = .{ .lost = .{ .code = .invalid_event, .count = 1 } },
                    error.IdempotencyConflict => entry.settled = .{ .lost = .{ .code = .idempotency_conflict, .count = 1 } },
                    error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| return cause,
                    else => entry.settled = .{ .lost = .{ .code = .sink_failed, .count = 1 } },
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
        {
            queue.mutex.lockUncancelable(io);
            defer queue.mutex.unlock(io);
            // Acquisition can fail before the writer's settlement hook runs.
            queue.active_settled = true;
            while (queue.activeHasPins()) queue.condition.waitUncancelable(io, &queue.mutex);
        }
        var lost: ?Loss = null;
        if (failed_batch) |code| {
            var count: usize = 0;
            for (queue.active.items) |entry| {
                if (entry.inline_receipt == null) count += 1;
            }
            if (count != 0) {
                const loss: Loss = .{ .code = code, .count = count };
                lost = loss;
                queue.options.observer.lost(queue.options.observer.context, loss);
            }
        } else {
            for (queue.active.items) |entry| {
                if (entry.inline_receipt != null) continue;
                switch (entry.settled) {
                    .accepted => |seq| {
                        queue.floors.observe(io, entry.event.run_id, seq);
                        settlement.notify(queue.store, entry.event.run_id, 1, .unfenced);
                    },
                    .duplicate => |seq| queue.floors.observe(io, entry.event.run_id, seq),
                    .lost => |loss| {
                        queue.options.observer.lost(queue.options.observer.context, loss);
                        if (lost) |*earlier| earlier.count += 1 else lost = loss;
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
            if (entry.inline_receipt) |seq| {
                if (entry.event.dedupe == .content) {
                    queue.retain(entry, seq);
                    continue;
                }
            } else if (failed_batch == null) {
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

    fn activeHasPins(queue: *const Queue) bool {
        for (queue.active.items) |entry| if (entry.pins != 0) return true;
        return false;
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

    pub const testing = if (builtin.is_test) struct {
        pub const Sync = struct { write: Io.Event = .unset, draining: Io.Event = .unset };

        pub fn coordinate(queue: *Queue, sync: *Sync) void {
            const io = queue.store.writer.io;
            queue.mutex.lockUncancelable(io);
            defer queue.mutex.unlock(io);
            queue.test_sync = sync;
        }

        fn awaitPermission(queue: *Queue) void {
            const io = queue.store.writer.io;
            queue.mutex.lockUncancelable(io);
            const sync = queue.test_sync;
            queue.mutex.unlock(io);
            if (sync) |permit| permit.write.waitUncancelable(io);
        }

        pub fn waitForBatch(queue: *Queue, count: usize) (Io.Cancelable || Io.Timeout.Error)!void {
            const io = queue.store.writer.io;
            const deadline: Io.Timeout = .{ .deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) }) };
            try queue.mutex.lock(io);
            defer queue.mutex.unlock(io);
            while (queue.active.items.len != count) try queue.condition.waitTimeout(io, &queue.mutex, deadline);
        }
    } else void;
};

const Compaction = struct {
    queue: *Queue,
    allocator: Allocator,
    action: union(enum) { retire: model.CompactOptions, checkpoint: model.CheckpointOptions },
    owner: model.OwnerId,
    services: native.CompactServices,
    detail: ?*model.ErrorDetail,
    scoped: bool = false,
    registry: ?*native.ReaderRegistry = null,
    outcome: ?Outcome = null,
    refusal: ?Error = null,

    const Outcome = union(enum) { compacted: model.Compacted, checkpointed };

    fn runId(request: *const Compaction) model.RunId {
        return switch (request.action) {
            inline else => |options| options.run_id,
        };
    }

    fn checkpoint(context: *anyopaque, allocator: Allocator, snapshot: model.CheckpointOptions, owner: model.OwnerId, services: native.CompactServices, registry: *native.ReaderRegistry) policy.Error!void {
        const queue: *Queue = @ptrCast(@alignCast(context));
        var request: Compaction = .{
            .queue = queue,
            .allocator = allocator,
            .action = .{ .checkpoint = snapshot },
            .owner = owner,
            .services = services,
            .detail = null,
            .registry = registry,
        };
        _ = try request.run();
    }

    fn run(request: *Compaction) CompactionError!Outcome {
        const queue = request.queue;
        try queue.beginCompaction();
        defer queue.endCompaction();
        const store = queue.store;
        const id = request.runId();
        const partition = if (store.consensus.run_partitioned) id else null;
        const deadline = Io.Clock.Timestamp.fromNow(store.writer.io, .{ .clock = .awake, .raw = .fromMilliseconds(queue.options.drain_timeout_ms) });
        while (true) {
            try queue.drainRun(id, deadline);
            var lease = if (request.registry) |registry| try registry.guardCompaction(id) else null;
            defer if (lease) |*reader| reader.close();
            if (lease) |*reader| request.services.readers = reader.readerGuard();
            store.writer.writeWithOptions(.{ .context = request, .run = apply }, .{ .partition = partition }) catch |err| {
                if (err == error.InvalidStatement) if (request.refusal) |refusal| return refusal;
                return maintenance.mapWriteError(err);
            };
            if (request.outcome) |result| return result;
        }
    }

    fn apply(context: ?*anyopaque, tx: *Tx) database.DatabaseError!void {
        const request: *Compaction = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        request.outcome = null;
        request.refusal = null;
        const queue = request.queue;
        const io = tx.writer.io;
        {
            try queue.mutex.lock(io);
            defer queue.mutex.unlock(io);
            if (queue.state != .open) {
                request.refusal = error.JournalClosed;
                return error.InvalidStatement;
            }
            if (queue.compacting != null) {
                if (!request.scoped) return;
                request.refusal = error.ReaderBehind;
                return error.InvalidStatement;
            }
            if (!request.scoped and queue.hasWork(request.runId())) return;
            // Recheck after acquiring SQL. A racing batch otherwise waits
            // for the compactor's write and can be overtaken by its new floor.
            queue.compacting = request.runId();
        }
        defer release(queue, io);
        if (request.scoped) try request.stagePending(tx);
        try request.retire(tx);
    }

    fn retire(request: *Compaction, tx: *Tx) database.DatabaseError!void {
        const outcome = request.mutate(tx) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| return cause,
            else => |cause| {
                request.refusal = cause;
                return error.InvalidStatement;
            },
        };
        const floor = switch (outcome) {
            .compacted => |success| success.checkpoint_seq,
            .checkpointed => request.action.checkpoint.seq,
        };
        request.queue.floors.observe(tx.writer.io, request.runId(), floor);
        request.outcome = outcome;
    }

    fn mutate(request: *const Compaction, tx: *Tx) native.TransactionError!Outcome {
        const store = request.queue.store;
        switch (request.action) {
            .retire => |options| return .{ .compacted = try store.compactInTransaction(tx, request.allocator, options, request.owner, request.services, request.detail) },
            .checkpoint => |snapshot| {
                const millis = try store.timestamp(request.services.clock);
                try maintenance.checkpointAndCompact(store.writer, tx, snapshot, request.owner, store.consensus, millis, store.retirement(request.allocator, request.services));
                return .checkpointed;
            },
        }
    }

    fn stagePending(request: *const Compaction, tx: *Tx) database.DatabaseError!void {
        const queue = request.queue;
        const io = tx.writer.io;
        var scratch: std.heap.ArenaAllocator = .init(request.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var protection: ?*InlineProtection = null;
        {
            try queue.mutex.lock(io);
            defer queue.mutex.unlock(io);
            const active = if (queue.active_settled) &.{} else queue.active.items;
            for ([_][]const *Entry{ active, queue.pending.items }) |entries| {
                for (entries) |entry| {
                    if (entry.inline_receipt != null or !equal(entry.event.run_id, request.runId())) continue;
                    const batch = protection orelse try InlineProtection.attach(queue, tx);
                    protection = batch;
                    const pins = std.math.add(usize, entry.pins, 1) catch return error.OutOfMemory;
                    try batch.staged.append(batch.allocator, .{ .entry = entry });
                    entry.pins = pins;
                }
            }
        }
        const batch = protection orelse return;
        for (batch.staged.items) |*item| {
            const entry = item.entry;
            const result = queue.store.stageReserved(tx, arena, entry.event, entry.seq, queue.services.digest) catch |err| switch (err) {
                error.InvalidEvent, error.IdempotencyConflict => continue,
                error.OutOfMemory, error.Canceled, error.Busy, error.Constraint, error.DatabaseIo, error.Schema, error.UnsupportedBackend, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed, error.InvalidStatement, error.InvalidTransaction => |cause| return cause,
                else => return error.UnknownDatabaseFailure,
            };
            const seq = switch (result) {
                .accepted, .duplicate => |receipt| receipt.seq,
            };
            item.receipt = seq;
            queue.floors.observe(io, entry.event.run_id, seq);
            if (result == .accepted and queue.store.observesCommits()) try settlement.register(&queue.store, tx, entry.event.run_id, .unfenced);
        }
    }

    fn release(queue: *Queue, io: Io) void {
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        queue.compacting = null;
        queue.condition.broadcast(io);
    }
};

const InlineProtection = struct {
    queue: *Queue,
    allocator: Allocator,
    staged: std.ArrayList(struct { entry: *Entry, receipt: ?model.Seq = null }) = .empty,

    fn attach(queue: *Queue, tx: *Tx) database.DatabaseError!*InlineProtection {
        const total = std.math.add(usize, queue.protections, 1) catch return error.OutOfMemory;
        const allocator = tx.writer.allocator;
        const protection = try allocator.create(InlineProtection);
        var attached = false;
        errdefer if (!attached) allocator.destroy(protection);
        protection.* = .{ .queue = queue, .allocator = allocator };
        try tx.afterRollback(.{ .context = protection, .run = rollback });
        queue.protections = total;
        attached = true;
        try tx.afterCommitLocked(.{ .context = protection, .run = commit });
        return protection;
    }

    fn rollback(context: ?*anyopaque, io: Io) database.DatabaseError!void {
        const protection: *InlineProtection = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        protection.clear(io, false);
    }

    fn commit(context: *anyopaque, io: Io) void {
        const protection: *InlineProtection = @ptrCast(@alignCast(context));
        protection.clear(io, true);
    }

    fn clear(protection: *InlineProtection, io: Io, committed: bool) void {
        defer protection.allocator.destroy(protection);
        defer protection.staged.deinit(protection.allocator);
        const queue = protection.queue;
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        for (protection.staged.items) |item| {
            const entry = item.entry;
            if (committed and item.receipt != null) entry.inline_receipt = item.receipt;
            entry.pins -= 1;
        }
        queue.protections -= 1;
        queue.condition.broadcast(io);
    }
};

const Entry = struct {
    event: model.PreparedAppend,
    storage: []u8,
    cost: usize,
    seq: model.Seq,
    pins: usize = 0,
    inline_receipt: ?model.Seq = null,
    settled: union(enum) { accepted: model.Seq, duplicate: model.Seq, lost: Loss } = .{ .lost = .{ .code = .sink_failed, .count = 1 } },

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
