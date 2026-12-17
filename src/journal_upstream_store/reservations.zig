//! Process-local allocation floors for the pinned journal's producer identities.
const std = @import("std");
const model = @import("../journal/model.zig");

const Allocator = std.mem.Allocator;
const Error = Allocator.Error || std.Io.Cancelable || error{ InvalidEvent, QueueOverflow };

pub const Limits = struct {
    runs: usize = 4096,
    producers: usize = 16_384,
};

pub const Floors = struct { seq: model.Seq, source_seq: model.SourceSeq };
pub const LowerBounds = struct { seq: model.Seq, source_seq: ?model.SourceSeq };
pub const Reservation = struct { seq: model.Seq, source_seq: model.SourceSeq };
pub const Allocation = struct { reserved: Reservation, next: Floors };

/// Share one instance across writers for a schema. Reservations are detached
/// from SQL rollback. The durable store supplies lower bounds at each use.
pub const Reservations = struct {
    allocator: Allocator,
    limits: Limits,
    mutex: std.Io.Mutex = .init,
    runs: std.StringHashMapUnmanaged(Run) = .empty,
    producers: usize = 0,

    /// Computes both successor floors before the caller mutates either one.
    pub fn allocate(cached: Floors, durable: Floors, explicit: ?model.SourceSeq) error{InvalidEvent}!Allocation {
        const seq = @max(durable.seq, cached.seq);
        const source_seq = explicit orelse @max(durable.source_seq, cached.source_seq);
        if (seq > model.max_sequence or source_seq > model.max_sequence) return error.InvalidEvent;
        return .{
            .reserved = .{ .seq = seq, .source_seq = source_seq },
            .next = .{ .seq = seq + 1, .source_seq = @max(cached.source_seq, source_seq + 1) },
        };
    }

    const Run = struct {
        next: model.Seq = 0,
        sources: std.StringHashMapUnmanaged(Source) = .empty,

        fn deinit(run: *Run, allocator: Allocator) void {
            var keys = run.sources.keyIterator();
            while (keys.next()) |key| allocator.free(key.*);
            run.sources.deinit(allocator);
        }
    };

    const Source = struct { next: model.SourceSeq, seeded: bool };

    pub fn init(allocator: Allocator, limits: Limits) Error!Reservations {
        if (limits.runs == 0 or limits.runs > 65_536 or limits.producers == 0 or limits.producers > 262_144) return error.InvalidEvent;
        return .{ .allocator = allocator, .limits = limits };
    }

    /// Join the writers and producers before releasing the shared floors.
    pub fn deinit(state: *Reservations) void {
        var entries = state.runs.iterator();
        while (entries.next()) |entry| {
            state.allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(state.allocator);
        }
        state.runs.deinit(state.allocator);
        state.* = undefined;
    }

    /// The caller quiesces this run's scoped and queued work before forgetting
    /// its floors. The next write seeds from the then-current durable rows.
    pub fn forget(state: *Reservations, io: std.Io, id: model.RunId) void {
        state.mutex.lockUncancelable(io);
        defer state.mutex.unlock(io);
        var entry = state.runs.fetchRemove(id) orelse return;
        state.producers -= entry.value.sources.count();
        state.allocator.free(entry.key);
        entry.value.deinit(state.allocator);
    }

    /// Returns both relevant cache floors if the admission can avoid SQL.
    pub fn cachedFloors(state: *Reservations, io: std.Io, id: model.RunId, source: model.SourceId, explicit: ?model.SourceSeq) Error!?LowerBounds {
        try state.mutex.lock(io);
        defer state.mutex.unlock(io);
        const run = state.runs.getPtr(id) orelse return null;
        if (explicit != null) return .{ .seq = run.next, .source_seq = null };
        const producer = run.sources.get(source) orelse return null;
        if (!producer.seeded) return null;
        return .{ .seq = run.next, .source_seq = producer.next };
    }

    /// A queued event may commit at a higher sequence after a peer overtakes
    /// it. The allocation lock is independent of the writer's commit boundary.
    pub fn observe(state: *Reservations, io: std.Io, id: model.RunId, committed: model.Seq) void {
        state.mutex.lockUncancelable(io);
        defer state.mutex.unlock(io);
        if (state.runs.getPtr(id)) |run| run.next = @max(run.next, committed +| 1);
    }

    /// SQL reads happen before this call. The mutex covers only the map
    /// and is never held while waiting for a connection or transaction.
    pub fn reserve(state: *Reservations, io: std.Io, id: model.RunId, source: model.SourceId, explicit: ?model.SourceSeq, durable: LowerBounds) Error!Reservation {
        _ = model.identifierLength(id) catch return error.InvalidEvent;
        _ = model.identifierLength(source) catch return error.InvalidEvent;
        try state.mutex.lock(io);
        defer state.mutex.unlock(io);
        if (state.runs.getPtr(id)) |run| return state.claim(run, source, explicit, durable);
        if (state.runs.count() == state.limits.runs) return error.QueueOverflow;
        var run: Run = .{};
        errdefer run.deinit(state.allocator);
        const key = try state.allocator.dupe(u8, id);
        errdefer state.allocator.free(key);
        try state.runs.ensureUnusedCapacity(state.allocator, 1);
        const coordinates = try state.claim(&run, source, explicit, durable);
        state.runs.putAssumeCapacityNoClobber(key, run);
        return coordinates;
    }

    fn claim(state: *Reservations, run: *Run, source: model.SourceId, explicit: ?model.SourceSeq, durable: LowerBounds) Error!Reservation {
        const cached = run.sources.getPtr(source);
        const trusted = durable.source_seq != null or (if (cached) |value| value.seeded else false);
        if (explicit == null and !trusted) return error.InvalidEvent;
        const allocation = try allocate(.{ .seq = run.next, .source_seq = if (cached) |value| value.next else 0 }, .{
            .seq = durable.seq,
            .source_seq = durable.source_seq orelse 0,
        }, explicit);
        if (cached) |value| {
            value.* = .{ .next = allocation.next.source_seq, .seeded = trusted };
        } else {
            if (state.producers == state.limits.producers) return error.QueueOverflow;
            const key = try state.allocator.dupe(u8, source);
            errdefer state.allocator.free(key);
            try run.sources.putNoClobber(state.allocator, key, .{ .next = allocation.next.source_seq, .seeded = trusted });
            state.producers += 1;
        }
        run.next = allocation.next.seq;
        return allocation.reserved;
    }
};
