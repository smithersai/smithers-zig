//! Automatic checkpoints triggered by committed, fenced journal writes.
const std = @import("std");
const journal = @import("../journal.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const capture_ceiling_ms = 30_000;

pub const Error = model.JournalError || error{ CaptureTimedOut, CaptureUnavailable, CompactionDrainTimedOut };

pub const Capture = struct {
    context: ?*anyopaque,
    /// A scoped replay snapshot at the supplied sequence. The supplied
    /// allocator owns the returned JSON until the attempt ends. Implementations
    /// honor Io cancellation so a timed-out capture can be joined.
    run: *const fn (?*anyopaque, Allocator, Io, model.RunId, model.Seq, Io.Clock.Timestamp) Error![]const u8,

    fn invoke(capture: Capture, allocator: Allocator, io: Io, id: model.RunId, seq: model.Seq, due: Io.Clock.Timestamp) Error![]const u8 {
        return capture.run(capture.context, allocator, io, id, seq, due);
    }
};

pub const Observer = struct {
    context: ?*anyopaque = null,
    /// The run identifier is borrowed for this observation.
    failure: *const fn (?*anyopaque, model.RunId, Error) void,
};

pub const Options = struct {
    entry_threshold: u64,
    capture: Capture,
    observer: Observer,
    capture_timeout_ms: u32 = capture_ceiling_ms,
    max_snapshot_bytes: usize = 1024 * 1024,
    max_retired_rows: u32 = 256,
    max_tracked_runs: usize = 1024,
};

/// Supplies the committed view and the atomic retirement for one journal.
pub const Target = struct {
    context: *const anyopaque,
    io: Io,
    count: *const fn (*const anyopaque, model.RunId) model.JournalError!u64,
    candidate: *const fn (*const anyopaque, model.RunId, u32) model.JournalError!?model.Seq,
    commit: *const fn (*const anyopaque, Allocator, model.CheckpointOptions, model.OwnerId) Error!void,
};

/// Keep one policy per journal service. The host joins its writers before
/// calling deinit. A shared policy uses a thread-safe allocator. Journal
/// stores continue to own all durable state.
pub const Policy = struct {
    allocator: Allocator,
    options: Options,
    mutex: Io.Mutex = .init,
    counts: std.StringHashMapUnmanaged(Tally) = .empty,

    const Tally = struct { commits: u64, cooldown: u64 = 0, active: bool = false };

    pub fn init(allocator: Allocator, options: Options) Error!Policy {
        if (options.entry_threshold == 0 or options.entry_threshold > model.max_timestamp or
            options.capture_timeout_ms == 0 or options.capture_timeout_ms > capture_ceiling_ms or
            options.max_snapshot_bytes == 0 or options.max_snapshot_bytes > 16 * 1024 * 1024 or
            options.max_retired_rows == 0 or options.max_retired_rows > 4096 or
            options.max_tracked_runs == 0 or options.max_tracked_runs > 4096) return error.InvalidEvent;
        return .{ .allocator = allocator, .options = options };
    }

    pub fn deinit(policy: *Policy) void {
        var keys = policy.counts.keyIterator();
        while (keys.next()) |key| policy.allocator.free(key.*);
        policy.counts.deinit(policy.allocator);
        policy.* = undefined;
    }

    /// Report only fresh commits, after the transaction has settled. Batch
    /// callers can report a committed count through the same service.
    pub fn noteCommitted(policy: *Policy, log: journal.Journal, id: model.RunId, committed: u64, fence: model.Fence) void {
        const target: Target = .{ .context = &log, .io = log.io, .count = Native.count, .candidate = Native.candidate, .commit = Native.commit };
        policy.noteThrough(target, id, committed, fence);
    }

    /// A Target and its borrowed identifiers are used only for this call.
    pub fn noteThrough(policy: *Policy, target: Target, id: model.RunId, committed: u64, fence: model.Fence) void {
        policy.noteCancellable(target, id, committed, fence) catch target.io.recancel();
    }

    /// A scoped writer can handle cancellation after releasing its publication
    /// state. Maintenance failures still go to the injected observer.
    pub fn noteCancellable(policy: *Policy, target: Target, id: model.RunId, committed: u64, fence: model.Fence) Io.Cancelable!void {
        if (committed == 0) return;
        policy.maintain(target, id, committed, fence) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => policy.options.observer.failure(policy.options.observer.context, id, err),
        };
    }

    fn maintain(policy: *Policy, target: Target, id: model.RunId, committed: u64, fence: model.Fence) Error!void {
        _ = try model.identifierLength(id);
        const owner = (try policy.claim(target, id, committed, fence)) orelse return;
        // One follow-up handles a threshold crossed while capture was in
        // flight. Keep the caller's work bounded during sustained writes.
        for (0..2) |index| {
            const changed = policy.attempt(target, id, owner) catch |err| {
                policy.finishFailure(target.io, id, err);
                return err;
            };
            const again = policy.settle(target, id, changed and index == 0) catch |err| {
                policy.finishFailure(target.io, id, err);
                return err;
            };
            if (!again) return;
        }
    }

    fn claim(policy: *Policy, target: Target, id: model.RunId, committed: u64, fence: model.Fence) Error!?model.OwnerId {
        {
            try policy.mutex.lock(target.io);
            defer policy.mutex.unlock(target.io);
            if (policy.counts.getPtr(id)) |known| return policy.add(known, committed, fence);
        }
        const actual = try target.count(target.context, id);
        try policy.mutex.lock(target.io);
        defer policy.mutex.unlock(target.io);
        if (policy.counts.getPtr(id)) |known| return policy.add(known, committed, fence);
        if (policy.counts.count() == policy.options.max_tracked_runs) try policy.evictIdle();
        const owned = try policy.allocator.dupe(u8, id);
        errdefer policy.allocator.free(owned);
        const entry = try policy.counts.getOrPut(policy.allocator, owned);
        entry.value_ptr.* = .{ .commits = actual };
        return policy.choose(entry.value_ptr, fence);
    }

    fn add(policy: *Policy, known: *Tally, committed: u64, fence: model.Fence) ?model.OwnerId {
        known.commits +|= committed;
        known.cooldown -|= committed;
        if (known.active) return null;
        return policy.choose(known, fence);
    }

    fn evictIdle(policy: *Policy) Error!void {
        var entries = policy.counts.iterator();
        while (entries.next()) |entry| {
            if (entry.value_ptr.active) continue;
            const key = entry.key_ptr.*;
            if (!policy.counts.remove(key)) return error.CaptureUnavailable;
            policy.allocator.free(key);
            return;
        }
        return error.CaptureUnavailable;
    }

    fn choose(policy: *Policy, tally: *Tally, fence: model.Fence) ?model.OwnerId {
        if (tally.cooldown != 0 or tally.commits < policy.options.entry_threshold) return null;
        switch (fence) {
            .unfenced => return null,
            .owned => |owner| {
                tally.active = true;
                return owner;
            },
        }
    }

    fn attempt(policy: *Policy, target: Target, id: model.RunId, owner: model.OwnerId) Error!bool {
        const seq = (try target.candidate(target.context, id, policy.options.max_retired_rows)) orelse return false;
        var arena: std.heap.ArenaAllocator = .init(policy.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        const state = try policy.snapshot(allocator, target.io, id, seq);
        if (state.len > policy.options.max_snapshot_bytes or !try std.json.validate(allocator, state)) return error.CheckpointInvalid;
        try target.commit(target.context, allocator, .{ .run_id = id, .seq = seq, .state_json = state }, owner);
        return true;
    }

    fn settle(policy: *Policy, target: Target, id: model.RunId, retry: bool) Error!bool {
        const before = read: {
            policy.mutex.lockUncancelable(target.io);
            defer policy.mutex.unlock(target.io);
            break :read (policy.counts.get(id) orelse return error.InvalidEvent).commits;
        };
        const actual = try target.count(target.context, id);
        policy.mutex.lockUncancelable(target.io);
        defer policy.mutex.unlock(target.io);
        const tally = policy.counts.getPtr(id) orelse return error.InvalidEvent;
        // Receipts reported during the durable count may already be included
        // in it. Keeping that overlap can trigger one extra attempt, while a
        // subsequent recount reconciles it.
        tally.commits = actual +| (tally.commits -| before);
        // The retained checkpoint alone cannot benefit from another attempt.
        tally.active = retry and tally.commits > 1 and tally.commits >= policy.options.entry_threshold;
        return tally.active;
    }

    fn finishFailure(policy: *Policy, io: Io, id: model.RunId, failure: Error) void {
        policy.mutex.lockUncancelable(io);
        defer policy.mutex.unlock(io);
        const tally = policy.counts.getPtr(id) orelse return;
        tally.active = false;
        if (failure != error.Canceled) tally.cooldown = policy.options.entry_threshold;
    }

    fn snapshot(policy: *Policy, allocator: Allocator, io: Io, id: model.RunId, seq: model.Seq) Error![]const u8 {
        const due: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(policy.options.capture_timeout_ms) });
        const timeout: Io.Timeout = .{ .deadline = due };
        const Result = union(enum) { captured: Error![]const u8, elapsed: Io.Cancelable!void };
        var results: [2]Result = undefined;
        var race = Io.Select(Result).init(io, &results);
        defer race.cancelDiscard();
        race.concurrent(.elapsed, Io.Timeout.sleep, .{ timeout, io }) catch return error.CaptureUnavailable;
        const capture = policy.options.capture;
        race.concurrent(.captured, Capture.invoke, .{ capture, allocator, io, id, seq, due }) catch return error.CaptureUnavailable;
        switch (try race.await()) {
            .elapsed => |result| {
                try result;
                return error.CaptureTimedOut;
            },
            .captured => |result| {
                const state = result catch |err| switch (err) {
                    error.Canceled => return error.CaptureUnavailable,
                    else => |cause| return cause,
                };
                if (due.durationFromNow(io).raw.nanoseconds <= 0) return error.CaptureTimedOut;
                return state;
            },
        }
    }
};

const Native = struct {
    fn count(context: *const anyopaque, id: model.RunId) model.JournalError!u64 {
        const log: *const journal.Journal = @ptrCast(@alignCast(context));
        const query = log.store.vtable.retained_count orelse return error.ReadFailed;
        return query(log.store.context, log.io, id);
    }

    fn candidate(context: *const anyopaque, id: model.RunId, limit: u32) model.JournalError!?model.Seq {
        const log: *const journal.Journal = @ptrCast(@alignCast(context));
        const storage = log.store.vtable.automatic_compaction orelse return error.ReadFailed;
        return storage.candidate(log.store.context, log.io, id, limit);
    }

    fn commit(context: *const anyopaque, allocator: Allocator, snapshot: model.CheckpointOptions, owner: model.OwnerId) model.JournalError!void {
        const log: *const journal.Journal = @ptrCast(@alignCast(context));
        const storage = log.store.vtable.automatic_compaction orelse return error.SinkFailed;
        _ = try storage.commit(log.store.context, log.io, allocator, snapshot, owner, try log.currentTime(), log.fingerprint());
    }
};
