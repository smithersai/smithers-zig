//! Automatic checkpoints triggered by committed, fenced journal writes.
const std = @import("std");
const journal = @import("../journal.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const capture_ceiling_ms = 30_000;

pub const Error = model.JournalError || error{ CaptureTimedOut, CaptureUnavailable };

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
    failure: *const fn (?*anyopaque, Error) void,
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

/// Keep one policy per journal service. The host joins its writers before
/// calling deinit. Journal stores continue to own all durable state.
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
        if (committed == 0) return;
        policy.maintain(log, id, committed, fence) catch |err| switch (err) {
            error.Canceled => log.io.recancel(),
            else => policy.options.observer.failure(policy.options.observer.context, err),
        };
    }

    fn maintain(policy: *Policy, log: journal.Journal, id: model.RunId, committed: u64, fence: model.Fence) Error!void {
        _ = try model.identifierLength(id);
        const owner = (try policy.claim(log, id, committed, fence)) orelse return;
        // One follow-up handles a threshold crossed while capture was in
        // flight. Keep the caller's work bounded during sustained writes.
        for (0..2) |index| {
            const changed = policy.attempt(log, id, owner) catch |err| {
                policy.dampen(log.io, id);
                return err;
            };
            if (!try policy.settle(log, id, changed and index == 0)) return;
        }
    }

    fn claim(policy: *Policy, log: journal.Journal, id: model.RunId, committed: u64, fence: model.Fence) Error!?model.OwnerId {
        try policy.mutex.lock(log.io);
        defer policy.mutex.unlock(log.io);

        const tally = if (policy.counts.getPtr(id)) |known| existing: {
            known.commits +|= committed;
            known.cooldown -|= committed;
            if (known.active) return null;
            break :existing known;
        } else fresh: {
            const actual = try count(log, id);
            if (policy.counts.count() == policy.options.max_tracked_runs) try policy.evictIdle();
            const owned = try policy.allocator.dupe(u8, id);
            errdefer policy.allocator.free(owned);
            const entry = try policy.counts.getOrPut(policy.allocator, owned);
            entry.value_ptr.* = .{ .commits = actual };
            break :fresh entry.value_ptr;
        };
        // A first observation counts the just-committed rows through the
        // durable read. Later observations add the receipt's committed count.
        return policy.choose(tally, fence);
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

    fn attempt(policy: *Policy, log: journal.Journal, id: model.RunId, owner: model.OwnerId) Error!bool {
        const storage = log.store.vtable.automatic_compaction orelse return error.CaptureUnavailable;
        const target = (try storage.candidate(log.store.context, log.io, id, policy.options.max_retired_rows)) orelse return false;
        var arena: std.heap.ArenaAllocator = .init(policy.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        const state = try policy.snapshot(allocator, log.io, id, target);
        if (state.len > policy.options.max_snapshot_bytes or !try std.json.validate(allocator, state)) return error.CheckpointInvalid;
        _ = try storage.commit(log.store.context, log.io, allocator, .{ .run_id = id, .seq = target, .state_json = state }, owner, try log.currentTime(), log.fingerprint());
        return true;
    }

    fn settle(policy: *Policy, log: journal.Journal, id: model.RunId, retry: bool) Error!bool {
        policy.mutex.lockUncancelable(log.io);
        defer policy.mutex.unlock(log.io);
        const tally = policy.counts.getPtr(id) orelse return error.InvalidEvent;
        tally.active = false;
        tally.commits = try count(log, id);
        // The retained checkpoint alone cannot benefit from another attempt.
        tally.active = retry and tally.commits > 1 and tally.commits >= policy.options.entry_threshold;
        return tally.active;
    }

    fn dampen(policy: *Policy, io: Io, id: model.RunId) void {
        policy.mutex.lockUncancelable(io);
        defer policy.mutex.unlock(io);
        const tally = policy.counts.getPtr(id) orelse return;
        tally.active = false;
        tally.cooldown = policy.options.entry_threshold;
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

    fn count(log: journal.Journal, id: model.RunId) Error!u64 {
        const query = log.store.vtable.retained_count orelse return error.ReadFailed;
        return query(log.store.context, log.io, id);
    }
};
