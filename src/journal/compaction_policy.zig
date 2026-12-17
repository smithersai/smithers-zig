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
};

/// Keep one policy per journal service. The host joins its writers before
/// calling deinit. Journal stores continue to own all durable state.
pub const Policy = struct {
    allocator: Allocator,
    options: Options,
    mutex: Io.Mutex = .init,
    counts: std.StringHashMapUnmanaged(Tally) = .empty,

    const Tally = struct { commits: u64, active: bool = false };

    pub fn init(allocator: Allocator, options: Options) Error!Policy {
        if (options.entry_threshold == 0 or options.entry_threshold > model.max_timestamp or
            options.capture_timeout_ms == 0 or options.capture_timeout_ms > capture_ceiling_ms) return error.InvalidEvent;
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
        policy.maintain(log, id, committed, fence) catch |err| policy.options.observer.failure(policy.options.observer.context, err);
    }

    fn maintain(policy: *Policy, log: journal.Journal, id: model.RunId, committed: u64, fence: model.Fence) Error!void {
        _ = try model.identifierLength(id);
        const owner = (try policy.claim(log, id, committed, fence)) orelse return;
        const result = policy.attempt(log, id, owner);
        if (result) |_| {
            try policy.settle(log, id, true);
        } else |err| {
            try policy.settle(log, id, false);
            return err;
        }
    }

    fn claim(policy: *Policy, log: journal.Journal, id: model.RunId, committed: u64, fence: model.Fence) Error!?model.OwnerId {
        try policy.mutex.lock(log.io);
        defer policy.mutex.unlock(log.io);

        const tally = if (policy.counts.getPtr(id)) |known| existing: {
            if (known.active) return null;
            known.commits +|= committed;
            break :existing known;
        } else fresh: {
            const actual = try count(log, id);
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

    fn choose(policy: *Policy, tally: *Tally, fence: model.Fence) ?model.OwnerId {
        if (tally.commits < policy.options.entry_threshold) return null;
        switch (fence) {
            .unfenced => return null,
            .owned => |owner| {
                tally.active = true;
                return owner;
            },
        }
    }

    fn attempt(policy: *Policy, log: journal.Journal, id: model.RunId, owner: model.OwnerId) Error!void {
        const tail = (try log.head(id)).max_seq orelse return;
        var arena: std.heap.ArenaAllocator = .init(policy.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        const state = try policy.snapshot(allocator, log.io, id, tail);
        var checkpoint = try log.checkpoint(allocator, .{ .run_id = id, .seq = tail, .state_json = state }, owner, null);
        defer checkpoint.deinit();
        _ = try log.compact(.{ .run_id = id, .up_to = tail }, owner, null);
    }

    fn settle(policy: *Policy, log: journal.Journal, id: model.RunId, recount: bool) Error!void {
        policy.mutex.lockUncancelable(log.io);
        defer policy.mutex.unlock(log.io);
        const tally = policy.counts.getPtr(id) orelse return error.InvalidEvent;
        tally.* = .{ .commits = 0 };
        if (recount) tally.commits = try count(log, id);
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
                const state = try result;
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
