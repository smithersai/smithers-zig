//! A manually driven clock for native engine and retry tests.
const std = @import("std");
const engine = @import("../engine.zig");
const retry = @import("../model/retry.zig");
const seeded_random = @import("seeded_random.zig");

pub const Error = std.Io.Cancelable || error{ TestClockClosed, ClockReversal, ClockOverflow };

pub const Time = struct { wall_ms: i64, monotonic_ms: u64 };
pub const Advancement = struct { time: Time, woken: usize };

const Sleeper = struct {
    node: std.DoublyLinkedList.Node = .{},
    event: std.Io.Event = .unset,
    deadline: u128,
    state: enum { waiting, elapsed, closed } = .waiting,
};

/// Borrow the same Io for every caller. Keep this value at a stable address
/// while callers are active, and join them after close before releasing it.
pub const TestClock = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    sleepers: std.DoublyLinkedList = .{},
    pending: usize = 0,
    time: Time,
    entropy: seeded_random.SeededRandom,
    closed: bool = false,

    pub const Options = struct {
        wall_ms: i64 = 0,
        seed: u32 = seeded_random.SeededRandom.default_seed,
    };

    pub fn init(io: std.Io, options: Options) TestClock {
        return .{
            .io = io,
            .time = .{ .wall_ms = options.wall_ms, .monotonic_ms = 0 },
            .entropy = .init(options.seed),
        };
    }

    pub fn read(clock: *TestClock) Time {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.time;
    }

    /// Set wall time independently of elapsed time and waiting deadlines.
    pub fn setWall(clock: *TestClock, milliseconds: i64) Error!void {
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        if (clock.closed) return error.TestClockClosed;
        clock.time.wall_ms = milliseconds;
    }

    pub fn sleep(clock: *TestClock, milliseconds: u32) std.Io.Cancelable!void {
        var sleeper: Sleeper = .{ .deadline = undefined };
        {
            try clock.mutex.lock(clock.io);
            defer clock.mutex.unlock(clock.io);
            if (clock.closed) return error.Canceled;
            if (milliseconds == 0) return;
            sleeper.deadline = @as(u128, clock.time.monotonic_ms) + milliseconds;
            clock.insert(&sleeper);
            clock.pending += 1;
            clock.changed.broadcast(clock.io);
        }
        defer {
            clock.mutex.lockUncancelable(clock.io);
            defer clock.mutex.unlock(clock.io);
            if (sleeper.state == .waiting) {
                clock.unlink(&sleeper);
                clock.changed.broadcast(clock.io);
            }
        }
        try sleeper.event.wait(clock.io);
        if (sleeper.state == .closed) return error.Canceled;
    }

    pub fn waitForSleeps(clock: *TestClock, count: usize) Error!void {
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        while (!clock.closed and clock.pending < count) {
            try clock.changed.wait(clock.io, &clock.mutex);
        }
        if (clock.closed) return error.TestClockClosed;
    }

    pub fn pendingSleeps(clock: *TestClock) usize {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.pending;
    }

    /// Advance to the next due deadline or to target when none is due. The
    /// caller can join or synchronize the released callers before stepping
    /// again, so their follow-up sleeps are registered at the right time.
    pub fn advanceToward(clock: *TestClock, target: u64) Error!Advancement {
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        if (clock.closed) return error.TestClockClosed;
        if (target < clock.time.monotonic_ms) return error.ClockReversal;
        const end: u64 = if (clock.sleepers.first) |node| @intCast(@min(target, fromNode(node).deadline)) else target;
        const wall = std.math.cast(i64, @as(i128, clock.time.wall_ms) + end - clock.time.monotonic_ms) orelse
            return error.ClockOverflow;
        clock.time = .{ .wall_ms = wall, .monotonic_ms = end };
        var woken: usize = 0;
        while (clock.sleepers.first) |node| {
            const sleeper = fromNode(node);
            if (sleeper.deadline != end) break;
            clock.unlink(sleeper);
            sleeper.state = .elapsed;
            sleeper.event.set(clock.io);
            woken += 1;
        }
        if (woken != 0) clock.changed.broadcast(clock.io);
        return .{ .time = clock.time, .woken = woken };
    }

    pub fn close(clock: *TestClock) void {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        clock.closed = true;
        while (clock.sleepers.first) |node| {
            const sleeper = fromNode(node);
            clock.unlink(sleeper);
            sleeper.state = .closed;
            sleeper.event.set(clock.io);
        }
        clock.changed.broadcast(clock.io);
    }

    pub fn engineClock(clock: *TestClock) engine.Clock {
        return .{ .context = clock, .now_ms = nowAdapter };
    }

    pub fn retryClock(clock: *TestClock) retry.Clock {
        return .{ .context = clock, .now = nowAdapter, .sleep = sleepAdapter, .random = randomAdapter };
    }

    pub fn random(clock: *TestClock) std.Random {
        return .init(clock, fillAdapter);
    }

    fn insert(clock: *TestClock, sleeper: *Sleeper) void {
        var next = clock.sleepers.last;
        while (next) |node| : (next = node.prev) {
            if (fromNode(node).deadline > sleeper.deadline) continue;
            clock.sleepers.insertAfter(node, &sleeper.node);
            return;
        }
        clock.sleepers.prepend(&sleeper.node);
    }

    fn unlink(clock: *TestClock, sleeper: *Sleeper) void {
        clock.sleepers.remove(&sleeper.node);
        clock.pending -= 1;
    }

    fn fromNode(node: *std.DoublyLinkedList.Node) *Sleeper {
        return @alignCast(@fieldParentPtr("node", node));
    }

    fn fromContext(context: ?*anyopaque) *TestClock {
        return @ptrCast(@alignCast(context.?));
    }

    fn nowAdapter(context: ?*anyopaque, _: std.Io) i64 {
        return fromContext(context).read().wall_ms;
    }

    fn sleepAdapter(context: ?*anyopaque, _: std.Io, milliseconds: u32) std.Io.Cancelable!void {
        return fromContext(context).sleep(milliseconds);
    }

    fn randomAdapter(context: ?*anyopaque, _: std.Io) f64 {
        const clock = fromContext(context);
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.entropy.nextDouble();
    }

    fn fillAdapter(clock: *TestClock, bytes: []u8) void {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        clock.entropy.fill(bytes);
    }
};
