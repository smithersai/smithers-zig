//! An explicitly tracked TestClock driver with Effect's wake-and-settle ordering.
const std = @import("std");
const retry_policy = @import("../retry_policy.zig");
const seeded_random = @import("seeded_random.zig");
const Io = std.Io;

pub const Error = Io.Cancelable || error{
    TestClockClosed,
    ClockOverflow,
    ClockTaskLimit,
    ClockSettleLimit,
    InvalidClockTask,
};

pub const Time = struct {
    wall_ns: i96,
    monotonic_ns: u128,
};

pub const Adjustment = struct {
    time: Time,
    woken: usize,
};

pub const Stats = struct { runnable: usize, timers: usize, gated: usize, tasks: usize };

const Wait = struct {
    node: std.DoublyLinkedList.Node = .{},
    event: Io.Event = .unset,
    task: *Task,
    on: union(enum) { timer: f64, gate: *Gate },
    status: enum { waiting, ready, closed } = .waiting,
};

/// Every worker enrolls before it starts, and finishes after its final
/// tracked operation. A timer's resumed work can enroll more workers before
/// it blocks or finishes. The driver waits for all enrolled work to settle.
pub const SettledClock = struct {
    io: Io,
    options: Options,
    mutex: Io.Mutex = .init,
    driver: Io.Mutex = .init,
    changed: Io.Condition = .init,
    time: Time,
    timestamp_ms: f64,
    entropy: seeded_random.SeededRandom,
    timers: std.DoublyLinkedList = .{},
    gated: std.DoublyLinkedList = .{},
    counts: Stats = .{ .runnable = 0, .timers = 0, .gated = 0, .tasks = 0 },
    closed: bool = false,

    pub const Options = struct {
        wall_ns: i96 = 0,
        seed: u32 = seeded_random.SeededRandom.default_seed,
        max_tasks: usize = 4096,
        max_wakes_per_adjustment: usize = 100_000,
    };

    pub fn init(io: Io, options: Options) SettledClock {
        return .{
            .io = io,
            .options = options,
            .time = .{ .wall_ns = options.wall_ns, .monotonic_ns = 0 },
            .timestamp_ms = toMillis(options.wall_ns),
            .entropy = .init(options.seed),
        };
    }

    pub fn read(clock: *SettledClock) Time {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.time;
    }

    pub fn stats(clock: *SettledClock) Stats {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.counts;
    }

    pub fn nowMillis(clock: *SettledClock) f64 {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.timestamp_ms;
    }

    pub fn random(clock: *SettledClock) std.Random {
        return .init(clock, fill);
    }

    pub fn nextDouble(clock: *SettledClock) f64 {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.entropy.nextDouble();
    }

    pub fn enroll(clock: *SettledClock) Error!Task {
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        if (clock.closed) return error.TestClockClosed;
        if (clock.counts.tasks >= clock.options.max_tasks) return error.ClockTaskLimit;
        clock.counts.tasks += 1;
        clock.counts.runnable += 1;
        return .{ .clock = clock };
    }

    pub fn waitSettled(clock: *SettledClock) Error!void {
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        return clock.waitLocked();
    }

    pub fn adjust(clock: *SettledClock, duration: Io.Duration) Error!Adjustment {
        return clock.drive(.{ .elapsed = duration.nanoseconds });
    }

    /// Absolute wall-time adjustment also drains wall timers. Moving back
    /// changes wall time without decreasing monotonic time.
    pub fn setTime(clock: *SettledClock, wall_ns: i96) Error!Adjustment {
        return clock.drive(.{ .absolute = wall_ns });
    }

    pub fn setTimeMillis(clock: *SettledClock, wall_ms: f64) Error!Adjustment {
        return clock.drive(.{ .millis = wall_ms });
    }

    fn drive(clock: *SettledClock, destination: union(enum) { absolute: i96, millis: f64, elapsed: i96 }) Error!Adjustment {
        try clock.driver.lock(clock.io);
        defer clock.driver.unlock(clock.io);
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        try clock.waitLocked();
        const initial = clock.time;
        const target, const final_wall = switch (destination) {
            .absolute => |time| .{ toMillis(time), time },
            .millis => |time| .{ time, try wallNanos(time) },
            .elapsed => |interval| blk: {
                const wall = std.math.add(i96, initial.wall_ns, interval) catch return error.ClockOverflow;
                break :blk .{ clock.timestamp_ms + toMillis(interval), wall };
            },
        };
        const adjusted_mono: ?u128 = if (destination == .elapsed and destination.elapsed > 0)
            std.math.add(u128, initial.monotonic_ns, @intCast(destination.elapsed)) catch return error.ClockOverflow
        else
            null;
        var woken: usize = 0;
        while (clock.timers.first) |node| {
            const waiter = fromNode(node);
            const deadline = waiter.on.timer;
            if (deadline > target) break;
            if (woken == clock.options.max_wakes_per_adjustment) return error.ClockSettleLimit;
            try clock.move(deadline, try wallNanos(deadline));
            clock.release(waiter, .ready);
            woken += 1;
            try clock.waitLocked();
        }
        try clock.move(target, final_wall);
        if (adjusted_mono) |monotonic| clock.time.monotonic_ns = monotonic;
        return .{ .time = clock.time, .woken = woken };
    }

    pub fn close(clock: *SettledClock) void {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        if (clock.closed) return;
        clock.closed = true;
        while (clock.timers.first) |node| clock.release(fromNode(node), .closed);
        while (clock.gated.first) |node| clock.release(fromNode(node), .closed);
        clock.changed.broadcast(clock.io);
    }

    fn move(clock: *SettledClock, timestamp_ms: f64, wall_ns: i96) Error!void {
        const delta = timestamp_ms - clock.timestamp_ms;
        if (delta > 0) {
            const nanos: u128 = @intFromFloat(@round(delta * std.time.ns_per_ms));
            clock.time.monotonic_ns = std.math.add(u128, clock.time.monotonic_ns, nanos) catch return error.ClockOverflow;
        }
        clock.timestamp_ms = timestamp_ms;
        clock.time.wall_ns = wall_ns;
    }

    fn waitLocked(clock: *SettledClock) Error!void {
        while (!clock.closed and clock.counts.runnable != 0) try clock.changed.wait(clock.io, &clock.mutex);
        if (clock.closed) return error.TestClockClosed;
    }

    fn fill(clock: *SettledClock, bytes: []u8) void {
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        clock.entropy.fill(bytes);
    }

    fn block(clock: *SettledClock, waiter: *Wait) void {
        waiter.task.state = .waiting;
        clock.counts.runnable -= 1;
        switch (waiter.on) {
            .timer => |deadline| {
                clock.counts.timers += 1;
                var node = clock.timers.last;
                while (node) |item| : (node = item.prev) {
                    if (fromNode(item).on.timer > deadline) continue;
                    clock.timers.insertAfter(item, &waiter.node);
                    break;
                } else clock.timers.prepend(&waiter.node);
            },
            .gate => {
                clock.counts.gated += 1;
                clock.gated.append(&waiter.node);
            },
        }
        clock.changed.broadcast(clock.io);
    }

    fn unblock(clock: *SettledClock, waiter: *Wait) void {
        switch (waiter.on) {
            .timer => {
                clock.timers.remove(&waiter.node);
                clock.counts.timers -= 1;
            },
            .gate => {
                clock.gated.remove(&waiter.node);
                clock.counts.gated -= 1;
            },
        }
        waiter.task.state = .runnable;
        clock.counts.runnable += 1;
    }

    fn release(clock: *SettledClock, waiter: *Wait, status: @FieldType(Wait, "status")) void {
        clock.unblock(waiter);
        waiter.status = status;
        waiter.event.set(clock.io);
    }

    fn fromNode(node: *std.DoublyLinkedList.Node) *Wait {
        return @alignCast(@fieldParentPtr("node", node));
    }
};

fn toMillis(nanos: i96) f64 {
    return @as(f64, @floatFromInt(nanos)) / std.time.ns_per_ms;
}

fn wallNanos(timestamp: f64) Error!i96 {
    // Effect keeps a floating millisecond timestamp for deadlines, and
    // floors its fractional part when exposing wall nanoseconds mid-wake.
    if (!std.math.isFinite(timestamp) or @abs(timestamp) >= 0x1p95) return error.ClockOverflow;
    const whole = @floor(timestamp);
    const fraction: i128 = @intFromFloat(@floor((timestamp - whole) * std.time.ns_per_ms));
    const integral: i128 = @intFromFloat(whole);
    return std.math.cast(i96, integral * std.time.ns_per_ms + fraction) orelse error.ClockOverflow;
}

/// Keep the handle at one address while its worker runs. Enroll before the
/// I/O runtime schedules it, and call finish after the worker returns.
pub const Task = struct {
    clock: *SettledClock,
    state: enum { runnable, waiting, finished } = .runnable,

    pub fn finish(task: *Task) Error!void {
        const clock = task.clock;
        clock.mutex.lockUncancelable(clock.io);
        defer clock.mutex.unlock(clock.io);
        switch (task.state) {
            .finished => return,
            .waiting => return error.InvalidClockTask,
            .runnable => {
                task.state = .finished;
                clock.counts.runnable -= 1;
                clock.counts.tasks -= 1;
                clock.changed.broadcast(clock.io);
            },
        }
    }

    pub fn sleep(task: *Task, duration: Io.Duration) Error!void {
        const clock = task.clock;
        var waiter: Wait = .{ .task = task, .on = .{ .timer = 0 } };
        {
            try clock.mutex.lock(clock.io);
            defer clock.mutex.unlock(clock.io);
            try task.checkRunnable();
            if (duration.nanoseconds <= 0) return;
            const end = clock.timestamp_ms + toMillis(duration.nanoseconds);
            if (end <= clock.timestamp_ms) return;
            _ = try wallNanos(end);
            waiter.on.timer = end;
            clock.block(&waiter);
        }
        return task.await(&waiter);
    }

    pub fn wait(task: *Task, gate: *Gate) Error!void {
        const clock = task.clock;
        if (gate.clock != clock) return error.InvalidClockTask;
        var waiter: Wait = .{ .task = task, .on = .{ .gate = gate } };
        {
            try clock.mutex.lock(clock.io);
            defer clock.mutex.unlock(clock.io);
            try task.checkRunnable();
            if (gate.opened) return;
            clock.block(&waiter);
        }
        return task.await(&waiter);
    }

    fn checkRunnable(task: *Task) Error!void {
        try task.clock.io.checkCancel();
        if (task.clock.closed) return error.Canceled;
        if (task.state != .runnable) return error.InvalidClockTask;
    }

    fn check(task: *Task) Error!void {
        const clock = task.clock;
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        try task.checkRunnable();
    }

    fn await(task: *Task, waiter: *Wait) Error!void {
        const clock = task.clock;
        defer {
            clock.mutex.lockUncancelable(clock.io);
            defer clock.mutex.unlock(clock.io);
            if (waiter.status == .waiting) clock.unblock(waiter);
        }
        try waiter.event.wait(clock.io);
        if (waiter.status == .closed) return error.Canceled;
    }
};

/// A one-shot latch in this clock's tracked task graph.
pub const Gate = struct {
    clock: *SettledClock,
    opened: bool = false,

    pub fn open(gate: *Gate) Error!void {
        const clock = gate.clock;
        try clock.mutex.lock(clock.io);
        defer clock.mutex.unlock(clock.io);
        if (clock.closed) return error.TestClockClosed;
        if (gate.opened) return;
        gate.opened = true;
        var pending = clock.gated.first;
        while (pending) |node| {
            pending = node.next;
            const waiter = SettledClock.fromNode(node);
            if (waiter.on.gate == gate) clock.release(waiter, .ready);
        }
    }
};

/// Runs the existing RetryPolicy schedule on a tracked task. A successful
/// stream emission resets the retry state, as Effect Stream.retry does.
pub const Retry = struct {
    task: *Task,
    schedule: retry_policy.Schedule,

    pub fn init(task: *Task, policy: retry_policy.RetryPolicy) retry_policy.RetryPolicyError!Retry {
        try policy.validate();
        return .{ .task = task, .schedule = .{ .policy = policy } };
    }

    pub fn afterFailure(retry: *Retry, failure: retry_policy.Failure) Error!?retry_policy.Schedule.Step {
        try retry.task.check();
        if (retry.schedule.stopped) return null;
        const clock = retry.task.clock;
        const draw = if ((retry.schedule.policy.jitter_ratio orelse 0) > 0) clock.nextDouble() else null;
        const step = retry.schedule.stepWithSample(clock.nowMillis(), failure, draw) orelse return null;
        if (step.decision == .retry_after) {
            const nanos = @round(step.decision.retry_after * std.time.ns_per_ms);
            if (!std.math.isFinite(nanos) or nanos >= 0x1p95) return error.ClockOverflow;
            try retry.task.sleep(.{ .nanoseconds = @intFromFloat(nanos) });
        }
        return step;
    }

    pub fn emitted(retry: *Retry) void {
        retry.schedule.reset();
    }
};

test {
    _ = @import("settled_clock_conformance.zig");
}
