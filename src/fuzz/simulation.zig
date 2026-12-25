//! A closed deterministic scheduler for native test continuations and virtual time.
const std = @import("std");
const tape = @import("tape.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    InvalidConfiguration,
    UnknownTask,
    UnknownEvent,
    TaskLimit,
    EventLimit,
    WordLimit,
    CleanupDeadlock,
    CleanupLimited,
    AlreadyRun,
};
pub const Outcome = enum { completed, deadlock, limited };

/// What a due timer does. `queue` makes the task ready, so priority decides
/// when it runs and waking and running take a step each. `run` is the pinned
/// clock: each timer due at one instant runs its task at once, in registration
/// order and in one step, before anything is dispatched from the queue.
pub const TimerWake = enum { queue, run };

pub const Options = struct {
    timer_wake: TimerWake = .queue,
    max_steps: u32 = 100_000,
    max_ops_before_yield: u32 = 2048,
    max_tasks: usize = 4096,
    max_events: usize = 4096,
};

pub const TaskId = enum(usize) { _ };
pub const Event = enum(usize) { _ };
pub const Step = union(enum) {
    next,
    yield_now,
    sleep: u64,
    wait: Event,
    park_forever,
    complete,
};

/// Each callback performs one simulated operation. Contexts borrow from the
/// caller through drive and finalization, including tasks detached from root.
pub const Task = struct {
    context: ?*anyopaque = null,
    priority: i32 = 0,
    step: Callback,
    finalize: ?Callback = null,

    pub const Callback = *const fn (?*anyopaque, *World, TaskId) Error!Step;
};

/// Virtual time advances only when the ready queue empties. The tape controls
/// the slice length and never changes ready-queue priority or FIFO ordering.
pub const World = struct {
    allocator: Allocator,
    io: std.Io,
    options: Options,
    random: tape.Cursor,
    tasks: std.ArrayList(Slot) = .empty,
    events: std.ArrayList(bool) = .empty,
    instant: u128 = 0,
    steps: u64 = 0,
    sequence: u128 = 0,
    started: bool = false,
    releasing: bool = false,
    cleanup_failure: ?Error = null,

    const QueueEntry = struct {
        sequence: u128,
        within_batch: u128 = 0,

        fn before(left: QueueEntry, right: QueueEntry) bool {
            return left.sequence < right.sequence or
                (left.sequence == right.sequence and left.within_batch < right.within_batch);
        }
    };

    const State = union(enum) {
        ready: QueueEntry,
        sleeping: struct { deadline: u128, sequence: u128 },
        waiting: struct { event: Event, sequence: u128 },
        parked,
        running,
        done,
    };

    const Slot = struct {
        task: Task,
        state: State,
        finalizing: bool = false,
    };

    pub fn init(allocator: Allocator, io: std.Io, random: tape.Cursor, options: Options) Error!World {
        if (options.max_steps == 0 or options.max_ops_before_yield == 0 or
            options.max_tasks == 0 or options.max_events == 0) return error.InvalidConfiguration;
        return .{ .allocator = allocator, .io = io, .random = random, .options = options };
    }

    pub fn deinit(world: *World) void {
        world.tasks.deinit(world.allocator);
        world.events.deinit(world.allocator);
        world.* = undefined;
    }

    pub fn spawn(world: *World, task: Task) Error!TaskId {
        const index = world.tasks.items.len;
        if (index >= world.options.max_tasks) return error.TaskLimit;
        const sequence = world.nextSequence();
        try world.tasks.append(world.allocator, .{ .task = task, .state = .{ .ready = .{ .sequence = sequence } } });
        const id: TaskId = @fromBackingInt(@intCast(index));
        if (world.releasing) world.beginFinalization(id);
        return id;
    }

    pub fn event(world: *World) Error!Event {
        const index = world.events.items.len;
        if (index >= world.options.max_events) return error.EventLimit;
        try world.events.append(world.allocator, false);
        return @fromBackingInt(@intCast(index));
    }

    /// Completes a one-shot event and queues its waiters in registration order.
    pub fn signal(world: *World, signal_: Event) Error!void {
        const index = @backingInt(signal_);
        if (index >= world.events.items.len) return error.UnknownEvent;
        if (world.events.items[index]) return;
        world.events.items[index] = true;
        const sequence = world.nextSequence();
        for (world.tasks.items) |*slot| {
            if (slot.state == .waiting and slot.state.waiting.event == signal_) {
                const order = slot.state.waiting.sequence;
                slot.state = .{ .ready = .{ .sequence = sequence, .within_batch = order } };
            }
        }
    }

    pub fn nowNanos(world: *const World) u128 {
        return world.instant;
    }

    pub fn nowMillis(world: *const World) u128 {
        return world.instant / std.time.ns_per_ms;
    }

    /// Every live task is finalized even after the root deadlocks, runs out of
    /// steps, or is canceled. Finalizers receive a separate full step budget.
    pub fn run(world: *World, root: TaskId) Error!Outcome {
        if (world.started) return error.AlreadyRun;
        if (@backingInt(root) >= world.tasks.items.len) return error.UnknownTask;
        world.started = true;
        const primary = world.drive(root, world.options.max_steps);
        const protection = world.io.swapCancelProtection(.blocked);
        defer _ = world.io.swapCancelProtection(protection);
        world.releasing = true;
        for (0..world.tasks.items.len) |index| world.beginFinalization(@fromBackingInt(@intCast(index)));
        const cleanup = try world.drive(null, world.options.max_steps);
        switch (cleanup) {
            .completed => {
                if (world.cleanup_failure) |err| return err;
                return primary;
            },
            .deadlock => return error.CleanupDeadlock,
            .limited => return error.CleanupLimited,
        }
    }

    fn nextSequence(world: *World) u128 {
        const sequence = world.sequence;
        world.sequence += 1;
        return sequence;
    }

    fn enqueue(world: *World, id: TaskId) void {
        const sequence = world.nextSequence();
        world.tasks.items[@backingInt(id)].state = .{ .ready = .{ .sequence = sequence } };
    }

    fn beginFinalization(world: *World, id: TaskId) void {
        const slot = &world.tasks.items[@backingInt(id)];
        if (slot.state == .done or slot.finalizing) return;
        if (slot.task.finalize == null) {
            slot.state = .done;
            return;
        }
        slot.finalizing = true;
        world.enqueue(id);
    }

    fn drive(world: *World, root: ?TaskId, budget: u32) Error!Outcome {
        var used: u32 = 0;
        while (!world.finished(root)) {
            if (used >= budget) return .limited;
            try world.io.checkCancel();
            if (world.ready()) |id| {
                used += 1;
                try world.advance(id);
                continue;
            }
            const deadline = world.nextTimer() orelse return .deadlock;
            world.instant = deadline;
            while (world.timerAt(deadline)) |id| {
                if (used >= budget) return .limited;
                used += 1;
                switch (world.options.timer_wake) {
                    .queue => {
                        world.steps += 1;
                        world.enqueue(id);
                    },
                    .run => {
                        try world.io.checkCancel();
                        try world.advance(id);
                    },
                }
            }
        }
        return .completed;
    }

    /// Runs one slice as one step. A failing finalizer does not stop the rest.
    fn advance(world: *World, id: TaskId) Error!void {
        world.steps += 1;
        world.dispatch(id) catch |err| {
            if (!world.releasing) return err;
            if (world.cleanup_failure == null) world.cleanup_failure = err;
        };
    }

    fn finished(world: *const World, root: ?TaskId) bool {
        if (root) |id| return world.tasks.items[@backingInt(id)].state == .done;
        for (world.tasks.items) |slot| if (slot.state != .done) return false;
        return true;
    }

    fn ready(world: *const World) ?TaskId {
        var candidate: ?usize = null;
        for (world.tasks.items, 0..) |slot, index| {
            if (slot.state != .ready) continue;
            if (candidate) |prior| {
                const previous = world.tasks.items[prior];
                if (slot.task.priority > previous.task.priority or
                    (slot.task.priority == previous.task.priority and !slot.state.ready.before(previous.state.ready)))
                    continue;
            }
            candidate = index;
        }
        return if (candidate) |index| @fromBackingInt(@intCast(index)) else null;
    }

    fn nextTimer(world: *const World) ?u128 {
        var deadline: ?u128 = null;
        for (world.tasks.items) |slot| {
            if (slot.state != .sleeping) continue;
            deadline = @min(deadline orelse slot.state.sleeping.deadline, slot.state.sleeping.deadline);
        }
        return deadline;
    }

    fn timerAt(world: *const World, deadline: u128) ?TaskId {
        var earliest: u128 = std.math.maxInt(u128);
        var candidate: ?TaskId = null;
        for (world.tasks.items, 0..) |slot, index| {
            if (slot.state != .sleeping or slot.state.sleeping.deadline != deadline or
                slot.state.sleeping.sequence >= earliest) continue;
            earliest = slot.state.sleeping.sequence;
            candidate = @fromBackingInt(@intCast(index));
        }
        return candidate;
    }

    fn quantum(world: *World) Error!u32 {
        const word = world.random.next() catch |err| {
            if (world.releasing) return world.options.max_ops_before_yield;
            return err;
        };
        if (word == 0) return world.options.max_ops_before_yield;
        const quanta = [_]u32{ 3, 4, 5, 6, 8, 12, 16, 32 };
        const index: usize = @intCast((@as(u64, word) * quanta.len) >> 32);
        return quanta[index];
    }

    fn dispatch(world: *World, id: TaskId) Error!void {
        const index = @backingInt(id);
        // Callbacks can spawn more tasks and move the slot array.
        const slot = world.tasks.items[index];
        const callback = if (slot.finalizing) slot.task.finalize orelse return error.InvalidConfiguration else slot.task.step;
        const count = try world.quantum();
        const protection = if (slot.finalizing) world.io.swapCancelProtection(.blocked) else null;
        defer if (protection) |previous| {
            _ = world.io.swapCancelProtection(previous);
        };
        world.tasks.items[index].state = .running;
        for (0..count) |operation| {
            if (operation % 4096 == 0) try world.io.checkCancel();
            const action = callback(slot.task.context, world, id) catch |err| {
                if (slot.finalizing) world.tasks.items[index].state = .done;
                return err;
            };
            switch (action) {
                .next => continue,
                .yield_now => world.enqueue(id),
                .sleep => |delay| {
                    const sequence = world.nextSequence();
                    world.tasks.items[index].state = .{ .sleeping = .{ .deadline = world.instant + delay, .sequence = sequence } };
                },
                .wait => |event_| {
                    const event_index = @backingInt(event_);
                    if (event_index >= world.events.items.len) {
                        if (slot.finalizing) world.tasks.items[index].state = .done;
                        return error.UnknownEvent;
                    }
                    if (world.events.items[event_index]) continue;
                    const sequence = world.nextSequence();
                    world.tasks.items[index].state = .{ .waiting = .{ .event = event_, .sequence = sequence } };
                },
                .park_forever => world.tasks.items[index].state = .parked,
                .complete => {
                    if (slot.finalizing) {
                        world.tasks.items[index].state = .done;
                    } else {
                        world.beginFinalization(id);
                    }
                },
            }
            return;
        }
        world.enqueue(id);
    }
};
