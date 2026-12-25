//! Source vectors and synthetic deterministic test schedules.
const std = @import("std");
const fuzz = @import("case_runner.zig");
const replay = @import("replay.zig");
const sim = @import("simulation.zig");
const tape = @import("tape.zig");
const Allocator = std.mem.Allocator;

test "fresh case headers match pinned coordinator vectors around the 32-case ramp" {
    var generator = try fuzz.CaseGenerator.init(.{ .number = 1 }, 100);
    const first = generator.next();
    try std.testing.expectEqual(@as(u64, 0), first.size);
    try std.testing.expectEqual(@as(u8, 5), first.bias);
    try std.testing.expect(!first.null_prototype);
    try std.testing.expectEqual(@as(u64, 3029715207), first.generation.key);
    try std.testing.expectEqual(@as(u64, 3281590314), first.schedule.key);
    _ = generator.next();
    const third = generator.next();
    try std.testing.expectEqual(@as(u64, 6), third.size);
    try std.testing.expectEqual(@as(u64, 952983227), third.generation.key);
    for (3..32) |_| _ = generator.next();
    const after_ramp = generator.next();
    try std.testing.expectEqual(@as(u64, 92), after_ramp.size);
    try std.testing.expectEqual(@as(u8, 5), after_ramp.bias);
    try std.testing.expect(after_ramp.null_prototype);
    try std.testing.expectEqual(@as(u64, 2884853206), after_ramp.generation.key);
    try std.testing.expectEqual(@as(u64, 2489731802), after_ramp.schedule.key);
    var text = try fuzz.CaseGenerator.init(.{ .string = "1" }, 100);
    try std.testing.expectEqual(@as(u64, 2866077756), text.next().generation.key);
    var unicode = try fuzz.CaseGenerator.init(.{ .string = "λ😀" }, 100);
    try std.testing.expectEqual(@as(u64, 1280899829), unicode.next().generation.key);
    try std.testing.expectEqualStrings("b0859de1390402e9", &(try tape.hashHex("λ😀")));
}

test "a native failure captures two tapes and replays an indexed shrink path" {
    const Fixture = struct {
        fn generate(_: ?*anyopaque, _: Allocator, _: std.Io, state: *fuzz.Generation) !?u32 {
            if (!state.spend(2)) return null;
            return try state.random.next();
        }

        fn shrink(_: ?*anyopaque, _: Allocator, _: std.Io, value: u32, index: u64) !?u32 {
            if (value == 0 or index > 0) return null;
            return value - 1;
        }

        fn property(_: ?*anyopaque, _: Allocator, _: std.Io, value: u32, schedule: *tape.Cursor) !fuzz.Outcome {
            if (try schedule.next() != 0) return .limited;
            return if (value == 8) .passed else .returned_false;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const target: fuzz.Target(u32) = .{ .min_cost = 2, .generate = Fixture.generate, .shrink = Fixture.shrink, .property = Fixture.property };
    const input: replay.Case = .{
        .size = 0,
        .bias = 2,
        .null_prototype = true,
        .generation = .{ .words = &.{ 11, 22 } },
        .schedule = .{ .words = &.{ 0, 44 } },
    };
    var measured = try fuzz.runCase(u32, allocator, io, target, input, .{});
    defer measured.deinit();
    try std.testing.expectEqual(@as(u32, 11), measured.result.evaluated.initial);
    try std.testing.expectEqual(.returned_false, measured.result.evaluated.outcome);
    var stored = try replay.decode(allocator, measured.result.evaluated.replay.?, .{});
    defer stored.deinit();
    try std.testing.expectEqualSlices(u32, &.{11}, stored.data.case.generation.words);
    try std.testing.expectEqualSlices(u32, &.{0}, stored.data.case.schedule.words);
    var plain_replay = try fuzz.replayCase(u32, allocator, io, target, measured.result.evaluated.replay.?, .{});
    defer plain_replay.deinit();
    try std.testing.expectEqual(@as(u32, 11), plain_replay.result.evaluated.value);

    const shrunk = try replay.encode(allocator, .{
        .case = stored.data.case,
        .path = &.{ 0, 0 },
        .signature = "ReturnedFalse",
    }, .{});
    defer allocator.free(shrunk);
    var replayed = try fuzz.replayCase(u32, allocator, io, target, shrunk, .{});
    defer replayed.deinit();
    try std.testing.expectEqual(@as(u32, 11), replayed.result.evaluated.initial);
    try std.testing.expectEqual(@as(u32, 9), replayed.result.evaluated.value);
    try std.testing.expectEqualStrings(shrunk, replayed.result.evaluated.replay.?);

    const stale = try replay.encode(allocator, .{
        .case = stored.data.case,
        .path = &.{1},
        .signature = "ReturnedFalse",
    }, .{});
    defer allocator.free(stale);
    var mismatch = try fuzz.replayCase(u32, allocator, io, target, stale, .{});
    defer mismatch.deinit();
    try std.testing.expect(mismatch.result == .replay_mismatch);

    var changed = stored.data.case;
    changed.schedule.words = &.{3};
    const limited = try replay.encode(allocator, .{ .case = changed, .signature = "ReturnedFalse" }, .{});
    defer allocator.free(limited);
    try std.testing.expectError(error.Execution, fuzz.replayCase(u32, allocator, io, target, limited, .{}));
    changed.generation.words = &.{};
    changed.schedule.words = &.{};
    try std.testing.expectError(error.Generation, fuzz.runCase(u32, allocator, io, target, changed, .{ .max_words = 0 }));
}

test "the virtual clock preserves priority dispatch and deadline FIFO with nanosecond precision" {
    const Fixture = struct {
        event: sim.Event = undefined,
        output: [6]u8 = undefined,
        len: usize = 0,
        finished: bool = false,
        const Self = @This();
        const Worker = struct {
            fixture: *Self,
            label: u8,
            delay: u64,
            slept: bool = false,

            fn step(context: ?*anyopaque, world: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
                const worker: *Worker = @ptrCast(@alignCast(context.?));
                const fixture = worker.fixture;
                const index = fixture.len;
                if (index >= fixture.output.len) return error.InvalidConfiguration;
                fixture.len += 1;
                fixture.output[index] = if (worker.slept) std.ascii.toLower(worker.label) else worker.label;
                if (!worker.slept) {
                    worker.slept = true;
                    return .{ .sleep = worker.delay };
                }
                if (fixture.len == fixture.output.len) try world.signal(fixture.event);
                return .complete;
            }
        };

        fn root(context: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (fixture.finished) return .complete;
            fixture.finished = true;
            return .{ .wait = fixture.event };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var used: tape.Used = .{};
    var world = try sim.World.init(allocator, io, .{ .tape = .{ .words = &(@as([8]u32, @splat(0))) }, .used = &used, .limit = 99 }, .{});
    defer world.deinit();
    var fixture: Fixture = .{ .event = try world.event() };
    const root = try world.spawn(.{ .context = &fixture, .priority = -2, .step = Fixture.root });
    var alpha: Fixture.Worker = .{ .fixture = &fixture, .label = 'A', .delay = 100 };
    var beta: Fixture.Worker = .{ .fixture = &fixture, .label = 'B', .delay = 360 };
    var gamma: Fixture.Worker = .{ .fixture = &fixture, .label = 'C', .delay = 360 };
    _ = try world.spawn(.{ .context = &alpha, .priority = 1, .step = Fixture.Worker.step });
    _ = try world.spawn(.{ .context = &beta, .priority = -1, .step = Fixture.Worker.step });
    _ = try world.spawn(.{ .context = &gamma, .priority = -1, .step = Fixture.Worker.step });
    try std.testing.expectEqual(.completed, try world.run(root));
    try std.testing.expectEqualStrings("BCAabc", fixture.output[0..fixture.len]);
    try std.testing.expectEqual(@as(u128, 360), world.nowNanos());
    try std.testing.expectEqual(@as(u128, 0), world.nowMillis());
    try std.testing.expectError(error.AlreadyRun, world.run(root));
}

test "schedule words change synthetic read-write interleavings while keeping the queue FIFO" {
    const Shared = struct { remaining: u32 = 100, complete: usize = 0, event: sim.Event };
    const Work = struct {
        shared: *Shared,
        phase: usize = 0,
        seen: u32 = 0,

        fn step(context: ?*anyopaque, world: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const phase = self.phase;
            self.phase += 1;
            switch (phase) {
                0 => self.seen = self.shared.remaining,
                1, 2 => {},
                3 => {
                    self.shared.remaining = self.seen - 10;
                    self.shared.complete += 1;
                    if (self.shared.complete == 2) try world.signal(self.shared.event);
                    return .complete;
                },
                else => return error.InvalidConfiguration,
            }
            return .next;
        }
    };
    const Root = struct {
        shared: *Shared,
        waiting: bool = false,

        fn step(context: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            const root: *@This() = @ptrCast(@alignCast(context.?));
            if (root.waiting) return .complete;
            root.waiting = true;
            return .{ .wait = root.shared.event };
        }
    };
    const allocator = std.testing.allocator;
    const words = [_][6]u32{ @splat(0), .{ 0, 1, 1, 0, 0, 0 } };
    for (words, [_]u32{ 80, 90 }) |schedule, expected| {
        var used: tape.Used = .{};
        var world = try sim.World.init(allocator, std.testing.io, .{ .tape = .{ .words = &schedule }, .used = &used, .limit = 6 }, .{});
        defer world.deinit();
        var shared: Shared = .{ .event = try world.event() };
        var root: Root = .{ .shared = &shared };
        var left: Work = .{ .shared = &shared };
        var right: Work = .{ .shared = &shared };
        const root_id = try world.spawn(.{ .context = &root, .step = Root.step });
        _ = try world.spawn(.{ .context = &left, .step = Work.step });
        _ = try world.spawn(.{ .context = &right, .step = Work.step });
        try std.testing.expectEqual(.completed, try world.run(root_id));
        try std.testing.expectEqual(expected, shared.remaining);
    }
}

test "deadlock and limiting release tests within a second bounded virtual budget" {
    const Fixture = struct {
        phase: usize = 0,
        mode: enum { clean, deadlock, busy },
        finalized: bool = false,

        fn blocked(_: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            return .park_forever;
        }

        fn spinning(_: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            return .yield_now;
        }

        fn finalize(context: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            switch (fixture.mode) {
                .deadlock => return .park_forever,
                .busy => return .yield_now,
                .clean => {
                    fixture.phase += 1;
                    if (fixture.phase == 1) return .{ .sleep = 50 };
                    fixture.finalized = true;
                    return .complete;
                },
            }
        }
    };
    const allocator = std.testing.allocator;
    for ([_]Fixture{ .{ .mode = .clean }, .{ .mode = .deadlock }, .{ .mode = .busy } }, 0..) |start, index| {
        var fixture = start;
        var used: tape.Used = .{};
        var world = try sim.World.init(allocator, std.testing.io, .{ .tape = .{}, .used = &used, .limit = 19 }, .{ .max_steps = 4 });
        defer world.deinit();
        const task = try world.spawn(.{ .context = &fixture, .step = Fixture.blocked, .finalize = Fixture.finalize });
        const outcome = world.run(task);
        switch (index) {
            0 => {
                try std.testing.expectEqual(.deadlock, try outcome);
                try std.testing.expect(fixture.finalized);
                try std.testing.expectEqual(@as(u128, 50), world.nowNanos());
            },
            1 => try std.testing.expectError(error.CleanupDeadlock, outcome),
            else => try std.testing.expectError(error.CleanupLimited, outcome),
        }
    }

    var fixture: Fixture = .{ .mode = .clean };
    var used: tape.Used = .{};
    var world = try sim.World.init(allocator, std.testing.io, .{ .tape = .{}, .used = &used, .limit = 8 }, .{ .max_steps = 4 });
    defer world.deinit();
    const task = try world.spawn(.{ .context = &fixture, .step = Fixture.spinning, .finalize = Fixture.finalize });
    try std.testing.expectEqual(.limited, try world.run(task));
    try std.testing.expect(fixture.finalized);
    try std.testing.expectEqual(@as(u64, 7), world.steps);
}

test "the step budget can expire between timers with the same deadline" {
    const Worker = struct {
        woke: bool = false,
        sleeping: bool = false,

        fn run(context: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            const worker: *@This() = @ptrCast(@alignCast(context.?));
            if (!worker.sleeping) {
                worker.sleeping = true;
                return .{ .sleep = 517 };
            }
            worker.woke = true;
            return .complete;
        }

        fn root(_: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            return .park_forever;
        }
    };
    var used: tape.Used = .{};
    var world = try sim.World.init(std.testing.allocator, std.testing.io, .{
        .tape = .{},
        .used = &used,
        .limit = 10,
    }, .{ .max_steps = 4 });
    defer world.deinit();
    const root = try world.spawn(.{ .step = Worker.root });
    var first: Worker = .{};
    var second: Worker = .{};
    _ = try world.spawn(.{ .context = &first, .step = Worker.run });
    _ = try world.spawn(.{ .context = &second, .step = Worker.run });
    try std.testing.expectEqual(.limited, try world.run(root));
    try std.testing.expectEqual(@as(u64, 4), world.steps);
    try std.testing.expectEqual(@as(u128, 517), world.nowNanos());
    try std.testing.expect(first.sleeping and second.sleeping);
    try std.testing.expect(!first.woke and !second.woke);
}

test "detached finalizers continue after another finalizer returns an error" {
    const Fixture = struct {
        finished: bool = false,
        releasing: bool = false,

        fn root(_: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            return .complete;
        }

        fn suspended(_: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            return .{ .sleep = 5000 };
        }

        fn failed(_: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            return error.UnknownEvent;
        }

        fn finalize(context: ?*anyopaque, _: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (!fixture.releasing) {
                fixture.releasing = true;
                return .{ .sleep = 10 };
            }
            fixture.finished = true;
            return .complete;
        }
    };
    var used: tape.Used = .{};
    var world = try sim.World.init(std.testing.allocator, std.testing.io, .{
        .tape = .{},
        .used = &used,
        .limit = 15,
    }, .{ .max_steps = 10 });
    defer world.deinit();
    var fixture: Fixture = .{};
    _ = try world.spawn(.{ .step = Fixture.suspended, .finalize = Fixture.failed });
    _ = try world.spawn(.{ .context = &fixture, .step = Fixture.suspended, .finalize = Fixture.finalize });
    const root = try world.spawn(.{ .step = Fixture.root });
    try std.testing.expectError(error.UnknownEvent, world.run(root));
    try std.testing.expect(fixture.finished);
    try std.testing.expectEqual(@as(u128, 10), world.nowNanos());
}

const Scripted = struct {
    script: []const i64,
    id: usize,
    at: usize = 0,
    log: *std.Io.Writer,

    const next = -1;
    const yield = -2;

    fn step(context: ?*anyopaque, world: *sim.World, _: sim.TaskId) sim.Error!sim.Step {
        const task: *Scripted = @ptrCast(@alignCast(context.?));
        if (task.at == task.script.len) return .complete;
        defer task.at += 1;
        task.log.print("{d}@{d} ", .{ task.id, world.nowNanos() }) catch return error.OutOfMemory;
        return switch (task.script[task.at]) {
            next => .next,
            yield => .yield_now,
            else => |delay| .{ .sleep = @intCast(delay) },
        };
    }
};

// Logs, steps, clock readings and schedule reads come from the World class of
// @smthrs/fuzz at 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
test "the run timer mode wakes tasks in the pinned order and one step each" {
    const n = Scripted.next;
    const y = Scripted.yield;
    const Case = struct {
        priorities: [3]i32,
        scripts: [3][]const i64,
        max_steps: u32,
        key: u64,
        words: []const u32,
        outcome: sim.Outcome,
        steps: u64,
        now: u128,
        log: []const u8,
    };
    const overlapping: [3][]const i64 = .{ &.{ 2, n }, &.{ 0, 2 }, &.{ 2, 2, y, 5 } };
    const cases = [_]Case{
        .{ .priorities = .{ 0, -1, -1 }, .scripts = overlapping, .max_steps = 12, .key = 3603589735, .words = &.{ 0, 0, 0 }, .outcome = .completed, .steps = 7, .now = 2, .log = "1@0 2@0 0@0 1@0 2@2 0@2" },
        .{ .priorities = .{ 0, -1, -1 }, .scripts = overlapping, .max_steps = 5, .key = 3603589735, .words = &.{ 0, 0, 0 }, .outcome = .limited, .steps = 5, .now = 2, .log = "1@0 2@0 0@0 1@0 2@2" },
        .{ .priorities = .{ 1, 1, 0 }, .scripts = .{ &.{ 2, 1, 0, n }, &.{ n, 5, n, n }, &.{ 1, n, n, 1 } }, .max_steps = 9, .key = 1395517347, .words = &.{}, .outcome = .completed, .steps = 8, .now = 3, .log = "2@0 0@0 1@0 1@0 2@1 2@1 2@1 0@2 0@3 0@3" },
        .{ .priorities = .{ -1, 0, -1 }, .scripts = .{ &.{5}, &.{ 2, 0 }, &.{ 2, 2, 2, y } }, .max_steps = 22, .key = 3015631322, .words = &.{ 518106478, 0, 0 }, .outcome = .completed, .steps = 8, .now = 5, .log = "0@0 2@0 1@0 2@2 1@2 2@4" },
    };
    for (cases) |case| for ([_]sim.TimerWake{ .run, .queue }) |mode| {
        var log: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer log.deinit();
        var used: tape.Used = .{};
        var world: sim.World = try .init(std.testing.allocator, std.testing.io, .{
            .tape = .{ .words = case.words, .key = case.key },
            .used = &used,
            .limit = 100,
        }, .{ .max_steps = case.max_steps, .timer_wake = mode });
        defer world.deinit();
        var tasks: [3]Scripted = undefined;
        for (&tasks, case.scripts, case.priorities, 0..) |*task, script, priority, id| {
            task.* = .{ .script = script, .id = id, .log = &log.writer };
            _ = try world.spawn(.{ .context = task, .priority = priority, .step = Scripted.step });
        }
        const outcome = try world.run(@fromBackingInt(0));
        // The default mode is a different schedule, not another spelling.
        if (mode == .queue) {
            try std.testing.expect(world.steps != case.steps or outcome != case.outcome or used.max != case.steps);
            continue;
        }
        try std.testing.expectEqual(case.outcome, outcome);
        try std.testing.expectEqual(case.steps, world.steps);
        try std.testing.expectEqual(case.steps, used.max);
        try std.testing.expectEqual(case.now, world.nowNanos());
        try std.testing.expectEqualStrings(case.log, std.mem.trimEnd(u8, log.written(), " "));
    };
}
