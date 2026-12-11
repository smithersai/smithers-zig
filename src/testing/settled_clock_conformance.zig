const std = @import("std");
const settled = @import("settled_clock.zig");
const policy_api = @import("../retry_policy.zig");
const testing = std.testing;
const io = testing.io;
const ms = std.time.ns_per_ms;

const Script = struct {
    policy: policy_api.RetryPolicy,
    emit_at: ?usize = null,
    timestamps: [12]i96 = undefined,
    attempts: [12]u64 = undefined,
    seen: usize = 0,
    terminal: ?policy_api.RetryDecision.GiveUp = null,

    fn run(script: *Script, task: *settled.Task) !void {
        defer task.finish() catch |err| {
            std.log.warn("tracked retry cleanup failed with {s}", .{@errorName(err)});
        };
        var retry = try settled.Retry.init(task, script.policy);
        while (script.seen < script.timestamps.len) {
            script.timestamps[script.seen] = task.clock.read().wall_ns;
            script.seen += 1;
            if (script.emit_at == script.seen) retry.emitted();
            const step = (try retry.afterFailure(.{ .tag = "Dropped" })) orelse return error.TestExpectedSchedule;
            script.attempts[script.seen - 1] = step.attempt;
            if (step.decision == .give_up) {
                script.terminal = step.decision.give_up;
                return;
            }
        }
        return error.TestUnexpectedSchedule;
    }
};

test "settled clock runs pinned RetryPolicy attempts at 0 100 300 and 700 milliseconds" {
    var clock = settled.SettledClock.init(io, .{});
    defer clock.close();
    var task = try clock.enroll();
    var script: Script = .{ .policy = .{ .initial_ms = 100, .factor = 2, .max_ms = 1000, .max_attempts = 4 } };
    var worker = io.concurrent(Script.run, .{ &script, &task }) catch |err| {
        try task.finish();
        return err;
    };
    defer {
        clock.close();
        _ = worker.await(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.warn("tracked retry worker failed with {s}", .{@errorName(err)}),
        };
    }
    const first = try clock.adjust(.fromMilliseconds(699));
    try testing.expectEqual(@as(usize, 2), first.woken);
    try testing.expectEqualSlices(i96, &.{ 0, 100 * ms, 300 * ms }, script.timestamps[0..script.seen]);
    try testing.expectEqual(@as(usize, 1), clock.stats().timers);
    try testing.expectEqual(@as(usize, 1), (try clock.adjust(.fromMilliseconds(1))).woken);
    try worker.await(io);
    try testing.expectEqualSlices(i96, &.{ 0, 100 * ms, 300 * ms, 700 * ms }, script.timestamps[0..script.seen]);
    try testing.expectEqualSlices(u64, &.{ 1, 2, 3, 4 }, script.attempts[0..script.seen]);
    try testing.expectEqual(.exhausted, script.terminal.?);
}

test "settled clock resets the schedule after a stream emission and preserves seeded jitter nanos" {
    const Case = struct {
        options: settled.SettledClock.Options,
        script: Script,
        times: []const i96,
        attempts: []const u64,
    };
    const cases = [_]Case{
        .{
            .options = .{},
            .script = .{
                .policy = .{ .initial_ms = 100, .factor = 2, .max_ms = 1000, .max_attempts = 3 },
                .emit_at = 3,
            },
            .times = &.{ 0, 100 * ms, 300 * ms, 400 * ms, 600 * ms },
            .attempts = &.{ 1, 2, 1, 2, 3 },
        },
        .{
            .options = .{ .seed = 42 },
            .script = .{ .policy = .{ .initial_ms = 100, .factor = 2, .max_ms = 1000, .max_attempts = 4, .jitter_ratio = 0.5 } },
            .times = &.{ 0, 80_055_188, 224_884_244, 595_377_402 },
            .attempts = &.{ 1, 2, 3, 4 },
        },
        .{
            .options = .{},
            .script = .{ .policy = .{ .initial_ms = 100, .factor = 1, .max_ms = 100, .expiration_ms = 250 } },
            .times = &.{ 0, 100 * ms, 200 * ms },
            .attempts = &.{ 1, 2, 3 },
        },
    };
    for (cases) |item| {
        var clock = settled.SettledClock.init(io, item.options);
        defer clock.close();
        var task = try clock.enroll();
        var script = item.script;
        var worker = io.concurrent(Script.run, .{ &script, &task }) catch |err| {
            try task.finish();
            return err;
        };
        defer {
            clock.close();
            _ = worker.await(io) catch |err| switch (err) {
                error.Canceled => {},
                else => std.log.warn("tracked retry worker failed with {s}", .{@errorName(err)}),
            };
        }
        _ = try clock.adjust(.fromMilliseconds(1000));
        try worker.await(io);
        try testing.expectEqualSlices(i96, item.times, script.timestamps[0..script.seen]);
        try testing.expectEqualSlices(u64, item.attempts, script.attempts[0..script.seen]);
        try testing.expectEqual(@as(usize, 0), clock.stats().tasks);
    }
}

test "settled clock waits for a timer's descendants before progressing to their deadline" {
    const Trace = struct {
        order: [3]u8 = undefined,
        len: usize = 0,
        mutex: std.Io.Mutex = .init,

        fn add(trace: *@This(), item: u8) !void {
            try trace.mutex.lock(io);
            defer trace.mutex.unlock(io);
            if (trace.len == trace.order.len) return error.TestUnexpectedSchedule;
            trace.order[trace.len] = item;
            trace.len += 1;
        }

        fn first(trace: *@This(), task: *settled.Task) !void {
            defer task.finish() catch |err| {
                std.log.warn("tracked parent cleanup failed with {s}", .{@errorName(err)});
            };
            try task.sleep(.fromMilliseconds(1));
            try trace.add(1);
            var child = try task.clock.enroll();
            var gate: settled.Gate = .{ .clock = task.clock };
            var future = io.concurrent(@This().descendant, .{ trace, &child, &gate }) catch |err| {
                try child.finish();
                return err;
            };
            errdefer _ = future.cancel(io) catch |err| switch (err) {
                error.Canceled => {},
                else => std.log.warn("tracked descendant cleanup failed with {s}", .{@errorName(err)}),
            };
            try task.wait(&gate);
            try future.await(io);
        }

        fn second(trace: *@This(), task: *settled.Task) !void {
            defer task.finish() catch |err| {
                std.log.warn("tracked sibling cleanup failed with {s}", .{@errorName(err)});
            };
            try task.sleep(.fromMilliseconds(1));
            try trace.add(2);
        }

        fn descendant(trace: *@This(), task: *settled.Task, gate: *settled.Gate) !void {
            defer task.finish() catch |err| {
                std.log.warn("tracked descendant cleanup failed with {s}", .{@errorName(err)});
            };
            errdefer gate.open() catch |err| switch (err) {
                error.TestClockClosed, error.Canceled => {},
                else => std.log.warn("tracked descendant latch cleanup failed with {s}", .{@errorName(err)}),
            };
            try task.sleep(.fromMilliseconds(2));
            try testing.expectEqual(@as(i96, 3 * ms), task.clock.read().wall_ns);
            try trace.add(3);
            try gate.open();
        }
    };
    var clock = settled.SettledClock.init(io, .{});
    defer clock.close();
    var trace: Trace = .{};
    var first_task = try clock.enroll();
    var first = io.concurrent(Trace.first, .{ &trace, &first_task }) catch |err| {
        try first_task.finish();
        return err;
    };
    defer {
        clock.close();
        _ = first.await(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.warn("tracked parent failed with {s}", .{@errorName(err)}),
        };
    }
    try clock.waitSettled();
    var second_task = try clock.enroll();
    var second = io.concurrent(Trace.second, .{ &trace, &second_task }) catch |err| {
        try second_task.finish();
        return err;
    };
    defer {
        clock.close();
        _ = second.await(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.warn("tracked sibling failed with {s}", .{@errorName(err)}),
        };
    }
    try testing.expectEqual(@as(usize, 3), (try clock.adjust(.fromMilliseconds(10))).woken);
    try first.await(io);
    try second.await(io);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, trace.order[0..trace.len]);
}

test "settled clock preserves nanoseconds and does not rewind monotonic time" {
    var clock = settled.SettledClock.init(io, .{});
    defer clock.close();
    _ = try clock.setTime(10 * ms);
    _ = try clock.adjust(.{ .nanoseconds = 125 });
    try testing.expectEqual(settled.Time{ .wall_ns = 5 * ms, .monotonic_ns = 10_000_125 }, (try clock.setTime(5 * ms)).time);
    try testing.expectEqual(settled.Time{ .wall_ns = 5_000_375, .monotonic_ns = 10_000_500 }, (try clock.adjust(.{ .nanoseconds = 375 })).time);
    try testing.expectEqual(@as(i96, 595_377_402), (try clock.setTimeMillis(595.377403)).time.wall_ns);
    try testing.expectError(error.ClockOverflow, clock.setTimeMillis(std.math.inf(f64)));
    _ = try clock.setTime(std.math.maxInt(i96));
    const unchanged = clock.read();
    try testing.expectError(error.ClockOverflow, clock.adjust(.{ .nanoseconds = 1 }));
    try testing.expectEqual(unchanged, clock.read());
}

test "settled clock cancellation unregisters a timer and close wakes a parked gate" {
    const Worker = struct {
        fn wait(task: *settled.Task, gate: ?*settled.Gate) !void {
            defer task.finish() catch |err| {
                std.log.warn("clock test worker cleanup failed with {s}", .{@errorName(err)});
            };
            if (gate) |pending| try task.wait(pending) else try task.sleep(.fromMilliseconds(100));
        }
    };
    var clock = settled.SettledClock.init(io, .{ .max_tasks = 1 });
    defer clock.close();
    var task = try clock.enroll();
    try testing.expectError(error.ClockTaskLimit, clock.enroll());
    var worker = io.concurrent(Worker.wait, .{ &task, null }) catch |err| {
        try task.finish();
        return err;
    };
    defer _ = worker.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.warn("clock test worker failed with {s}", .{@errorName(err)}),
    };
    try clock.waitSettled();
    try testing.expectEqual(@as(usize, 1), clock.stats().timers);
    try testing.expectError(error.Canceled, worker.cancel(io));
    try testing.expectEqual(@as(usize, 0), (try clock.adjust(.fromMilliseconds(100))).woken);
    try testing.expectEqual(@as(usize, 0), clock.stats().tasks);

    var gate: settled.Gate = .{ .clock = &clock };
    task = try clock.enroll();
    worker = io.concurrent(Worker.wait, .{ &task, &gate }) catch |err| {
        try task.finish();
        return err;
    };
    try clock.waitSettled();
    try testing.expectEqual(@as(usize, 1), clock.stats().gated);
    clock.close();
    try testing.expectError(error.Canceled, worker.await(io));
    try testing.expectError(error.TestClockClosed, gate.open());
    try testing.expectError(error.TestClockClosed, clock.adjust(.fromMilliseconds(1)));
}
