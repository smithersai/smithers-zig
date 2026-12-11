const std = @import("std");
const settlement = @import("settlement.zig");
const clock_api = @import("clock.zig");
const testing = std.testing;
const io = testing.io;

const Synthetic = struct {
    time: u64 = 0,
    ready: u64,
    readings: [4]u64 = undefined,
    probes: usize = 0,
    sleep_mode: enum { normal, stagnant, reversal, canceled } = .normal,

    fn clock(state: *Synthetic) settlement.Clock {
        return .{ .context = state, .now = read, .sleep = sleep };
    }

    fn probe(state: *Synthetic) settlement.Probe(u64) {
        return .{ .context = state, .poll = poll };
    }

    fn read(context: ?*anyopaque, _: std.Io) std.Io.Cancelable!u64 {
        const state: *Synthetic = @ptrCast(@alignCast(context.?));
        return state.time;
    }

    fn sleep(context: ?*anyopaque, _: std.Io, length: u64) std.Io.Cancelable!void {
        const state: *Synthetic = @ptrCast(@alignCast(context.?));
        switch (state.sleep_mode) {
            .normal => state.time += length,
            .stagnant => {},
            .reversal => state.time -= 1,
            .canceled => return error.Canceled,
        }
    }

    fn poll(context: ?*anyopaque, _: std.Io) std.Io.Cancelable!?u64 {
        const state: *Synthetic = @ptrCast(@alignCast(context.?));
        state.readings[state.probes] = state.time;
        state.probes += 1;
        return if (state.time >= state.ready) state.time else null;
    }
};

test "conformance settlement follows pinned spaced retries and timeout tie ordering" {
    const Case = struct { budget: u64, ready: u64, seen: []const u64, success: bool };
    const cases = [_]Case{
        .{ .budget = 25, .ready = 99, .seen = &.{ 0, 10, 20 }, .success = false },
        .{ .budget = 20, .ready = 20, .seen = &.{ 0, 10 }, .success = false },
        .{ .budget = 1, .ready = 0, .seen = &.{0}, .success = true },
        .{ .budget = 0, .ready = 0, .seen = &.{0}, .success = true },
        .{ .budget = 0, .ready = 99, .seen = &.{0}, .success = false },
        .{ .budget = 30, .ready = 20, .seen = &.{ 0, 10, 20 }, .success = true },
    };
    var frozen = clock_api.TestClock.init(io, .{ .wall_ms = 45 });
    defer frozen.close();
    for (cases) |item| {
        var synthetic: Synthetic = .{ .ready = item.ready };
        const outcome = try settlement.pollUntil(u64, io, synthetic.clock(), synthetic.probe(), "interrupt", "Run did not settle", item.budget);
        try testing.expectEqual(item.success, outcome == .settled);
        try testing.expectEqualSlices(u64, item.seen, synthetic.readings[0..synthetic.probes]);
        if (outcome == .timeout) {
            try testing.expectEqualStrings("conformance_violation", settlement.Timeout.code);
            try testing.expectEqualStrings("interrupt", outcome.timeout.pin);
            try testing.expectEqualStrings("Run did not settle", outcome.timeout.message);
            try testing.expectEqualStrings("still pending", outcome.timeout.actual);
            try testing.expectEqual(item.budget, outcome.timeout.budget_ms);
        }
        try testing.expectEqual(@as(i64, 45), frozen.read().wall_ms);
    }
}

test "conformance settlement propagates cancellation and refuses a nonadvancing injected clock" {
    var synthetic: Synthetic = .{ .time = 1, .ready = 99, .sleep_mode = .reversal };
    try testing.expectError(error.ClockReversal, settlement.pollUntil(u64, io, synthetic.clock(), synthetic.probe(), "pin", "expired", 10));
    synthetic.sleep_mode = .stagnant;
    try testing.expectError(error.WaitClockStalled, settlement.pollUntil(u64, io, synthetic.clock(), synthetic.probe(), "pin", "expired", 10));
    synthetic.sleep_mode = .canceled;
    try testing.expectError(error.Canceled, settlement.pollUntil(u64, io, synthetic.clock(), synthetic.probe(), "pin", "expired", 10));
}
