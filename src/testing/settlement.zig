//! Bounded conformance polling over a clock independent of virtual flow time.
const std = @import("std");
const Io = std.Io;

pub const default_wait_ms: u64 = 1000;
pub const poll_interval_ms: u64 = 10;
pub const Error = Io.Cancelable || error{ ClockReversal, WaitClockStalled };

pub const Clock = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, Io) Io.Cancelable!u64,
    sleep: *const fn (?*anyopaque, Io, u64) Io.Cancelable!void,
};

pub fn Probe(comptime Value: type) type {
    return struct {
        context: ?*anyopaque,
        poll: *const fn (?*anyopaque, Io) Io.Cancelable!?Value,
    };
}

pub const Timeout = struct {
    pub const code = "conformance_violation";
    pin: []const u8,
    message: []const u8,
    budget_ms: u64,
    polls: u64,
    actual: []const u8 = "still pending",
};

pub fn Outcome(comptime Value: type) type {
    return union(enum) { settled: Value, timeout: Timeout };
}

/// Probe immediately, then at ten-millisecond intervals within the injected
/// clock's budget. Pins use this independent clock while flow time is stopped.
pub fn pollUntil(
    comptime Value: type,
    io: Io,
    clock: Clock,
    probe: Probe(Value),
    pin: []const u8,
    message: []const u8,
    budget_ms: u64,
) Error!Outcome(Value) {
    try io.checkCancel();
    const start = try clock.now(clock.context, io);
    var previous = start;
    var polls: u64 = 1;
    if (try probe.poll(probe.context, io)) |value| return .{ .settled = value };

    var elapsed: u64 = 0;
    while (elapsed < budget_ms) {
        try io.checkCancel();
        const wait = @min(budget_ms - elapsed, poll_interval_ms);
        try clock.sleep(clock.context, io, wait);
        const now = try clock.now(clock.context, io);
        if (now < previous) return error.ClockReversal;
        if (now - previous < wait) return error.WaitClockStalled;
        previous = now;
        elapsed = now - start;
        if (elapsed >= budget_ms) break;
        polls += 1;
        if (try probe.poll(probe.context, io)) |value| return .{ .settled = value };
    }
    return .{ .timeout = .{ .pin = pin, .message = message, .budget_ms = budget_ms, .polls = polls } };
}

test {
    _ = @import("settlement_conformance.zig");
}
