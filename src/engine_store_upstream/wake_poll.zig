//! The suspended follower's bounded wait before its next durable observation.
const std = @import("std");
const clock = @import("../effect_clock.zig");
const retry = @import("../retry_policy.zig");
const bus = @import("wake_bus.zig");

const Io = std.Io;
pub const Error = clock.Clock.Error || retry.RetryPolicyError || bus.Error || error{ WakeDeliveryFailed, UnrepresentableDelay };
pub const Outcome = union(enum) {
    woken,
    polled,
    gave_up: struct {
        reason: enum { expired, exhausted },
        attempt: u64,
        elapsed_ms: f64,
    },
};

pub const Resume = struct {
    context: ?*anyopaque,
    /// Re-enters through the driver's poll resume and its durable readiness
    /// and ownership checks. Broadcast notifications use a separate path.
    poll: *const fn (?*anyopaque, Io, []const u8) Error!void,
};

pub const Poller = struct {
    clock: clock.Clock,
    policy: retry.RetryPolicy,
    random: std.Random,
    bus: bus.Service,
    start_ms: i64,
    attempt: u64 = 1,

    pub fn begin(io: Io, time: clock.Clock, policy: retry.RetryPolicy, random: std.Random, service: bus.Service) Error!Poller {
        try policy.validate();
        return .{
            .clock = time,
            .policy = policy,
            .random = random,
            .bus = service,
            .start_ms = try time.now_ms(time.context, io),
        };
    }

    /// Either outcome tells the caller to observe the durable run again.
    /// Only the elapsed poll increments the retry budget and asks for a drive.
    pub fn turn(poller: *Poller, io: Io, execution: []const u8, driver: Resume) Error!Outcome {
        try io.checkCancel();
        const time = try poller.clock.now_ms(poller.clock.context, io);
        const elapsed: f64 = @floatFromInt(@max(0, @as(i128, time) - poller.start_ms));
        const jitter = (poller.policy.jitter_ratio orelse 0) > 0;
        const random = if (jitter) poller.random.float(f64) else null;
        const delay = poller.policy.nextDelay(poller.attempt, .{ .elapsed_ms = elapsed, .random = random }) orelse return .{
            .gave_up = .{
                .reason = if (poller.policy.nextDelay(poller.attempt, .{}) == null) .exhausted else .expired,
                .attempt = poller.attempt,
                .elapsed_ms = elapsed,
            },
        };
        const ns = @round(clock.durationMillis(delay) * std.time.ns_per_ms);
        if (!std.math.isFinite(ns) or ns >= @as(f64, @floatFromInt(std.math.maxInt(i64)))) return error.UnrepresentableDelay;
        const timeout: Io.Timeout = .{ .deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromNanoseconds(@intFromFloat(ns)) }) };
        const delivery = poller.bus.awaitWake(io, execution, timeout) catch |err| switch (err) {
            error.SubscriptionLimit => try bus.Service.noop.awaitWake(io, execution, timeout),
            error.WakeBusClosed => return error.Canceled,
            else => return err,
        };
        switch (delivery) {
            .closed => return error.Canceled,
            .wake => return .woken,
            .poll => {
                poller.attempt +|= 1;
                try driver.poll(driver.context, io, execution);
                return .polled;
            },
        }
    }
};
