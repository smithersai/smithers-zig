//! Trigger result and injected clock contracts.
const std = @import("std");

pub const max_safe_integer = 9_007_199_254_740_991;
pub const max_epoch_millis = 8_640_000_000_000_000;
pub const seconds_per_day = 86_400;
pub const millis_per_second = 1_000;

pub const Error = std.mem.Allocator.Error || std.Io.Cancelable || error{
    UnknownTrigger,
    TriggerDisabled,
    RevisionMismatch,
    StaleOwner,
    InvalidSchedule,
    InvalidTrigger,
    InvalidOptions,
    InvalidCron,
    UnsatisfiableCron,
    VerificationFailed,
    CatchUpBoundExceeded,
    Runner,
    RunnerTimeout,
    RunnerUnavailable,
    Store,
};

pub const Code = enum {
    unknown_trigger,
    trigger_disabled,
    revision_mismatch,
    stale_owner,
    invalid_schedule,
    invalid_trigger,
    invalid_options,
    invalid_cron,
    unsatisfiable_cron,
    verification_failed,
    catch_up_bound_exceeded,
    runner,
    runner_timeout,
    runner_unavailable,
    store,
};

pub const TriggerError = struct {
    code: Code,
    message: []const u8,
    path: ?[]const u8 = null,

    pub const tag = "flows/triggers/TriggerError";
};

pub fn Admission(comptime T: type) type {
    return union(enum) { admitted: T, refused: TriggerError };
}

pub const Clock = struct {
    context: ?*anyopaque = null,
    now: *const fn (?*anyopaque, std.Io) i64,

    pub const system: Clock = .{ .now = wallTime };

    fn wallTime(_: ?*anyopaque, io: std.Io) i64 {
        return std.Io.Clock.real.now(io).toMilliseconds();
    }
};

pub fn validDate(millis: i64) bool {
    return @abs(millis) <= max_epoch_millis;
}
