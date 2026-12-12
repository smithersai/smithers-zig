//! Explicit wall-clock access and the Effect duration encoding used by flow timers.
const std = @import("std");

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) Error!i64,

    pub const Error = std.Io.Cancelable || error{InvalidClock};
};

/// Effect represents fractional milliseconds as nanoseconds rounded away from zero at ties.
pub fn durationMillis(millis: f64) f64 {
    if (std.math.isNan(millis) or millis == 0) return 0;
    if (!std.math.isFinite(millis) or @trunc(millis) == millis) return millis;
    return @round(millis * std.time.ns_per_ms) / std.time.ns_per_ms;
}
