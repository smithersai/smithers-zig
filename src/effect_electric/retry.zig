//! Electric's transient retry schedule and bounded Retry-After contract.
const std = @import("std");
const base = @import("../model/retry.zig");

pub const Clock = base.Clock;
pub const max_retry_after_ms = 60_000;
pub const default_policy: Policy = .{};

pub const RequestFailed = struct {
    pub const tag = "RequestFailed";
    status: ?u16 = null,
    retry_after_ms: ?u32 = null,
};

pub const Policy = struct {
    initial_ms: u32 = 1_000,
    max_ms: u32 = 10_000,
    max_retries: ?usize = null,

    pub fn delay(policy: Policy, failures_so_far: usize, fraction: f64, failure: RequestFailed) ?u32 {
        if (policy.max_retries) |maximum| {
            if (failures_so_far >= maximum) return null;
        }
        const shift: u6 = @intCast(@min(failures_so_far, 32));
        const exponential = @as(u64, policy.initial_ms) << shift;
        const capped: f64 = @floatFromInt(@min(exponential, policy.max_ms));
        const draw = if (std.math.isFinite(fraction)) std.math.clamp(fraction, 0, 1) else 0.5;
        const jittered = capped * (0.8 * (1.0 - draw) + 1.2 * draw);
        const raw: u32 = @intFromFloat(@min(jittered, @as(f64, @floatFromInt(std.math.maxInt(u32)))));
        return @max(raw, failure.retry_after_ms orelse 0);
    }
};

pub fn retryableStatus(status: u16) bool {
    return status == 429 or (status >= 500 and status < 600);
}

pub fn retryAfter(header: ?[]const u8, now_ms: i64) ?u32 {
    const value = std.mem.trim(u8, header orelse return null, " \t\r\n");
    if (value.len == 0) return null;
    var seconds: u32 = 0;
    for (value) |byte| {
        if (!std.ascii.isDigit(byte)) {
            if (value.len != 29 or value[3] != ',') return null;
            const parsed = base.hint(null, value, now_ms) orelse return null;
            return @intCast(@min(parsed.delay, max_retry_after_ms));
        }
        seconds = @min(max_retry_after_ms / 1_000, seconds * 10 + byte - '0');
    }
    return seconds * 1_000;
}
