//! Receipt timestamps and the injected local-day boundary used by queue stats.
const std = @import("std");
const calendar = @import("../triggers/calendar.zig");

pub const day_ms = 24 * 60 * 60 * 1000;
pub const Clock = struct {
    context: ?*anyopaque = null,
    now_ms: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!i64,
    date_ms: *const fn (?*anyopaque, []const u8) ?i64 = parseDate,
    local_day: *const fn (?*anyopaque, i64) i64 = utcDay,

    pub const utc: Clock = .{ .now_ms = wall };

    fn wall(_: ?*anyopaque, io: std.Io) std.Io.Cancelable!i64 {
        try io.checkCancel();
        return std.Io.Clock.real.now(io).toMilliseconds();
    }

    pub fn parsed(clock: Clock, value: ?[]const u8) ?i64 {
        return if (value) |raw| clock.date_ms(clock.context, raw) else null;
    }

    pub fn sameDay(clock: Clock, at: i64, now: i64) bool {
        return clock.local_day(clock.context, at) == clock.local_day(clock.context, now);
    }
};

fn utcDay(_: ?*anyopaque, at: i64) i64 {
    return @divFloor(at, day_ms);
}

fn parseDate(_: ?*anyopaque, raw: []const u8) ?i64 {
    return calendar.parseIso(raw);
}
