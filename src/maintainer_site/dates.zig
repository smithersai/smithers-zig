//! Receipt timestamps and the injected local-day boundary used by queue stats.
const std = @import("std");
const calendar = @import("../triggers/calendar.zig");
const wire = @import("wire.zig");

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
    const text = std.mem.trim(u8, raw, " \t\r\n");
    if (text.len < 10) return null;
    const extended = text[0] == '+' or text[0] == '-';
    const start: usize = if (extended) 1 else 0;
    const split: usize = if (extended) 7 else 4;
    if (text.len < split + 6 or text[split] != '-' or text[split + 3] != '-') return null;
    const absolute = numeral(i64, text[start..split]) orelse return null;
    const year = if (text[0] == '-') -absolute else absolute;
    if (text[0] == '-' and year == 0) return null;
    const month = numeral(u8, text[split + 1 .. split + 3]) orelse return null;
    const date = numeral(u8, text[split + 4 .. split + 6]) orelse return null;
    if (month == 0 or month > 12 or date == 0 or date > 31) return null;
    const day = calendar.civilDay(year, month, date);
    var rest = text[split + 6 ..];
    if (rest.len == 0) return limited(day * day_ms);
    if (rest.len < 6 or (rest[0] != 'T' and rest[0] != 't' and rest[0] != ' ') or rest[3] != ':') return null;
    const hours = numeral(u8, rest[1..3]) orelse return null;
    const minutes = numeral(u8, rest[4..6]) orelse return null;
    rest = rest[6..];
    var seconds: u8 = 0;
    var fraction: u16 = 0;
    if (rest.len != 0 and rest[0] == ':') {
        if (rest.len < 3) return null;
        seconds = numeral(u8, rest[1..3]) orelse return null;
        rest = rest[3..];
        if (rest.len != 0 and rest[0] == '.') {
            rest = rest[1..];
            var width: usize = 0;
            while (width < rest.len and std.ascii.isDigit(rest[width])) : (width += 1) {}
            if (width == 0) return null;
            const digits = @min(width, 3);
            fraction = numeral(u16, rest[0..digits]) orelse return null;
            if (digits == 1) fraction *= 100;
            if (digits == 2) fraction *= 10;
            rest = rest[width..];
        }
    }
    if (hours > 24 or minutes >= 60 or seconds >= 60 or (hours == 24 and (minutes != 0 or seconds != 0 or fraction != 0))) return null;
    var shift: i64 = 0;
    if (rest.len != 0 and !std.ascii.eqlIgnoreCase(rest, "Z")) {
        if (rest.len != 5 and rest.len != 6) return null;
        if (rest[0] != '+' and rest[0] != '-') return null;
        if (rest.len == 6 and rest[3] != ':') return null;
        const zone_hours = numeral(u8, rest[1..3]) orelse return null;
        const zone_minutes = numeral(u8, rest[rest.len - 2 ..]) orelse return null;
        if (zone_hours >= 24 or zone_minutes >= 60) return null;
        const minutes_total = @as(i64, zone_hours) * 60 + zone_minutes;
        shift = if (rest[0] == '-') -minutes_total else minutes_total;
    }
    const seconds_today = @as(i64, hours) * 3600 + @as(i64, minutes) * 60 + seconds;
    return limited(day * day_ms + (seconds_today - shift * 60) * 1000 + fraction);
}

fn numeral(comptime T: type, value: []const u8) ?T {
    if (!wire.digits(value)) return null;
    return std.fmt.parseInt(T, value, 10) catch null;
}

fn limited(value: i64) ?i64 {
    const date_limit_ms: i64 = 8_640_000_000_000_000;
    return if (value >= -date_limit_ms and value <= date_limit_ms) value else null;
}
