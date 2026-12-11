//! Effect Cron field syntax and day-predicate semantics.
const std = @import("std");
const common = @import("common.zig");
const calendar = @import("calendar.zig");
const day_seconds = common.seconds_per_day;

pub const Direction = enum { forward, backward };

pub const Fields = struct {
    seconds: u64,
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    day_and_weekday: bool,

    pub fn parse(expression: []const u8) common.Error!Fields {
        const parts = try segments(expression);
        const seconds = try parseField(parts[0], .second);
        const minutes = try parseField(parts[1], .minute);
        const hours = try parseField(parts[2], .hour);
        const days = try parseField(parts[3], .day);
        const months = try parseField(parts[4], .month);
        const weekdays = try parseField(parts[5], .weekday);
        return .{
            .seconds = seconds.mask,
            .minutes = minutes.mask,
            .hours = hours.mask,
            .days = days.mask,
            .months = months.mask,
            .weekdays = weekdays.mask,
            .day_and_weekday = (days.wildcard or weekdays.wildcard) and days.mask != 0 and weekdays.mask != 0,
        };
    }

    pub fn everyHour(fields: Fields) bool {
        return fields.hours == 0 or @popCount(fields.hours) == 24;
    }

    /// Searches from an inclusive whole-second wall time without any time-zone lookups.
    pub fn seek(fields: Fields, from: i64, direction: Direction) ?i64 {
        const start = @divFloor(from, day_seconds);
        const first: i32 = @intCast(@mod(from, day_seconds));
        const step: i64 = if (direction == .forward) 1 else -1;
        const boundary: i32 = if (direction == .forward) 0 else day_seconds - 1;
        var day = start;
        // Every month/day/weekday predicate repeats over the Gregorian 400-year cycle.
        for (0..146_098) |_| {
            if (fields.matchesDay(day)) {
                if (fields.clock(if (day == start) first else boundary, direction)) |second| {
                    return day * day_seconds + second;
                }
            }
            day += step;
        }
        return null;
    }

    fn matchesDay(fields: Fields, day: i64) bool {
        const date = calendar.dateFromDay(day);
        if (!includes(fields.months, date.month)) return false;
        const month_day = includes(fields.days, date.day);
        const week_day = includes(fields.weekdays, calendar.weekday(day));
        if (fields.days == 0 or fields.weekdays == 0 or fields.day_and_weekday) return month_day and week_day;
        return month_day or week_day;
    }

    fn clock(fields: Fields, start: i32, direction: Direction) ?i32 {
        const start_hour = @divTrunc(start, 3600);
        const start_minute = @mod(@divTrunc(start, 60), 60);
        const start_second = @mod(start, 60);
        const part_edge: i32 = if (direction == .forward) 0 else 59;
        const step: i32 = if (direction == .forward) 1 else -1;
        var next_hour = start_hour;
        while (nearest(fields.hours, 23, next_hour, direction)) |hour| : (next_hour = hour + step) {
            var next_minute = if (hour == start_hour) start_minute else part_edge;
            while (nearest(fields.minutes, 59, next_minute, direction)) |minute| : (next_minute = minute + step) {
                const second_cursor = if (hour == start_hour and minute == start_minute) start_second else part_edge;
                const second = nearest(fields.seconds, 59, second_cursor, direction) orelse continue;
                return hour * 3600 + minute * 60 + second;
            }
        }
        return null;
    }
};

fn nearest(mask: u64, max: u6, start: i32, direction: Direction) ?i32 {
    if (start < 0 or start > max) return null;
    const n: u6 = @intCast(start);
    const allowed = if (mask == 0) (@as(u64, 1) << (max + 1)) - 1 else mask;
    const filtered = switch (direction) {
        .forward => allowed & (@as(u64, std.math.maxInt(u64)) << n),
        .backward => allowed & ((@as(u64, 1) << (n + 1)) - 1),
    };
    if (filtered == 0) return null;
    return switch (direction) {
        .forward => @ctz(filtered),
        .backward => 63 - @as(i32, @clz(filtered)),
    };
}

fn includes(mask: u64, item: u8) bool {
    return mask == 0 or (mask & (@as(u64, 1) << @as(u6, @intCast(item)))) != 0;
}

fn segments(text: []const u8) common.Error![6][]const u8 {
    var cursor = (std.unicode.Utf8View.init(text) catch return error.InvalidCron).iterator();
    var begin: ?usize = null;
    var found: [6][]const u8 = undefined;
    var count: usize = 0;
    while (true) {
        const offset = cursor.i;
        const point = cursor.nextCodepoint();
        if (point != null and !whitespace(point.?)) {
            if (begin == null) begin = offset;
            continue;
        }
        if (begin) |start| {
            if (count == found.len) return error.InvalidCron;
            found[count] = text[start..offset];
            count += 1;
            begin = null;
        }
        if (point == null) break;
    }
    return switch (count) {
        5 => .{ "0", found[0], found[1], found[2], found[3], found[4] },
        6 => found,
        else => error.InvalidCron,
    };
}

pub fn whitespace(point: u21) bool {
    return switch (point) {
        0x09...0x0d, ' ', 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

const Kind = enum {
    second,
    minute,
    hour,
    day,
    month,
    weekday,

    fn min(kind: Kind) u8 {
        return switch (kind) {
            .day, .month => 1,
            else => 0,
        };
    }

    fn max(kind: Kind) u8 {
        return switch (kind) {
            .second, .minute => 59,
            .hour => 23,
            .day => 31,
            .month => 12,
            .weekday => 7,
        };
    }
};

const Field = struct { mask: u64, wildcard: bool };

fn parseField(text: []const u8, kind: Kind) common.Error!Field {
    var chunks = std.mem.splitScalar(u8, text, ',');
    var result: Field = .{ .mask = 0, .wildcard = false };
    var first = true;
    var unrestricted = false;
    while (chunks.next()) |chunk| {
        const slash = std.mem.findScalar(u8, chunk, '/');
        const raw = chunk[0 .. slash orelse chunk.len];
        const step = if (slash) |index| try decimal(chunk[index + 1 ..]) else 1;
        if (step == 0 or step > kind.max()) return error.InvalidCron;
        const wildcard = std.mem.eql(u8, raw, "*");
        if (first) {
            result.wildcard = wildcard;
            unrestricted = wildcard and step == 1;
            first = false;
        }
        const tab = try range(kind, raw, wildcard, slash != null);
        if (unrestricted) continue;
        var value = tab.start;
        while (value <= tab.end) : (value += step) {
            const bit = if (kind == .weekday and value == 7) 0 else value;
            result.mask |= @as(u64, 1) << @as(u6, @intCast(bit));
        }
    }
    return result;
}

const Range = struct { start: u8, end: u8 };

fn range(kind: Kind, raw: []const u8, wildcard: bool, has_step: bool) common.Error!Range {
    if (wildcard) return .{ .start = kind.min(), .end = kind.max() };
    const dash = std.mem.findScalar(u8, raw, '-');
    const start = try fieldValue(kind, raw[0 .. dash orelse raw.len]);
    const end = if (dash) |index| try fieldValue(kind, raw[index + 1 ..]) else if (has_step) kind.max() else start;
    if (start > end) return error.InvalidCron;
    return .{ .start = start, .end = end };
}

fn fieldValue(kind: Kind, text: []const u8) common.Error!u8 {
    const aliases: []const []const u8 = switch (kind) {
        .month => &month_aliases,
        .weekday => &weekday_aliases,
        else => &.{},
    };
    for (aliases, 0..) |alias, index| {
        if (std.ascii.eqlIgnoreCase(alias, text)) return @as(u8, @intCast(index)) + kind.min();
    }
    const value = try decimal(text);
    return if (value < kind.min() or value > kind.max()) error.InvalidCron else value;
}

const month_aliases = [_][]const u8{
    "jan", "feb", "mar", "apr", "may", "jun",
    "jul", "aug", "sep", "oct", "nov", "dec",
};
const weekday_aliases = [_][]const u8{ "sun", "mon", "tue", "wed", "thu", "fri", "sat" };

fn decimal(text: []const u8) common.Error!u8 {
    if (text.len == 0) return error.InvalidCron;
    var number: u8 = 0;
    for (text) |char| {
        if (char < '0' or char > '9') return error.InvalidCron;
        number = std.math.mul(u8, number, 10) catch return error.InvalidCron;
        number = std.math.add(u8, number, char - '0') catch return error.InvalidCron;
    }
    return number;
}
