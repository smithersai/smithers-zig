//! Recurring rules from an IANA TZif footer, in seconds east of UTC.
const std = @import("std");
const calendar = @import("calendar.zig");
const common = @import("common.zig");
const timezone = @import("timezone.zig");

const Offset = timezone.Offset;
const Error = error{InvalidCron};
const seconds_per_day = common.seconds_per_day;
pub const supported_second = common.max_epoch_millis / 1000 + 2 * seconds_per_day;

pub const Rule = struct {
    standard: Offset,
    seasonal: ?Seasonal,

    const Seasonal = struct { offset: Offset, start: Boundary, end: Boundary };

    pub fn parse(raw: []const u8, extended: bool) Error!Rule {
        var text: Parser = .{ .remaining = raw };
        try text.name();
        const standard = -(try text.clock(24, true));
        if (!validOffset(standard)) return error.InvalidCron;
        if (text.remaining.len == 0) return .{ .standard = standard, .seasonal = null };
        try text.name();
        const seasonal = if (text.peek() == ',') standard + 3600 else -(try text.clock(24, true));
        if (!validOffset(seasonal)) return error.InvalidCron;
        try text.expect(',');
        const start = try text.boundary(extended);
        try text.expect(',');
        const end = try text.boundary(extended);
        if (text.remaining.len != 0) return error.InvalidCron;
        return .{ .standard = standard, .seasonal = .{ .offset = seasonal, .start = start, .end = end } };
    }

    pub fn offsetAt(rule: Rule, second: i64) Error!Offset {
        if (@abs(second) > supported_second) return error.InvalidCron;
        const seasonal = rule.seasonal orelse return rule.standard;
        const year = calendar.dateFromDay(@divFloor(second, seconds_per_day)).year;
        // Extended rules can cross New Year in either direction. Both
        // preceding year's boundaries can land after a January query.
        var latest: i64 = std.math.minInt(i64);
        var offset = rule.standard;
        for ([_]i64{ year - 2, year - 1, year, year + 1 }) |annual| {
            const end = seasonal.end.at(annual, seasonal.offset);
            if (end >= latest and end <= second) {
                latest = end;
                offset = rule.standard;
            }
            const start = seasonal.start.at(annual, rule.standard);
            if (start >= latest and start <= second) {
                latest = start;
                offset = seasonal.offset;
            }
        }
        return offset;
    }
};

fn validOffset(offset: Offset) bool {
    return @abs(offset) <= seconds_per_day;
}

const Boundary = struct {
    date: union(enum) {
        julian: u16,
        zero_based: u16,
        month_week_day: struct { month: u8, week: u8, weekday: u8 },
    },
    wall_seconds: i32 = 2 * 3600,

    fn at(boundary: Boundary, year: i64, before: Offset) i64 {
        const first = calendar.civilDay(year, 1, 1);
        const day = switch (boundary.date) {
            .julian => |index| first + index - 1 + @intFromBool(index >= 60 and calendar.civilDay(year, 3, 1) - first == 60),
            .zero_based => |index| first + index,
            .month_week_day => |date| blk: {
                const month_first = calendar.civilDay(year, date.month, 1);
                const distance = @mod(@as(i64, date.weekday) - calendar.weekday(month_first), 7);
                const requested = month_first + distance + (@as(i64, date.week) - 1) * 7;
                const next = if (date.month == 12)
                    calendar.civilDay(year + 1, 1, 1)
                else
                    calendar.civilDay(year, date.month + 1, 1);
                break :blk if (requested < next) requested else requested - 7;
            },
        };
        return day * seconds_per_day + boundary.wall_seconds - before;
    }
};

const Parser = struct {
    remaining: []const u8,

    fn peek(text: *const Parser) ?u8 {
        return if (text.remaining.len == 0) null else text.remaining[0];
    }

    fn take(text: *Parser, byte: u8) bool {
        if (text.peek() != byte) return false;
        text.remaining = text.remaining[1..];
        return true;
    }

    fn expect(text: *Parser, byte: u8) Error!void {
        if (!text.take(byte)) return error.InvalidCron;
    }

    fn name(text: *Parser) Error!void {
        const quoted = text.take('<');
        const available = text.remaining;
        var len: usize = 0;
        for (available) |char| {
            if (!std.ascii.isAlphabetic(char) and !(quoted and (std.ascii.isDigit(char) or char == '+' or char == '-')))
                break;
            len += 1;
        }
        if (len < 3) return error.InvalidCron;
        text.remaining = available[len..];
        if (quoted) try text.expect('>');
    }

    fn digits(text: *Parser, minimum: u16, maximum: u16) Error!u16 {
        var result: u16 = 0;
        var found = false;
        while (text.peek()) |char| {
            if (!std.ascii.isDigit(char)) break;
            found = true;
            const next = @as(u32, result) * 10 + char - '0';
            if (next > maximum) return error.InvalidCron;
            result = @intCast(next);
            text.remaining = text.remaining[1..];
        }
        if (!found or result < minimum) return error.InvalidCron;
        return result;
    }

    fn twoDigits(text: *Parser) Error!i32 {
        if (text.remaining.len < 2 or !std.ascii.isDigit(text.remaining[0]) or !std.ascii.isDigit(text.remaining[1]))
            return error.InvalidCron;
        const value = @as(i32, text.remaining[0] - '0') * 10 + text.remaining[1] - '0';
        text.remaining = text.remaining[2..];
        if (value > 59) return error.InvalidCron;
        return value;
    }

    fn clock(text: *Parser, max_hour: u16, signed: bool) Error!i32 {
        const negative = signed and text.take('-');
        if (signed and !negative) _ = text.take('+');
        const hour: i32 = try text.digits(0, max_hour);
        var minute: i32 = 0;
        var second: i32 = 0;
        if (text.take(':')) {
            minute = try text.twoDigits();
            if (text.take(':')) second = try text.twoDigits();
        }
        const magnitude = hour * 3600 + minute * 60 + second;
        return if (negative) -magnitude else magnitude;
    }

    fn boundary(text: *Parser, extended: bool) Error!Boundary {
        var result: Boundary = .{ .date = undefined };
        if (text.take('M')) {
            const month: u8 = @intCast(try text.digits(1, 12));
            try text.expect('.');
            const week: u8 = @intCast(try text.digits(1, 5));
            try text.expect('.');
            const weekday: u8 = @intCast(try text.digits(0, 6));
            result.date = .{ .month_week_day = .{ .month = month, .week = week, .weekday = weekday } };
        } else if (text.take('J')) {
            result.date = .{ .julian = try text.digits(1, 365) };
        } else {
            result.date = .{ .zero_based = try text.digits(0, 365) };
        }
        if (text.take('/')) result.wall_seconds = try text.clock(if (extended) 167 else 24, extended);
        return result;
    }
};
