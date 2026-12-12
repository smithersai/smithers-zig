//! Signed proleptic Gregorian dates and JavaScript-compatible ISO instants.
const std = @import("std");
const common = @import("common.zig");
const day_seconds = common.seconds_per_day;

pub const Date = struct {
    year: i64,
    month: u8,
    day: u8,
};

pub fn civilDay(year: i64, month: u8, day: u8) i64 {
    const adjusted = year - @as(i64, @intFromBool(month <= 2));
    const era = @divFloor(adjusted, 400);
    const in_era = @mod(adjusted, 400);
    const shifted = @as(i64, month) + (if (month > 2) @as(i64, -3) else @as(i64, 9));
    const day_of_year = @divFloor(153 * shifted + 2, 5) + day - 1;
    return era * 146_097 + in_era * 365 + @divFloor(in_era, 4) - @divFloor(in_era, 100) + day_of_year - 719_468;
}

pub fn dateFromDay(day: i64) Date {
    const shifted = day + 719_468;
    const era = @divFloor(shifted, 146_097);
    const in_era = @mod(shifted, 146_097);
    const adjusted = in_era - @divFloor(in_era, 1460) + @divFloor(in_era, 36524) - @divFloor(in_era, 146096);
    const year = @divFloor(adjusted, 365);
    const day_of_year = in_era - (year * 365 + @divFloor(year, 4) - @divFloor(year, 100));
    const shifted_month = @divFloor(5 * day_of_year + 2, 153);
    const month = shifted_month + (if (shifted_month < 10) @as(i64, 3) else @as(i64, -9));
    return .{
        .year = year + era * 400 + @as(i64, @intFromBool(month <= 2)),
        .month = @intCast(month),
        .day = @intCast(day_of_year - @divFloor(153 * shifted_month + 2, 5) + 1),
    };
}

pub fn weekday(day: i64) u8 {
    return @intCast(@mod(day + 4, 7));
}

/// The caller owns the returned string.
pub fn iso(allocator: std.mem.Allocator, millis: i64) common.Error![]u8 {
    if (!common.validDate(millis)) return error.InvalidOptions;
    const seconds = @divFloor(millis, 1_000);
    const date = dateFromDay(@divFloor(seconds, day_seconds));
    const clock = @mod(seconds, day_seconds);
    const hour: u8 = @intCast(@divFloor(clock, 3600));
    const minute: u8 = @intCast(@mod(@divFloor(clock, 60), 60));
    const second: u8 = @intCast(@mod(clock, 60));
    const subseconds: u16 = @intCast(@mod(millis, 1_000));
    const suffix = "{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z";
    if (date.year >= 0 and date.year <= 9999) {
        return std.fmt.allocPrint(allocator, "{d:0>4}-" ++ suffix, .{
            @as(u16, @intCast(date.year)), date.month, date.day, hour, minute, second, subseconds,
        });
    }
    const sign: u8 = if (date.year >= 0) '+' else '-';
    return std.fmt.allocPrint(
        allocator,
        "{c}{d:0>6}-" ++ suffix,
        .{ sign, @abs(date.year), date.month, date.day, hour, minute, second, subseconds },
    );
}

pub fn parseIso(raw: []const u8) ?i64 {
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
    const day = civilDay(year, month, date);
    var rest = text[split + 6 ..];
    if (rest.len == 0) return limitedDate(day * day_seconds * 1000);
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
    return limitedDate(day * day_seconds * 1000 + (seconds_today - shift * 60) * 1000 + fraction);
}

fn numeral(comptime T: type, value: []const u8) ?T {
    for (value) |byte| if (!std.ascii.isDigit(byte)) return null;
    return std.fmt.parseInt(T, value, 10) catch |err| switch (err) {
        error.InvalidCharacter, error.Overflow => null,
    };
}

fn limitedDate(value: i64) ?i64 {
    return if (common.validDate(value)) value else null;
}

test "extended ISO years and negative milliseconds use the same epoch day as JavaScript" {
    const allocator = std.testing.allocator;
    const zero = try iso(allocator, -1);
    defer allocator.free(zero);
    try std.testing.expectEqualStrings("1969-12-31T23:59:59.999Z", zero);
    const extended = try iso(allocator, civilDay(10_000, 1, 1) * day_seconds * 1000);
    defer allocator.free(extended);
    try std.testing.expectEqualStrings("+010000-01-01T00:00:00.000Z", extended);
    try std.testing.expectEqual(Date{ .year = 2000, .month = 2, .day = 29 }, dateFromDay(civilDay(2000, 2, 29)));
    try std.testing.expectEqual(@as(u8, 4), weekday(0));
}
