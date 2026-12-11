//! Time filters for durable run listings and counts.
const std = @import("std");
const calendar = @import("triggers/calendar.zig");
const protocol = @import("control/protocol.zig");

pub const Error = error{ UsageError, InvalidDateRange };

/// Epoch milliseconds or a calendar date/RFC 3339 instant.
/// Explicit offsets keep time filters independent of the host time zone.
pub fn instant(input: []const u8) Error!i64 {
    const text = std.mem.trim(u8, input, " \r\n\t");
    if (text.len == 0 or text.len > 64) return error.UsageError;
    if (allDigits(text)) {
        const millis = std.fmt.parseInt(u64, text, 10) catch return error.UsageError;
        if (millis > protocol.max_safe_integer) return error.UsageError;
        return @intCast(millis);
    }
    if (text.len < 10 or text[4] != '-' or text[7] != '-') return error.UsageError;
    const year = try decimal(text[0..4]);
    const month = try decimal(text[5..7]);
    const day = try decimal(text[8..10]);
    if (month == 0 or month > 12 or day == 0 or day > 31) return error.UsageError;
    const days = calendar.civilDay(year, @intCast(month), @intCast(day));
    const valid = calendar.dateFromDay(days);
    if (valid.year != year or valid.month != month or valid.day != day) return error.UsageError;
    const base = days * 86_400_000;
    if (text.len == 10) return base;
    if (text[10] != 'T' and text[10] != 't' and text[10] != ' ') return error.UsageError;
    return base + try timeOfDay(text[11..]);
}

fn timeOfDay(text: []const u8) Error!i64 {
    if (text.len < 6 or text[2] != ':') return error.UsageError;
    const hour = try decimal(text[0..2]);
    const minute = try decimal(text[3..5]);
    var remaining = text[5..];
    var second: i64 = 0;
    var fraction: i64 = 0;
    if (remaining[0] == ':') {
        if (remaining.len < 4) return error.UsageError;
        second = try decimal(remaining[1..3]);
        remaining = remaining[3..];
        if (remaining.len > 0 and remaining[0] == '.') {
            const end = std.mem.findAny(u8, remaining[1..], "Zz+-") orelse return error.UsageError;
            const digits = remaining[1..][0..end];
            if (!allDigits(digits)) return error.UsageError;
            const precision = @min(digits.len, 3);
            const scale = [_]i64{ 100, 10, 1 };
            fraction = (try decimal(digits[0..precision])) * scale[precision - 1];
            remaining = remaining[end + 1 ..];
        }
    }
    if (hour > 24 or minute > 59 or second > 59 or (hour == 24 and (minute != 0 or second != 0 or fraction != 0)))
        return error.UsageError;
    const shift = try zoneOffset(remaining);
    return ((hour * 60 + minute - shift) * 60 + second) * 1000 + fraction;
}

fn zoneOffset(text: []const u8) Error!i64 {
    if (text.len == 1 and (text[0] == 'Z' or text[0] == 'z')) return 0;
    if ((text.len != 5 and text.len != 6) or (text[0] != '+' and text[0] != '-')) return error.UsageError;
    if (text.len == 6 and text[3] != ':') return error.UsageError;
    const hour = try decimal(text[1..3]);
    const minute = try decimal(text[text.len - 2 ..]);
    if (hour > 23 or minute > 59) return error.UsageError;
    return (hour * 60 + minute) * (if (text[0] == '-') @as(i64, -1) else 1);
}

fn decimal(value: []const u8) Error!i64 {
    if (!allDigits(value)) return error.UsageError;
    return std.fmt.parseInt(i64, value, 10) catch error.UsageError;
}

fn allDigits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

pub fn checkedRange(since: ?f64, until: ?f64) Error!void {
    if (since != null and until != null and since.? > until.?) return error.InvalidDateRange;
}

test "run listing parses UTC dates, explicit offsets, and safe epoch milliseconds" {
    try std.testing.expectEqual(@as(i64, 12345), try instant(" 12345 "));
    try std.testing.expectEqual(@as(i64, 86_400_000), try instant("1970-01-02"));
    try std.testing.expectEqual(@as(i64, 123), try instant("1970-01-01T01:15:00.12349+01:15"));
    try std.testing.expectEqual(@as(i64, -500), try instant("1969-12-31T23:59:59.5Z"));
    try std.testing.expectEqual(@as(i64, 86_400_000), try instant("1970-01-01T24:00Z"));
    try std.testing.expectError(error.UsageError, instant("2026-02-29"));
    try std.testing.expectError(error.UsageError, instant("9007199254740992"));
    try std.testing.expectError(error.UsageError, instant("2026-01-01T00:00"));
    try std.testing.expectError(error.InvalidDateRange, checkedRange(10, 1));
}
