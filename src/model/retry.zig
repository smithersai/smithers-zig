//! Request executor retry policy and provider deadline hints.
const std = @import("std");
const failure = @import("failure.zig");
const calendar = @import("../triggers/calendar.zig");

pub const default_retries = 2;
pub const retry_budget_ms = 60_000;
const base_delay_ms = 500;
const max_delay_ms = 10_000;

pub const Clock = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, std.Io) i64,
    sleep: *const fn (?*anyopaque, std.Io, u32) std.Io.Cancelable!void,
    random: *const fn (?*anyopaque, std.Io) f64,

    pub const standard: Clock = .{ .context = null, .now = nowWall, .sleep = sleepIo, .random = randomIo };

    fn nowWall(_: ?*anyopaque, io: std.Io) i64 {
        return std.Io.Clock.real.now(io).toMilliseconds();
    }

    fn sleepIo(_: ?*anyopaque, io: std.Io, milliseconds: u32) std.Io.Cancelable!void {
        return std.Io.sleep(io, .fromMilliseconds(milliseconds), .awake);
    }

    fn randomIo(_: ?*anyopaque, io: std.Io) f64 {
        var entropy: u64 = undefined;
        io.random(std.mem.asBytes(&entropy));
        const fraction: f64 = @floatFromInt(entropy >> 11);
        return fraction / 9007199254740992.0;
    }
};

pub const TryEvent = union(enum) {
    sent: struct { at: i64 },
    failed: struct {
        sent_at: i64,
        at: i64,
        code: []const u8,
        http_status: ?u16 = null,
    },
};

pub const Observer = struct {
    context: ?*anyopaque,
    notify: *const fn (?*anyopaque, TryEvent) void,
};

pub const Policy = struct {
    max_retries: usize = default_retries,
    clock: Clock = .standard,
    observer: ?Observer = null,

    pub fn report(policy: Policy, event: TryEvent) void {
        if (policy.observer) |observer| observer.notify(observer.context, event);
    }
};

pub fn delay(policy: Policy, io: std.Io, started: i64, retries: usize, refusal: failure.ModelError) ?u32 {
    if (retries >= policy.max_retries or !refusal.retryable()) return null;
    const now = policy.clock.now(policy.clock.context, io);
    const elapsed = @max(@as(i64, 0), now -| started);
    if (elapsed >= retry_budget_ms) return null;
    if (refusal.retryAfterMillis) |milliseconds| {
        if (!std.math.isFinite(milliseconds) or milliseconds < 0 or milliseconds > @as(f64, @floatFromInt(retry_budget_ms - elapsed))) return null;
        return @intFromFloat(@ceil(milliseconds));
    }
    const random = policy.clock.random(policy.clock.context, io);
    const fraction = if (std.math.isFinite(random)) std.math.clamp(random, 0, 1) else 0.5;
    const exponential: f64 = @floatFromInt(@as(u32, base_delay_ms) << @as(u5, @intCast(@min(retries, 5))));
    return @intFromFloat(@min(exponential * (0.8 * (1.0 - fraction) + 1.2 * fraction), max_delay_ms));
}

pub const Hint = struct {
    delay: u64,
    epoch: u64,
    source: []const u8,
};

/// Supports the general provider millisecond field and the standard Retry-After
/// delta-seconds or IMF-fixdate syntax.
pub fn hint(milliseconds: ?[]const u8, retry_after: ?[]const u8, now: i64) ?Hint {
    const epoch: u64 = @intCast(@max(now, 0));
    if (milliseconds) |text| {
        if (numeric(text, 1)) |value| return .{ .delay = value, .epoch = epoch +| value, .source = "retry-after-ms" };
    }
    const retry_text = retry_after orelse return null;
    if (numeric(retry_text, 1000)) |value| return .{ .delay = value, .epoch = epoch +| value, .source = "retry-after" };
    const date = httpDate(retry_text) orelse return null;
    return .{ .delay = date -| epoch, .epoch = date, .source = "retry-after" };
}

fn numeric(input: []const u8, scale: f64) ?u64 {
    const text = std.mem.trim(u8, input, " \t\r\n");
    if (text.len == 0) return null;
    const number = std.fmt.parseFloat(f64, text) catch return null;
    if (!std.math.isFinite(number)) return null;
    const interval = @ceil(@max(@as(f64, 0), number) * scale);
    if (interval >= @as(f64, @floatFromInt(std.math.maxInt(u64)))) return std.math.maxInt(u64);
    return @intFromFloat(interval);
}

pub fn httpDate(value: []const u8) ?u64 {
    if (value.len != 29 or !std.mem.eql(u8, value[25..], " GMT") or
        !std.mem.eql(u8, value[3..5], ", ") or value[7] != ' ' or value[11] != ' ' or
        value[16] != ' ' or value[19] != ':' or value[22] != ':') return null;
    const day = decimal(u8, value[5..7]) orelse return null;
    const year = decimal(u16, value[12..16]) orelse return null;
    const hour = decimal(u8, value[17..19]) orelse return null;
    const min = decimal(u8, value[20..22]) orelse return null;
    const sec = decimal(u8, value[23..25]) orelse return null;
    if (day == 0 or day > 31 or hour > 23 or min > 59 or sec > 59) return null;
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    const weekdays = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    var month: u8 = 0;
    for (months, 1..) |name, i| if (std.mem.eql(u8, name, value[8..11])) {
        month = @intCast(i);
        break;
    };
    if (month == 0) return null;
    const epoch_day = calendar.civilDay(year, month, day);
    if (epoch_day < 0 or calendar.dateFromDay(epoch_day).day != day or
        !std.mem.eql(u8, weekdays[calendar.weekday(epoch_day)], value[0..3])) return null;
    const seconds = epoch_day * 86400 + @as(i64, hour) * 3600 + @as(i64, min) * 60 + sec;
    return @intCast(seconds * 1000);
}

fn decimal(comptime T: type, text: []const u8) ?T {
    for (text) |byte| if (!std.ascii.isDigit(byte)) return null;
    return std.fmt.parseInt(T, text, 10) catch |err| switch (err) {
        error.InvalidCharacter, error.Overflow => null,
    };
}

test "retry hints prefer millisecond values and accept a checked HTTP date" {
    const first = hint("1200", "90", 500).?;
    try std.testing.expectEqual(@as(u64, 1200), first.delay);
    try std.testing.expectEqualStrings("retry-after-ms", first.source);
    try std.testing.expectEqual(@as(u64, 1700), first.epoch);
    const seconds = hint(null, "1.5", 500).?;
    try std.testing.expectEqual(@as(u64, 1500), seconds.delay);
    const date = hint(null, "Sun, 06 Nov 1994 08:49:37 GMT", 784111776000).?;
    try std.testing.expectEqual(@as(u64, 784111777000), date.epoch);
    try std.testing.expectEqual(@as(u64, 1000), date.delay);
    try std.testing.expect(hint(null, "Mon, 06 Nov 1994 08:49:37 GMT", 0) == null);
}
