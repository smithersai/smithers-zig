//! Bounded instant searches over compiled wall-clock cron expressions.
const std = @import("std");
const common = @import("common.zig");
const timezone = @import("timezone.zig");
const calendar = @import("calendar.zig");
const fields = @import("cron_fields.zig");
const day_seconds = common.seconds_per_day;
const second = common.millis_per_second;

pub const max_occurrences = 1000;

pub const Cron = struct {
    expression: []const u8,
    timezone_name: ?[]const u8,
    wall: fields.Fields,
    zone: timezone.Zone,

    /// The source expression, zone name and resolver's zone data are borrowed.
    pub fn parse(
        io: std.Io,
        clock: common.Clock,
        resolver: timezone.Resolver,
        expression: []const u8,
        zone_name: ?[]const u8,
    ) common.Error!Cron {
        const wall = try fields.Fields.parse(expression);
        const zone = try resolver.find(io, zone_name);
        const cron: Cron = .{ .expression = expression, .timezone_name = zone_name, .wall = wall, .zone = zone };
        _ = try cron.next(clock.now(clock.context, io));
        return cron;
    }

    pub fn next(cron: Cron, from: i64) common.Error!i64 {
        if (!common.validDate(from)) return error.InvalidOptions;
        return cron.search(@divFloor(from, second) + 1, .forward);
    }

    pub fn previousAtOrBefore(cron: Cron, at: i64) common.Error!i64 {
        if (!common.validDate(at)) return error.InvalidOptions;
        return cron.search(@divFloor(at, second), .backward);
    }

    /// The caller owns the returned occurrences. With no limit, more than 1000 is a typed refusal.
    pub fn occurrencesBetween(
        cron: Cron,
        allocator: std.mem.Allocator,
        from: i64,
        to: i64,
        limit: ?usize,
    ) common.Error![]i64 {
        if (!common.validDate(from) or !common.validDate(to)) return error.InvalidOptions;
        if (limit) |count| if (count > common.max_safe_integer) return error.InvalidOptions;
        const max = limit orelse max_occurrences + 1;
        var found: std.ArrayList(i64) = .empty;
        defer found.deinit(allocator);
        var cursor = from;
        while (found.items.len < max and cursor < to) {
            cursor = try cron.next(cursor);
            if (cursor > to) break;
            try found.append(allocator, cursor);
        }
        if (limit == null and found.items.len > max_occurrences) return error.CatchUpBoundExceeded;
        return found.toOwnedSlice(allocator);
    }

    fn search(cron: Cron, instant: i64, direction: fields.Direction) common.Error!i64 {
        if (cron.zone == .fixed) {
            const offset = cron.zone.fixed;
            const matched = cron.wall.seek(instant + offset, direction) orelse return error.UnsatisfiableCron;
            return checkedMillis(matched - offset);
        }
        const nearby = try near(cron.zone, instant);
        var cursor = instant + (if (direction == .forward) nearby.min else nearby.max);
        const step: i64 = if (direction == .forward) 1 else -1;
        var best: ?i64 = null;
        // Offset shifts are bounded to one day in either direction.
        for (0..(day_seconds * 2 + 2)) |_| {
            const wall = cron.wall.seek(cursor, direction) orelse break;
            const around = try near(cron.zone, wall);
            if (best) |known| {
                if (direction == .forward and wall - around.max >= known) break;
                if (direction == .backward and wall - around.min <= known) break;
            }
            const fires = try resolve(cron.zone, wall, cron.wall.everyHour());
            for (fires.values[0..fires.count]) |candidate| {
                const eligible = if (direction == .forward) candidate >= instant else candidate <= instant;
                if (!eligible) continue;
                if (best) |known| {
                    best = if (direction == .forward) @min(known, candidate) else @max(known, candidate);
                } else {
                    best = candidate;
                }
            }
            cursor = wall + step;
        }
        return checkedMillis(best orelse return error.UnsatisfiableCron);
    }
};

fn checkedMillis(seconds: i64) common.Error!i64 {
    const millis = seconds * second;
    return if (common.validDate(millis)) millis else error.UnsatisfiableCron;
}

const Near = struct { min: timezone.Offset, max: timezone.Offset };

fn near(zone: timezone.Zone, instant: i64) common.Error!Near {
    const before = try zone.at(instant - day_seconds);
    const middle = try zone.at(instant);
    const after = try zone.at(instant + day_seconds);
    return .{ .min = @min(before, middle, after), .max = @max(before, middle, after) };
}

const Resolved = struct { values: [2]i64 = undefined, count: usize = 0 };

fn resolve(zone: timezone.Zone, wall: i64, every_hour: bool) common.Error!Resolved {
    const before = try zone.at(wall - day_seconds);
    const after = try zone.at(wall + day_seconds);
    var answer: Resolved = .{};
    for ([_]timezone.Offset{ @max(before, after), @min(before, after) }, 0..) |offset, index| {
        if (index == 1 and before == after) break;
        const instant = wall - offset;
        if (try zone.at(instant) != offset) continue;
        answer.values[answer.count] = instant;
        answer.count += 1;
        if (!every_hour) break;
    }
    if (answer.count == 0) {
        answer.values[0] = wall - before;
        answer.count = 1;
    }
    return answer;
}

fn date(year: i64, month: u8, day: u8, hour: i64, minute: i64, seconds: i64) i64 {
    return (calendar.civilDay(year, month, day) * day_seconds + hour * 3600 + minute * 60 + seconds) * 1000;
}

const test_clock: common.Clock = .{ .now = testNow };

fn testNow(_: ?*anyopaque, _: std.Io) i64 {
    return date(2026, 1, 1, 0, 0, 0);
}

test "cron admits Effect field syntax and rejects impossible calendars" {
    const io = std.testing.io;
    try std.testing.expectError(error.InvalidCron, Cron.parse(io, test_clock, .fixed_only, "60 * * * *", null));
    try std.testing.expectError(error.InvalidCron, Cron.parse(io, test_clock, .fixed_only, "* * * * */0", null));
    try std.testing.expectError(error.UnsatisfiableCron, Cron.parse(io, test_clock, .fixed_only, "0 0 30 2 *", null));
    try std.testing.expectError(error.InvalidCron, Cron.parse(io, test_clock, .fixed_only, "0 0 * * *", "invalid"));
    const leap = try Cron.parse(io, test_clock, .fixed_only, "0 0 29 FEB *", null);
    try std.testing.expectEqual(date(2104, 2, 29, 0, 0, 0), try leap.next(date(2096, 3, 1, 0, 0, 0)));
    try std.testing.expectError(error.InvalidCron, Cron.parse(io, test_clock, .fixed_only, "0 0 2 jan mar? ", null));
}

test "day restrictions match either field unless their authoring wildcard asks for both" {
    const io = std.testing.io;
    const date_or_weekday = try Cron.parse(io, test_clock, .fixed_only, "0 0 2 JAN fri", null);
    try std.testing.expectEqual(date(2026, 1, 9, 0, 0, 0), try date_or_weekday.next(date(2026, 1, 2, 0, 0, 0)));
    const date_and_weekday = try Cron.parse(io, test_clock, .fixed_only, "\u{a0}0 0 */2 JAN Fri\u{feff}", null);
    try std.testing.expectEqual(date(2026, 1, 9, 0, 0, 0), try date_and_weekday.next(date(2026, 1, 1, 0, 0, 0)));
    const offset = try Cron.parse(io, test_clock, .fixed_only, "5/10 30 2 * * 7", "+02:00");
    const sunday = date(2026, 1, 4, 0, 30, 5);
    try std.testing.expectEqual(sunday, try offset.next(sunday - 1));
    try std.testing.expectEqual(sunday, try offset.previousAtOrBefore(sunday + 999));
    try std.testing.expectEqual(sunday + 10_000, try offset.next(sunday));
}

test "named-zone fixtures preserve the spring gap and both hourly fall occurrences" {
    const Fixture = struct {
        const transitions = [_]timezone.Transition{
            .{ .at_second = @divExact(date(2026, 3, 8, 10, 0, 0), second), .offset = -7 * 3600 },
            .{ .at_second = @divExact(date(2026, 11, 1, 9, 0, 0), second), .offset = -8 * 3600 },
        };

        fn lookup(_: ?*anyopaque, _: std.Io, name: []const u8) common.Error!?timezone.Zone {
            if (!std.mem.eql(u8, name, "America/Los_Angeles")) return null;
            return .{ .table = .{ .initial = -8 * 3600, .transitions = &transitions } };
        }
    };
    const io = std.testing.io;
    const tz: timezone.Resolver = .{ .lookup = Fixture.lookup };
    const zone = "America/Los_Angeles";
    const daily = try Cron.parse(io, test_clock, tz, "30 2 * * *", zone);
    const gap_day = date(2026, 3, 8, 10, 30, 0);
    try std.testing.expectEqual(gap_day, try daily.next(date(2026, 3, 7, 10, 30, 0)));
    try std.testing.expectEqual(gap_day, try daily.previousAtOrBefore(gap_day + 5_000));
    try std.testing.expectEqual(date(2026, 3, 9, 9, 30, 0), try daily.next(gap_day));
    const first = date(2026, 11, 1, 8, 30, 0);
    const repeated = date(2026, 11, 1, 9, 30, 0);
    const once = try Cron.parse(io, test_clock, tz, "30 1 * * *", zone);
    try std.testing.expectEqual(first, try once.previousAtOrBefore(repeated));
    try std.testing.expectEqual(date(2026, 11, 2, 9, 30, 0), try once.next(first));
    const hourly = try Cron.parse(io, test_clock, tz, "30 * * * *", zone);
    try std.testing.expectEqual(repeated, try hourly.next(first));
    try std.testing.expectEqual(repeated, try hourly.previousAtOrBefore(repeated + 999));
}

test "range results exclude the lower endpoint and enforce implicit and explicit caps" {
    const expression = try Cron.parse(std.testing.io, test_clock, .fixed_only, "* * * * * *", null);
    const alloc = std.testing.allocator;
    try std.testing.expectError(error.CatchUpBoundExceeded, expression.occurrencesBetween(alloc, 0, 1_001_000, null));
    const limited = try expression.occurrencesBetween(alloc, -1, 5_000, 3);
    defer alloc.free(limited);
    try std.testing.expectEqualSlices(i64, &.{ 0, 1_000, 2_000 }, limited);
    const closed = try expression.occurrencesBetween(alloc, 2_000, 3_000, null);
    defer alloc.free(closed);
    try std.testing.expectEqualSlices(i64, &.{3_000}, closed);
}
