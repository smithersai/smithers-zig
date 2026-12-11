//! Schedule admission, catch-up and overlap decisions shared by a scheduler and tests.
const std = @import("std");
const common = @import("common.zig");
const cron = @import("cron.zig");
const timezone = @import("timezone.zig");
const Json = std.json.Value;
const Allocator = std.mem.Allocator;

pub const Overlap = enum { skip, @"buffer-one", supersede };
pub const CatchUp = enum { none, one, all };
pub const Action = enum { fire, skip, buffer, supersede };
pub const max_catch_up_limit = cron.max_occurrences;

pub const Services = struct {
    io: std.Io,
    clock: common.Clock,
    zones: timezone.Resolver = .fixed_only,
};

pub const Schedule = struct {
    cron: cron.Cron,
    overlap: Overlap = .skip,
    catch_up: CatchUp = .none,
    max_catch_up: usize = 0,

    pub fn make(services: Services, value: Json) common.Error!common.Admission(Schedule) {
        return decode(services, value, .invalid_schedule);
    }

    pub fn decode(services: Services, value: Json, code: common.Code) common.Error!common.Admission(Schedule) {
        if (value != .object) return .{ .refused = .{ .code = code, .message = "Expected a schedule object" } };
        const expression = text(value.object.get("cron")) orelse return refusal(code, "cron", "Expected a cron string");
        const zone = if (value.object.get("timezone")) |name|
            text(name) orelse return refusal(code, "timezone", "Expected a time zone string")
        else
            null;
        const overlap = if (value.object.get("overlap")) |policy|
            option(Overlap, policy) orelse return refusal(code, "overlap", "Expected an overlap policy")
        else
            .skip;
        const catch_up = if (value.object.get("catchUp")) |policy|
            option(CatchUp, policy) orelse return refusal(code, "catchUp", "Expected a catch-up policy")
        else
            .none;
        var limit: usize = 0;
        if (value.object.get("maxCatchUp")) |bound| {
            limit = switch (bound) {
                .integer => |number| if (number >= 0 and number <= max_catch_up_limit)
                    @intCast(number)
                else
                    max_catch_up_limit + 1,
                .float => |number| if (number >= 0 and number <= max_catch_up_limit and @trunc(number) == number)
                    @intFromFloat(number)
                else
                    max_catch_up_limit + 1,
                else => max_catch_up_limit + 1,
            };
            if (limit > max_catch_up_limit) {
                return refusal(code, "maxCatchUp", "Expected an integer from 0 through 1000");
            }
        }
        const compiled = cron.Cron.parse(services.io, services.clock, services.zones, expression, zone) catch |err| {
            return switch (err) {
                error.InvalidCron => refusal(.invalid_cron, null, "Invalid cron expression or time zone"),
                error.UnsatisfiableCron => refusal(.unsatisfiable_cron, null, "Cron expression has no next occurrence"),
                else => |other| other,
            };
        };
        return .{ .admitted = .{ .cron = compiled, .overlap = overlap, .catch_up = catch_up, .max_catch_up = limit } };
    }
};

pub fn refusal(code: common.Code, path: ?[]const u8, message: []const u8) common.Admission(Schedule) {
    return .{ .refused = .{ .code = code, .path = path, .message = message } };
}

pub fn text(value: ?Json) ?[]const u8 {
    const item = value orelse return null;
    if (item != .string or item.string.len == 0 or !std.unicode.utf8ValidateSlice(item.string)) return null;
    return item.string;
}

fn option(comptime Enum: type, value: Json) ?Enum {
    if (value != .string) return null;
    return std.meta.stringToEnum(Enum, value.string);
}

pub const OverlapState = struct { running: bool, pending: ?i64 = null, due: i64 };

pub fn decideOverlap(policy: Overlap, state: OverlapState) Action {
    if (!state.running) return .fire;
    return switch (policy) {
        .skip => .skip,
        .@"buffer-one" => .buffer,
        .supersede => .supersede,
    };
}

pub fn pendingAfter(state: OverlapState) i64 {
    return @max(state.pending orelse state.due, state.due);
}

/// The caller owns the returned time-ordered occurrences.
pub fn catchUpOccurrences(
    allocator: Allocator,
    policy: CatchUp,
    max_catch_up: usize,
    last_fired: ?i64,
    now: i64,
    compiled: cron.Cron,
) common.Error![]i64 {
    if (max_catch_up > common.max_safe_integer) return error.CatchUpBoundExceeded;
    const earliest = last_fired orelse return &.{};
    if (policy == .none) return &.{};
    if (policy == .one) {
        const latest = try compiled.previousAtOrBefore(now);
        if (latest <= earliest) return &.{};
        if (max_catch_up == 0) return error.CatchUpBoundExceeded;
        return allocator.dupe(i64, &.{latest});
    }
    const occurrences = try compiled.occurrencesBetween(allocator, earliest, now, max_catch_up + 1);
    errdefer allocator.free(occurrences);
    if (occurrences.len > max_catch_up) return error.CatchUpBoundExceeded;
    return occurrences;
}

pub const Registered = struct {
    schedule: Schedule,
    last_fired_at: ?i64 = null,
    registered_at: ?i64 = null,
};

pub const Due = struct {
    occurrences: []i64,
    watermark: i64,
    abandoned_backlog: bool = false,

    pub fn deinit(value: Due, allocator: Allocator) void {
        allocator.free(value.occurrences);
    }
};

/// Computes one trigger's due occurrences. Persist the watermark after successful dispatch.
pub fn due(
    allocator: Allocator,
    trigger: Registered,
    now: i64,
    observed: ?i64,
    stale_after_ms: i64,
) common.Error!Due {
    if (stale_after_ms < 0 or stale_after_ms > common.max_safe_integer) return error.InvalidOptions;
    const spec = trigger.schedule;
    const current = try spec.cron.previousAtOrBefore(now);
    const since = observed orelse trigger.last_fired_at orelse trigger.registered_at orelse current;
    if (!common.validDate(since)) return error.InvalidOptions;
    if (current <= since) return .{ .occurrences = &.{}, .watermark = @max(current, observed orelse current) };
    var bound = spec.max_catch_up;
    if (bound == 0 and (try spec.cron.previousAtOrBefore(current - 1)) <= since) bound = 1;
    var abandoned = false;
    const missed = catchUpOccurrences(allocator, spec.catch_up, bound, since, now, spec.cron);
    const owed: []i64 = missed catch |err| switch (err) {
        error.CatchUpBoundExceeded => blk: {
            abandoned = true;
            break :blk &.{};
        },
        else => |other| return other,
    };
    errdefer allocator.free(owed);
    const recent = spec.catch_up != .none or now - current <= stale_after_ms;
    if (!recent or (owed.len > 0 and owed[owed.len - 1] == current)) {
        return .{ .occurrences = owed, .watermark = current, .abandoned_backlog = abandoned };
    }
    const expanded = try allocator.realloc(owed, owed.len + 1);
    expanded[expanded.len - 1] = current;
    return .{ .occurrences = expanded, .watermark = current, .abandoned_backlog = abandoned };
}

test "due work starts from registration, abandons a bounded backlog, and still carries the current fire" {
    const Fixture = struct {
        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 0;
        }
    };
    const allocator = std.testing.allocator;
    const compiled = try cron.Cron.parse(std.testing.io, .{ .now = Fixture.now }, .fixed_only, "* * * * *", null);
    var trigger: Registered = .{
        .schedule = .{ .cron = compiled, .catch_up = .all, .max_catch_up = 0 },
        .registered_at = 30_000,
    };
    const fresh = try due(allocator, trigger, 75_000, null, 30_000);
    defer fresh.deinit(allocator);
    try std.testing.expectEqualSlices(i64, &.{60_000}, fresh.occurrences);
    try std.testing.expect(!fresh.abandoned_backlog);

    const behind = try due(allocator, trigger, 125_000, null, 30_000);
    defer behind.deinit(allocator);
    try std.testing.expectEqualSlices(i64, &.{120_000}, behind.occurrences);
    try std.testing.expect(behind.abandoned_backlog);
    try std.testing.expectEqual(@as(i64, 120_000), behind.watermark);

    trigger.schedule.catch_up = .none;
    const stale = try due(allocator, trigger, 151_000, null, 30_000);
    defer stale.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), stale.occurrences.len);
    try std.testing.expectEqual(@as(i64, 120_000), stale.watermark);
    const reversed = try due(allocator, trigger, 124_000, 180_000, 30_000);
    defer reversed.deinit(allocator);
    try std.testing.expectEqual(@as(i64, 180_000), reversed.watermark);
}
