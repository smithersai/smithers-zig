const std = @import("std");
const builtin = @import("builtin");
const common = @import("common.zig");
const Cron = @import("cron.zig").Cron;
const calendar = @import("calendar.zig");
const tzif = @import("timezone_tzif.zig");
const posix = @import("timezone_posix.zig");
const fs = @import("timezone_fs.zig");

const Allocator = std.mem.Allocator;
const clock: common.Clock = .{ .now = now };
const eastern_types: []const Type = &.{
    .{ .offset = -17_762, .abbreviation = 0 },
    .{ .offset = -18_000, .abbreviation = 4 },
    .{ .offset = -14_400, .daylight = true, .abbreviation = 8 },
};
const eastern_changes: []const Transition = &.{
    .{ .at = stamp(1883, 11, 18, 17, 0), .type_index = 1 },
    .{ .at = stamp(2026, 3, 8, 7, 0), .type_index = 2 },
    .{ .at = stamp(2026, 11, 1, 6, 0), .type_index = 1 },
};
const eastern_footer = "EST5EDT,M3.2.0,M11.1.0";
const eastern_names = "LMT\x00EST\x00EDT\x00";

test "TZif uses 64-bit transitions and preserves exact boundary offsets and recurrence" {
    const allocator = std.testing.allocator;
    const bytes = try make(allocator, '2', eastern_types, eastern_names, eastern_changes, eastern_footer);
    defer allocator.free(bytes);
    var data = try tzif.Data.parse(allocator, bytes);
    defer data.deinit();
    try std.testing.expectEqual(@as(i32, -17_762), try data.offsetAt(eastern_changes[0].at - 1));
    try std.testing.expectEqual(@as(i32, -18_000), try data.offsetAt(eastern_changes[0].at));
    try std.testing.expectEqual(@as(i32, -18_000), try data.offsetAt(eastern_changes[1].at - 1));
    try std.testing.expectEqual(@as(i32, -14_400), try data.offsetAt(eastern_changes[1].at));
    try std.testing.expectEqual(@as(i32, -14_400), try data.offsetAt(eastern_changes[2].at - 1));
    try std.testing.expectEqual(@as(i32, -18_000), try data.offsetAt(eastern_changes[2].at));

    const future = stamp(2050, 3, 13, 7, 0);
    try std.testing.expectEqual(@as(i32, -18_000), try data.offsetAt(future - 1));
    try std.testing.expectEqual(@as(i32, -14_400), try data.offsetAt(future));
    const fall = stamp(2050, 11, 6, 6, 0);
    try std.testing.expectEqual(@as(i32, -14_400), try data.offsetAt(fall - 1));
    try std.testing.expectEqual(@as(i32, -18_000), try data.offsetAt(fall));
    try std.testing.expectError(error.InvalidCron, data.offsetAt(std.math.maxInt(i64)));
}

test "POSIX footer interprets leap day, southern offsets, and signed transition clocks" {
    const irish = try posix.Rule.parse("IST-1GMT0,M10.5.0,M3.5.0/1", false);
    try std.testing.expectEqual(@as(i32, 0), try irish.offsetAt(stamp(2050, 1, 1, 0, 0)));
    try std.testing.expectEqual(@as(i32, 3600), try irish.offsetAt(stamp(2050, 7, 1, 0, 0)));
    const lord_howe = try posix.Rule.parse("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0", false);
    try std.testing.expectEqual(@as(i32, 39_600), try lord_howe.offsetAt(stamp(2050, 1, 1, 0, 0)));
    try std.testing.expectEqual(@as(i32, 37_800), try lord_howe.offsetAt(stamp(2050, 7, 1, 0, 0)));

    const julian = try posix.Rule.parse("STD0DST,J60/0,J300/24", false);
    const numbered = try posix.Rule.parse("STD0DST,59/0,299/24", false);
    const leap = stamp(2048, 2, 29, 0, 0);
    try std.testing.expectEqual(@as(i32, 0), try julian.offsetAt(leap));
    try std.testing.expectEqual(@as(i32, 3600), try numbered.offsetAt(leap));
    try std.testing.expectEqual(@as(i32, 3600), try julian.offsetAt(stamp(2048, 3, 1, 0, 0)));
    const late = try posix.Rule.parse("<-03>3<-02>,M3.5.0/-2,M10.5.0/-1", true);
    const boundary = stamp(2026, 3, 29, 1, 0);
    try std.testing.expectEqual(@as(i32, -10_800), try late.offsetAt(boundary - 1));
    try std.testing.expectEqual(@as(i32, -7_200), try late.offsetAt(boundary));
    try std.testing.expectError(error.InvalidCron, posix.Rule.parse("<-03>3<-02>,M3.5.0/-2,M10.5.0/-1", false));

    const permanent = try posix.Rule.parse("XXX3EDT4,0/0,J365/23", false);
    const annual = stamp(2048, 1, 1, 3, 0);
    try std.testing.expectEqual(@as(i32, -14_400), try permanent.offsetAt(annual - 1));
    try std.testing.expectEqual(@as(i32, -14_400), try permanent.offsetAt(annual));

    const crossing = try posix.Rule.parse("STD0DST,365/167,364/167", true);
    try std.testing.expectEqual(@as(i32, 3600), try crossing.offsetAt(stamp(2051, 1, 1, 0, 0)));
    try std.testing.expectEqual(@as(i32, 0), try crossing.offsetAt(stamp(2051, 1, 6, 22, 0)));
}

test "TZif rejects invalid counts, truncated blocks, mislabeled footers, and unknown offset ranges" {
    const allocator = std.testing.allocator;
    const bytes = try make(allocator, '2', eastern_types, eastern_names, eastern_changes, eastern_footer);
    defer allocator.free(bytes);
    for (0..bytes.len) |length| try std.testing.expectError(error.InvalidCron, tzif.Data.parse(allocator, bytes[0..length]));
    const bad = try allocator.dupe(u8, bytes);
    defer allocator.free(bad);
    std.mem.writeInt(u32, bad[32..36], std.math.maxInt(u32), .big);
    try std.testing.expectError(error.InvalidCron, tzif.Data.parse(allocator, bad));
    const conflict = try make(allocator, '2', eastern_types, eastern_names, eastern_changes, "UTC0");
    defer allocator.free(conflict);
    try std.testing.expectError(error.InvalidCron, tzif.Data.parse(allocator, conflict));

    const range = try make(allocator, '2', &.{
        .{ .offset = 0, .abbreviation = 0 },
        .{ .offset = 36_000, .abbreviation = 4 },
    }, "-00\x00AET\x00", &.{
        .{ .at = 1, .type_index = 1 },
        .{ .at = 100, .type_index = 0 },
    }, "");
    defer allocator.free(range);
    var truncated = try tzif.Data.parse(allocator, range);
    defer truncated.deinit();
    try std.testing.expectError(error.InvalidCron, truncated.offsetAt(0));
    try std.testing.expectEqual(@as(i32, 36_000), try truncated.offsetAt(1));
    try std.testing.expectError(error.InvalidCron, truncated.offsetAt(100));
}

test "TZif v1 preserves POSIX seconds and supports the scheduling offset boundary" {
    const allocator = std.testing.allocator;
    const bytes = try make(allocator, 0, &.{
        .{ .offset = -86_400, .abbreviation = 0 },
        .{ .offset = 86_400, .abbreviation = 4 },
    }, "MIN\x00MAX\x00", &.{.{ .at = -9, .type_index = 1 }}, "");
    defer allocator.free(bytes);
    var data = try tzif.Data.parse(allocator, bytes);
    defer data.deinit();
    try std.testing.expectEqual(@as(i32, -86_400), try data.offsetAt(-10));
    try std.testing.expectEqual(@as(i32, 86_400), try data.offsetAt(-9));
    try std.testing.expectEqual(@as(i32, 86_400), try data.offsetAt(2_200_000_000));
}

test "system zoneinfo resolves borrowed contained aliases and exact upstream DST occurrences" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "zones", .default_dir);
    const root = try tmp.dir.openDir(io, "zones", .{ .follow_symlinks = false });
    defer root.close(io);
    try root.createDir(io, "America", .default_dir);
    try root.createDir(io, "US", .default_dir);
    const bytes = try make(allocator, '2', eastern_types, eastern_names, eastern_changes, eastern_footer);
    defer allocator.free(bytes);
    try root.writeFile(io, .{ .sub_path = "America/New_York", .data = bytes });
    try root.symLink(io, "../America/New_York", "US/Eastern", .{});
    try root.symLink(io, "America", "Latin", .{ .is_directory = true });
    try root.symLink(io, "Loop", "Loop", .{});
    try root.symLink(io, "/outside", "Absolute", .{});
    try root.symLink(io, "../../outside", "US/Escape", .{});
    try tmp.dir.writeFile(io, .{ .sub_path = "outside", .data = bytes });
    try root.writeFile(io, .{ .sub_path = "Broken", .data = "TZif" });
    if (comptime builtin.os.tag == .linux) {
        const linux = std.os.linux;
        const rc = linux.mknodat(root.handle, "Fifo", linux.S.IFIFO | 0o600, 0);
        try std.testing.expectEqual(@as(usize, 0), rc);
    }

    var system: fs.System = .{ .allocator = allocator, .root = root };
    defer system.deinit();
    const resolver = system.resolver();
    if (comptime builtin.os.tag == .linux) try std.testing.expectError(error.InvalidCron, resolver.find(io, "Fifo"));
    const eastern = try resolver.find(io, "uS/eAsTeRn");
    try std.testing.expectEqual(@as(i32, -14_400), try eastern.at(eastern_changes[1].at));
    const directory_alias = try resolver.find(io, "Latin/New_York");
    try std.testing.expectEqual(@as(i32, -14_400), try directory_alias.at(eastern_changes[1].at));
    for ([_][]const u8{ "Loop", "Absolute", "US/Escape", "US//Eastern", "America/../America/New_York", "Broken", "Missing", "America" }) |name| {
        try std.testing.expectError(error.InvalidCron, resolver.find(io, name));
    }

    const spring = try Cron.parse(io, clock, resolver, "30 2 * * *", "America/New_York");
    const gap_day = stamp(2026, 3, 8, 7, 30) * 1000;
    try std.testing.expectEqual(gap_day, try spring.next(stamp(2026, 3, 7, 7, 30) * 1000));
    try std.testing.expectEqual(gap_day, try spring.previousAtOrBefore(gap_day + 500));
    try std.testing.expectEqual(stamp(2026, 3, 9, 6, 30) * 1000, try spring.next(gap_day));
    const first = stamp(2026, 11, 1, 5, 30) * 1000;
    const second = stamp(2026, 11, 1, 6, 30) * 1000;
    const daily = try Cron.parse(io, clock, resolver, "30 1 * * *", "America/New_York");
    try std.testing.expectEqual(first, try daily.previousAtOrBefore(second));
    try std.testing.expectEqual(stamp(2026, 11, 2, 6, 30) * 1000, try daily.next(first));
    const hourly = try Cron.parse(io, clock, resolver, "30 * * * *", "America/New_York");
    try std.testing.expectEqual(second, try hourly.next(first));
    try std.testing.expectEqual(second, try hourly.previousAtOrBefore(second + 999));

    // Returned zones pin parsed data even if the zoneinfo package is replaced.
    try root.writeFile(io, .{ .sub_path = "America/New_York", .data = "replacement" });
    try std.testing.expectEqual(second, try hourly.next(first));
    var fresh: fs.System = .{ .allocator = allocator, .root = root };
    defer fresh.deinit();
    try std.testing.expectError(error.InvalidCron, fresh.resolver().find(io, "America/New_York"));
}

test "system zoneinfo enforces source-byte and cache budgets" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try make(allocator, '2', eastern_types, eastern_names, eastern_changes, eastern_footer);
    defer allocator.free(bytes);
    try tmp.dir.writeFile(io, .{ .sub_path = "First", .data = bytes });
    try tmp.dir.writeFile(io, .{ .sub_path = "Second", .data = bytes });
    var limited: fs.System = .{ .allocator = allocator, .root = tmp.dir, .options = .{ .max_file_bytes = bytes.len - 1 } };
    defer limited.deinit();
    try std.testing.expectError(error.InvalidCron, limited.resolver().find(io, "First"));

    var bounded: fs.System = .{ .allocator = allocator, .root = tmp.dir, .options = .{ .max_cached_zones = 1 } };
    defer bounded.deinit();
    const first = try bounded.resolver().find(io, "First");
    try std.testing.expectEqual(@as(i32, -14_400), try first.at(eastern_changes[1].at));
    _ = try bounded.resolver().find(io, "First");
    try std.testing.expectError(error.InvalidCron, bounded.resolver().find(io, "Second"));
    var transitions: fs.System = .{ .allocator = allocator, .root = tmp.dir, .options = .{ .max_cached_transitions = eastern_changes.len } };
    defer transitions.deinit();
    _ = try transitions.resolver().find(io, "First");
    try std.testing.expectError(error.InvalidCron, transitions.resolver().find(io, "Second"));
}

const Type = struct { offset: i32, daylight: bool = false, abbreviation: u8 };
const Transition = struct { at: i64, type_index: u8 };

fn make(allocator: Allocator, version: u8, types: []const Type, abbreviations: []const u8, transitions: []const Transition, footer: []const u8) ![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    if (version == 0) {
        try header(&output.writer, version, transitions.len, types.len, abbreviations.len);
        try writeBlock(&output.writer, 4, types, abbreviations, transitions);
    } else {
        // A deliberately different V1 placeholder makes width mistakes visible.
        try header(&output.writer, version, 0, 1, 1);
        try writeBlock(&output.writer, 4, &.{.{ .offset = 0, .abbreviation = 0 }}, "\x00", &.{});
        try header(&output.writer, version, transitions.len, types.len, abbreviations.len);
        try writeBlock(&output.writer, 8, types, abbreviations, transitions);
        try output.writer.writeByte('\n');
        try output.writer.writeAll(footer);
        try output.writer.writeByte('\n');
    }
    return output.toOwnedSlice();
}

fn header(out: *std.Io.Writer, version: u8, transitions: usize, types: usize, chars: usize) !void {
    var bytes: [44]u8 = @splat(0);
    @memcpy(bytes[0..4], "TZif");
    bytes[4] = version;
    std.mem.writeInt(u32, bytes[32..36], @intCast(transitions), .big);
    std.mem.writeInt(u32, bytes[36..40], @intCast(types), .big);
    std.mem.writeInt(u32, bytes[40..44], @intCast(chars), .big);
    try out.writeAll(&bytes);
}

fn writeBlock(out: *std.Io.Writer, comptime width: usize, types: []const Type, abbreviations: []const u8, transitions: []const Transition) !void {
    const Integer = if (width == 4) i32 else i64;
    for (transitions) |item| {
        var bytes: [width]u8 = undefined;
        std.mem.writeInt(Integer, &bytes, @intCast(item.at), .big);
        try out.writeAll(&bytes);
    }
    for (transitions) |item| try out.writeByte(item.type_index);
    for (types) |item| {
        var bytes: [4]u8 = undefined;
        std.mem.writeInt(i32, &bytes, item.offset, .big);
        try out.writeAll(&bytes);
        try out.writeByte(@intFromBool(item.daylight));
        try out.writeByte(item.abbreviation);
    }
    try out.writeAll(abbreviations);
}

fn stamp(year: i64, month: u8, day: u8, hour: i64, minute: i64) i64 {
    return calendar.civilDay(year, month, day) * common.seconds_per_day + hour * 3600 + minute * 60;
}

fn now(_: ?*anyopaque, _: std.Io) i64 {
    return stamp(2026, 1, 1, 0, 0) * 1000;
}
