//! Fixtures for the pinned FileLease protocol. The claim names, stale verdicts and
//! option verdicts were produced by packages/smithers/flows/artifacts/src/FileLease.ts
//! at 22e35152356d4d1a9f46e8e93a26be620af7a1a6 under a fixed clock.
const std = @import("std");
const file_lease = @import("file_lease.zig");
const Io = std.Io;
const Dir = Io.Dir;

const allocator = std.testing.allocator;
const io = std.testing.io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const expectEqualStrings = std.testing.expectEqualStrings;
pub const epoch = 1_700_000_000_000;

/// Waiting advances only the monotonic time, so no fixture waits out a deadline.
/// Heartbeats and longer deadlines park until the fixture permits each one.
pub const Time = struct {
    wall: std.atomic.Value(i64) = .init(epoch),
    awake: std.atomic.Value(i64) = .init(0),
    beats: Io.Semaphore = .{},
    deadlines: Io.Semaphore = .{},
    parked: Io.Semaphore = .{},
    waiting: Io.Event = .unset,
    /// Real time given to a concurrent holder on each retry.
    yield_ms: i64 = 0,

    pub fn clock(time: *Time) file_lease.Clock {
        return .{ .context = time, .wall_ms = readWall, .awake_ms = readAwake, .sleep_ms = sleep };
    }

    /// Runs one heartbeat to completion.
    pub fn beat(time: *Time) !void {
        try time.parked.wait(io);
        time.beats.post(io);
        try time.parked.wait(io);
        time.parked.post(io);
    }

    fn from(context: ?*anyopaque) *Time {
        return @ptrCast(@alignCast(context.?));
    }

    fn readWall(context: ?*anyopaque, _: Io) i64 {
        return from(context).wall.load(.acquire);
    }

    fn readAwake(context: ?*anyopaque, _: Io) i64 {
        return from(context).awake.load(.acquire);
    }

    fn sleep(context: ?*anyopaque, host: Io, ms: i64) Io.Cancelable!void {
        const time = from(context);
        if (ms > file_lease.default_heartbeat_every_ms) return time.deadlines.wait(host);
        if (ms == file_lease.default_heartbeat_every_ms) {
            time.parked.post(host);
            return time.beats.wait(host);
        }
        time.waiting.set(host);
        _ = time.awake.fetchAdd(ms, .acq_rel);
        if (time.yield_ms > 0) try host.sleep(.fromMilliseconds(time.yield_ms), .awake);
    }
};

pub const Causes = struct {
    refused: ?anyerror = null,
    lost: usize = 0,
    cleanup: usize = 0,

    fn observer(causes: *Causes) file_lease.Observer {
        return .{ .context = causes, .observe = record };
    }

    fn record(context: ?*anyopaque, event: file_lease.Observer.Event, cause: anyerror) void {
        const causes: *Causes = @ptrCast(@alignCast(context.?));
        switch (event) {
            .host_refused => causes.refused = cause,
            .ownership_lost => causes.lost += 1,
            .cleanup_failed => causes.cleanup += 1,
        }
    }
};

/// Leaves `text` at `name` as another process would, `age_ms` before the epoch.
pub fn plant(dir: Dir, name: []const u8, text: []const u8, age_ms: i64) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writeStreamingAll(io, text);
    try file_lease.stamp(io, file, epoch - age_ms);
}

pub fn read(dir: Dir, name: []const u8, buffer: []u8) ![]const u8 {
    return dir.readFile(io, name, buffer);
}

pub fn expectNames(dir: Dir, expected: []const []const u8) !void {
    var names: std.ArrayList([]const u8) = .empty;
    defer {
        for (names.items) |name| allocator.free(name);
        names.deinit(allocator);
    }
    var iterator = dir.iterate();
    while (try iterator.next(io)) |entry| {
        const name = try allocator.dupe(u8, entry.name);
        errdefer allocator.free(name);
        try names.append(allocator, name);
    }
    std.mem.sortUnstable([]const u8, names.items, {}, struct {
        fn order(_: void, left: []const u8, right: []const u8) bool {
            return std.mem.order(u8, left, right) == .lt;
        }
    }.order);
    try expectEqual(expected.len, names.items.len);
    for (expected, names.items) |want, got| try expectEqualStrings(want, got);
}

fn attempt(dir: Dir, name: []const u8, options: file_lease.Options) file_lease.Error!void {
    var lease: file_lease.Lease = undefined;
    try lease.acquire(io, dir, name, options);
    return lease.release();
}

test "file lease takes the claim that the pinned lease derives from each owner" {
    const filler: [95]u8 = @splat('a');
    const vectors = [_]struct { []const u8, []const u8 }{
        .{ "2gq58fu257-31p361mz1-1700000000000", "2gq58fu257-31p361mz1-1700000000000" },
        .{ "pid 7:/a.b_c\n", "pid_7__a_b_c_" },
        .{ "h\u{e9}llo-\u{1f600}!", "h_llo-___" },
        .{ "\u{feff}x", "x" },
        .{ "a\xff\xe2\x82b\xf0\x9f\x98c\xc0\x80\xed\xa0\x80d", "a__b_c_____d" },
        .{ "", "" },
        .{ filler ++ "\u{1f600}tail", filler ++ "_" },
    };
    for (vectors) |vector| {
        const owner, const claim = vector;
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var time: Time = .{};
        const options: file_lease.Options = .{ .acquire_within_ms = 100, .clock = time.clock() };
        // A claim that someone else already holds keeps the generation in place.
        var buffer: [256]u8 = undefined;
        const claimed = try std.fmt.bufPrint(&buffer, "held.lock.reclaim-{s}", .{claim});
        try plant(tmp.dir, "held.lock", owner, 60_001);
        try plant(tmp.dir, claimed, "someone", 1 << 40);
        try expectError(error.LeaseTimeout, attempt(tmp.dir, "held.lock", options));
        try expectNames(tmp.dir, &.{ "held.lock", claimed });
        // Without it, the reclaim leaves neither a claim nor a tombstone.
        try plant(tmp.dir, "free.lock", owner, 60_001);
        try attempt(tmp.dir, "free.lock", options);
        try expectNames(tmp.dir, &.{ "held.lock", claimed });
    }
}

test "file lease reclaims a generation only past the pinned age" {
    for ([_]struct { i64, bool }{ .{ -5_000, false }, .{ 0, false }, .{ 60_000, false }, .{ 60_001, true } }) |vector| {
        const age, const reclaimed = vector;
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var time: Time = .{};
        const options: file_lease.Options = .{ .acquire_within_ms = 100, .clock = time.clock() };
        try plant(tmp.dir, "a.lock", "someone", age);
        const result = attempt(tmp.dir, "a.lock", options);
        if (reclaimed) {
            try result;
            try expectNames(tmp.dir, &.{});
        } else {
            try expectError(error.LeaseTimeout, result);
            try expectEqual(100, time.awake.load(.acquire));
            try expectNames(tmp.dir, &.{"a.lock"});
        }
    }
}

test "file lease ages a legacy directory lock and removes it whole" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var time: Time = .{};
    const options: file_lease.Options = .{ .acquire_within_ms = 100, .clock = time.clock() };
    try tmp.dir.createDirPath(io, "a.lock/nested");
    try tmp.dir.setTimestamps(io, "a.lock", .{ .modify_timestamp = .{ .new = .fromNanoseconds(epoch * std.time.ns_per_ms) } });
    try expectError(error.LeaseTimeout, attempt(tmp.dir, "a.lock", options));
    try expectNames(tmp.dir, &.{"a.lock"});
    time.wall.store(epoch + 60_001, .release);
    try plant(tmp.dir, "a.lock.reclaim-legacy-directory", "someone", 0);
    try expectError(error.LeaseTimeout, attempt(tmp.dir, "a.lock", options));
    try expectNames(tmp.dir, &.{ "a.lock", "a.lock.reclaim-legacy-directory" });

    try tmp.dir.createDirPath(io, "b.lock/nested");
    try tmp.dir.setTimestamps(io, "b.lock", .{ .modify_timestamp = .{ .new = .fromNanoseconds(epoch * std.time.ns_per_ms) } });
    try attempt(tmp.dir, "b.lock", options);
    try expectNames(tmp.dir, &.{ "a.lock", "a.lock.reclaim-legacy-directory" });
}

test "file lease refuses unusable options and names before touching the directory" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    for ([_]struct { u32, u32, bool }{
        .{ 10_000, 60_000, true },
        .{ 60_000, 60_000, false },
        .{ 60_001, 60_000, false },
        .{ 0, 60_000, false },
        .{ 1, 2, true },
        .{ 1, 0, false },
    }) |vector| {
        const heartbeat, const stale, const accepted = vector;
        const result = attempt(tmp.dir, "a.lock", .{ .heartbeat_every_ms = heartbeat, .stale_after_ms = stale });
        if (accepted) try result else try expectError(error.InvalidLeaseOptions, result);
    }
    for ([_][]const u8{ "", ".", "..", "../a", "a/b", "a\\b", "a\x00b" }) |name| {
        try expectError(error.InvalidLeaseOptions, attempt(tmp.dir, name, .{}));
    }
    try expectNames(tmp.dir, &.{});
}

test "file lease publishes a private owner token and one waiter follows its release" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var time: Time = .{};
    var holder: file_lease.Lease = undefined;
    try holder.acquire(io, tmp.dir, "a.lock", .{ .clock = time.clock() });
    var held = true;
    defer if (held) holder.release() catch {};
    var buffer: [64]u8 = undefined;
    const token = try read(tmp.dir, "a.lock", &buffer);
    var fields = std.mem.splitScalar(u8, token, '-');
    for (0..2) |_| {
        const drawn = try std.fmt.parseInt(u64, fields.next().?, 36);
        try expect(drawn < (1 << 53) - 1);
    }
    try expectEqualStrings("1700000000000", fields.next().?);
    try expectEqual(null, fields.next());
    if (@hasDecl(Io.File.Permissions, "toMode")) {
        const stat = try tmp.dir.statFile(io, "a.lock", .{});
        try expectEqual(0o600, stat.permissions.toMode() & 0o777);
    }

    var waiter_time: Time = .{ .yield_ms = 1 };
    var waiter = try io.concurrent(attempt, .{ tmp.dir, "a.lock", file_lease.Options{
        .acquire_within_ms = null,
        .clock = waiter_time.clock(),
    } });
    var joined = false;
    defer if (!joined) waiter.cancel(io) catch {};
    try waiter_time.waiting.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    try holder.check();
    try holder.release();
    held = false;
    joined = true;
    try waiter.await(io);
    try expectNames(tmp.dir, &.{});
}

test "file lease heartbeat refreshes its own lock and stops for a replacement" {
    const Work = struct {
        fn run(dir: Dir, time: *Time, started: *Io.Event, canceled: *bool) !void {
            var buffer: [64]u8 = undefined;
            const before = try read(dir, "a.lock", &buffer);
            try expect(before.len > 0);
            time.wall.store(epoch + 10_000, .release);
            try time.beat();
            try expectEqual(epoch + 10_000, (try file_lease.modifiedMs(io, dir, "a.lock")).?);
            try plant(dir, "a.lock", "successor", 0);
            started.set(io);
            time.beats.post(io);
            var never: Io.Event = .unset;
            never.wait(io) catch |err| {
                canceled.* = true;
                return err;
            };
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var time: Time = .{};
    var causes: Causes = .{};
    var started: Io.Event = .unset;
    var canceled = false;
    try expectError(error.LeaseLost, file_lease.withLease(io, tmp.dir, "a.lock", .{
        .clock = time.clock(),
        .observer = causes.observer(),
    }, Work.run, .{ tmp.dir, &time, &started, &canceled }));
    try expect(started.isSet() and canceled);
    try expectEqual(1, causes.lost);
    // The replacement keeps its owner and its own age, and the claim is gone.
    var buffer: [64]u8 = undefined;
    try expectEqualStrings("successor", try read(tmp.dir, "a.lock", &buffer));
    try expectEqual(epoch, (try file_lease.modifiedMs(io, tmp.dir, "a.lock")).?);
    try expectNames(tmp.dir, &.{"a.lock"});
}

test "file lease keeps the first failure of its work and always releases" {
    const Work = struct {
        fn fail() error{WorkFailed}!void {
            return error.WorkFailed;
        }

        fn park(started: *Io.Event) !void {
            started.set(io);
            var never: Io.Event = .unset;
            return never.wait(io);
        }

        fn outer(dir: Dir, started: *Io.Event) !void {
            return file_lease.withLease(io, dir, "b.lock", .{}, park, .{started});
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try expectError(error.WorkFailed, file_lease.withLease(io, tmp.dir, "a.lock", .{}, Work.fail, .{}));
    var started: Io.Event = .unset;
    var task = try io.concurrent(Work.outer, .{ tmp.dir, &started });
    try started.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    try expectNames(tmp.dir, &.{"b.lock"});
    try expectError(error.Canceled, task.cancel(io));
    try expectNames(tmp.dir, &.{});
}

test "file lease hands back a live lock that a reclaim displaced" {
    const Race = struct {
        dir: Dir,
        steps: usize = 0,

        /// Guarded steps: create, create the claim, rename. The stalled owner
        /// releases and a new one acquires just before the rename.
        fn check(context: ?*anyopaque, _: Io) anyerror!void {
            const race: *@This() = @ptrCast(@alignCast(context.?));
            race.steps += 1;
            if (race.steps == 3) try plant(race.dir, "a.lock", "live", 0);
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var time: Time = .{};
    var race: Race = .{ .dir = tmp.dir };
    try plant(tmp.dir, "a.lock", "crashed", 60_001);
    try expectError(error.LeaseTimeout, attempt(tmp.dir, "a.lock", .{
        .acquire_within_ms = 100,
        .clock = time.clock(),
        .guard = .{ .context = &race, .check = Race.check },
    }));
    var buffer: [64]u8 = undefined;
    try expectEqualStrings("live", try read(tmp.dir, "a.lock", &buffer));
    try expectNames(tmp.dir, &.{"a.lock"});
}

test "file lease reports each refusal and leaves a claimed release to its claimant" {
    const Refuse = struct {
        fn check(_: ?*anyopaque, _: Io) anyerror!void {
            return error.DirectoryReplaced;
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var causes: Causes = .{};
    try expectError(error.LeaseRefused, attempt(tmp.dir, "a.lock", .{
        .guard = .{ .context = null, .check = Refuse.check },
        .observer = causes.observer(),
    }));
    try expectEqual(error.DirectoryReplaced, causes.refused.?);
    try expectNames(tmp.dir, &.{});

    try tmp.dir.symLink(io, "elsewhere", "link.lock", .{});
    try expectError(error.LeaseRefused, attempt(tmp.dir, "link.lock", .{ .observer = causes.observer() }));
    try expectEqual(error.LeaseNotAFile, causes.refused.?);

    var time: Time = .{};
    var lease: file_lease.Lease = undefined;
    try lease.acquire(io, tmp.dir, "a.lock", .{ .clock = time.clock() });
    var buffer: [64]u8 = undefined;
    const token = try read(tmp.dir, "a.lock", &buffer);
    var name: [128]u8 = undefined;
    const claim = try std.fmt.bufPrint(&name, "a.lock.reclaim-{s}", .{token});
    try plant(tmp.dir, claim, "contender", 0);
    try lease.release();
    try expectNames(tmp.dir, &.{ "a.lock", claim, "link.lock" });

    // A successor's lock survives both the check and the release.
    try lease.acquire(io, tmp.dir, "b.lock", .{ .clock = time.clock(), .observer = causes.observer() });
    try plant(tmp.dir, "b.lock", "successor", 0);
    try expectError(error.LeaseLost, lease.check());
    try expectEqual(1, causes.lost);
    try lease.release();
    try expectNames(tmp.dir, &.{ "a.lock", claim, "b.lock", "link.lock" });
}
