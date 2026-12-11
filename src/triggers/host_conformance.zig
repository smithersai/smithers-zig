const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const common = @import("common.zig");
const host = @import("host.zig");
const host_sql = @import("host_store.zig");
const scheduler = @import("scheduler.zig");
const clock_fixture = @import("../testing/clock.zig");

const Allocator = std.mem.Allocator;
const Error = common.Error;

pub fn sqliteConformance(comptime Store: type, allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base: [std.fs.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPath(io, &base);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/scheduler.sqlite", .{base[0..size]}, 0);
    defer allocator.free(filename);
    var first = try sqlite.Connection.open(&library, io, filename, .{});
    defer first.close() catch |err| std.log.err("closing first scheduler host connection: {t}", .{err});
    var second = try sqlite.Connection.open(&library, io, filename, .{});
    defer second.close() catch |err| std.log.err("closing second scheduler host connection: {t}", .{err});
    var writer_a: db.DurableWriter = .{ .client = first.service(), .allocator = allocator, .io = io, .observer = db_observer };
    var writer_b: db.DurableWriter = .{ .client = second.service(), .allocator = allocator, .io = io, .observer = db_observer };
    var time = clock_fixture.TestClock.init(io, .{ .wall_ms = 1_000 });
    defer time.close();
    const clock: common.Clock = .{ .context = &time, .now = wall };
    const a: host_sql.SqlStore = .{ .writer = &writer_a, .clock = clock };
    const b: host_sql.SqlStore = .{ .writer = &writer_b, .clock = clock };
    try a.initialize();
    try b.initialize();

    try leases(io, &time, a.service(), b.service());
    try pollAndResume(Store, allocator, io, &time, &writer_a, clock, a.service(), b.service());
    try retryAndRenew(allocator, io, &time, clock, a.service(), b.service());
}

const db_observer: db.WriteObserver = .{ .context = null, .event = observe };

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn wall(context: ?*anyopaque, _: std.Io) i64 {
    const time: *clock_fixture.TestClock = @ptrCast(@alignCast(context orelse return -1));
    return time.read().wall_ms;
}

fn claim(rounds: host.RoundStore, io: std.Io, name: []const u8, at: i64, duration: u32) Error!host.Claim {
    return rounds.claim(rounds.context, io, name, at, duration);
}

fn leases(io: std.Io, time: *clock_fixture.TestClock, a: host.RoundStore, b: host.RoundStore) !void {
    var race = try io.concurrent(claim, .{ a, io, "joined", 1_000, 30 });
    defer if (race.any_future != null) {
        if (race.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.err("canceling scheduler claim fixture: {t}", .{err});
        }
    };
    const right = try claim(b, io, "joined", 1_000, 30);
    const left = try race.await(io);
    try std.testing.expect(std.meta.activeTag(left) != std.meta.activeTag(right));
    const owned = if (left == .owned) left.owned else right.owned;
    const waiting = if (left == .owned) right.wait_until_ms else left.wait_until_ms;
    try std.testing.expectEqual(@as(u64, 1), owned.generation);
    try std.testing.expectEqual(@as(i64, 1_030), waiting);
    _ = try time.advanceToward(10);
    try std.testing.expectEqual(@as(i64, 1_040), try a.renew(a.context, io, "joined", owned.generation, 1_010, 30));
    try std.testing.expectEqual(@as(i64, 1_040), (try claim(b, io, "joined", 1_000, 30)).wait_until_ms);
    _ = try time.advanceToward(40);
    // Exchange may wait behind other database activity. A stale caller's old
    // timestamp cannot renew or settle a lease whose clock already expired.
    try std.testing.expectError(error.StaleOwner, a.renew(a.context, io, "joined", owned.generation, 1_015, 30));
    const next = (try claim(b, io, "joined", 1_040, 30)).owned;
    try std.testing.expectEqual(@as(u64, 2), next.generation);
    try std.testing.expectError(error.StaleOwner, a.settle(a.context, io, "joined", owned.generation, 1_015, .{
        .wake_at_ms = 1_100,
        .watermark = 1_015,
    }));
    try b.settle(b.context, io, "joined", next.generation, 1_041, .{ .wake_at_ms = 1_100, .watermark = 1_040, .failures = 2 });
    try std.testing.expectEqual(@as(i64, 1_100), (try claim(a, io, "joined", 1_099, 30)).wait_until_ms);
    const resumed = (try claim(a, io, "joined", 1_100, 30)).owned;
    try std.testing.expectEqual(@as(?i64, 1_040), resumed.watermark);
    try std.testing.expectEqual(@as(u5, 2), resumed.failures);
    try std.testing.expectError(error.StaleOwner, a.settle(a.context, io, "joined", resumed.generation, 1_100, .{
        .wake_at_ms = 1_150,
        .watermark = 1_039,
    }));
}

const ScriptWake = struct {
    time: *clock_fixture.TestClock,
    advances: usize,
    idle_waits: [8]u32 = @splat(0),
    used: usize = 0,
    early_once: bool = false,
    never: std.Io.Event = .unset,

    fn service(script: *ScriptWake) host.Wake {
        return .{ .context = script, .wait = wait };
    }

    fn wait(context: ?*anyopaque, io: std.Io, request: host.Wake.Request) Error!void {
        const script: *ScriptWake = @ptrCast(@alignCast(context orelse return error.Store));
        if (request.kind == .renew) return script.never.wait(io);
        if (request.kind != .idle or request.max_wait_ms > host.max_wait_slice_ms or script.used == script.idle_waits.len)
            return error.InvalidOptions;
        script.idle_waits[script.used] = request.max_wait_ms;
        script.used += 1;
        if (script.early_once) {
            script.early_once = false;
            return;
        }
        if (script.advances == 0) return error.Canceled;
        script.advances -= 1;
        const at = script.time.read().monotonic_ms;
        _ = script.time.advanceToward(at + request.max_wait_ms) catch return error.Store;
    }
};

const Runner = struct {
    time: *clock_fixture.TestClock,
    count: std.atomic.Value(u32) = .init(0),
    canceled: std.atomic.Value(bool) = .init(false),
    completed: std.atomic.Value(bool) = .init(false),

    fn service(runner: *Runner) scheduler.Runner {
        return .{ .context = runner, .start = start, .inspect = inspect, .cancel = cancel };
    }

    fn start(context: ?*anyopaque, allocator: Allocator, _: std.Io, input: scheduler.StartInput) Error![]const u8 {
        const runner: *Runner = @ptrCast(@alignCast(context orelse return error.Runner));
        if (!std.mem.eql(u8, input.idempotency_key, "sample:1970-01-01T00:01:00.000Z")) return error.Runner;
        _ = runner.count.fetchAdd(1, .monotonic);
        const at = runner.time.read().monotonic_ms;
        _ = runner.time.advanceToward(at + 400) catch return error.Runner;
        return allocator.dupe(u8, "synthetic-run");
    }

    fn inspect(context: ?*anyopaque, _: std.Io, _: []const u8) Error!scheduler.RunState {
        const runner: *Runner = @ptrCast(@alignCast(context orelse return error.Runner));
        return if (runner.completed.load(.acquire)) .completed else .active;
    }

    fn cancel(context: ?*anyopaque, _: std.Io, _: []const u8) Error!void {
        const runner: *Runner = @ptrCast(@alignCast(context orelse return error.Runner));
        runner.canceled.store(true, .release);
    }
};

const CheckpointFailure = struct {
    base: host.RoundStore,

    fn service(wrapper: *CheckpointFailure) host.RoundStore {
        return .{ .context = wrapper, .claim = acquire, .renew = renew, .settle = settle };
    }

    fn acquire(context: ?*anyopaque, io: std.Io, name: []const u8, at: i64, duration: u32) Error!host.Claim {
        const wrapper: *CheckpointFailure = @ptrCast(@alignCast(context orelse return error.Store));
        return claim(wrapper.base, io, name, at, duration);
    }

    fn renew(context: ?*anyopaque, io: std.Io, name: []const u8, generation: u64, at: i64, duration: u32) Error!i64 {
        const wrapper: *CheckpointFailure = @ptrCast(@alignCast(context orelse return error.Store));
        return wrapper.base.renew(wrapper.base.context, io, name, generation, at, duration);
    }

    fn settle(context: ?*anyopaque, io: std.Io, name: []const u8, generation: u64, at: i64, checkpoint: host.Checkpoint) Error!void {
        const wrapper: *CheckpointFailure = @ptrCast(@alignCast(context orelse return error.Store));
        if (checkpoint.watermark == 60_000) return error.Store;
        return wrapper.base.settle(wrapper.base.context, io, name, generation, at, checkpoint);
    }
};

fn pollAndResume(
    comptime Store: type,
    allocator: Allocator,
    io: std.Io,
    time: *clock_fixture.TestClock,
    writer: *db.DurableWriter,
    clock: common.Clock,
    rounds_a: host.RoundStore,
    rounds_b: host.RoundStore,
) !void {
    const Type = scheduler.Service(Store);
    try time.setWall(57_000);
    const triggers: Store = .{ .writer = writer, .clock = clock };
    try triggers.initialize();
    const json =
        \\{"id":"sample","flowId":"fixture","input":null,"cron":"* * * * *",
        \\ "overlap":"skip","catchUp":"one","maxCatchUp":1,"enabled":true}
    ;
    var declaration = try std.json.parseFromSlice(std.json.Value, allocator, json, .{});
    defer declaration.deinit();
    _ = (try triggers.register(allocator, declaration.value)).admitted;
    var runner: Runner = .{ .time = time };
    const core: Type = .{ .store = triggers, .clock = clock, .runner = runner.service(), .observer = .discard };
    var wake: ScriptWake = .{ .time = time, .advances = 1, .early_once = true };
    var refusing: CheckpointFailure = .{ .base = rounds_a };
    const first: host.Host(Type) = .{ .scheduler = core, .rounds = refusing.service(), .wake = wake.service() };
    const options: host.Options = .{ .tick = .{ .host = "poll-host", .concurrency = 1 }, .poll_interval_ms = 3_000, .lease_ms = 1_500 };
    try std.testing.expectError(error.Store, first.run(allocator, io, options));
    try std.testing.expectEqualSlices(u32, &.{ 3_000, 3_000 }, wake.idle_waits[0..wake.used]);
    try std.testing.expectEqual(@as(u32, 1), runner.count.load(.acquire));
    try std.testing.expectEqual(@as(i64, 60_400), time.read().wall_ms);
    try std.testing.expectEqual(@as(i64, 61_500), (try claim(rounds_b, io, "poll-host", 60_400, 1_500)).wait_until_ms);

    runner.completed.store(true, .release);
    wake = .{ .time = time, .advances = 1 };
    const resumed: host.Host(Type) = .{ .scheduler = core, .rounds = rounds_b, .wake = wake.service() };
    try std.testing.expectError(error.Canceled, resumed.run(allocator, io, options));
    try std.testing.expectEqualSlices(u32, &.{ 1_100, 3_000 }, wake.idle_waits[0..wake.used]);
    try std.testing.expectEqual(@as(u32, 1), runner.count.load(.acquire));
    try std.testing.expect(!runner.canceled.load(.acquire));
    var fired = try triggers.history(allocator, .{ .trigger_id = "sample" });
    defer fired.deinit();
    try std.testing.expectEqual(@as(usize, 1), fired.items.len);
    try std.testing.expectEqual(.completed, fired.items[0].outcome.?);
    try std.testing.expectEqualStrings("synthetic-run", fired.items[0].run_id.?);
}

const FakeTick = struct {
    clock: common.Clock,
    count: *std.atomic.Value(u32),
    gate: ?*std.Io.Event = null,

    pub fn tick(fake: FakeTick, _: Allocator, io: std.Io, options: scheduler.Options) Error!scheduler.Ticked {
        const index = fake.count.fetchAdd(1, .monotonic);
        if (fake.gate) |event| {
            try event.wait(io);
            return error.Runner;
        }
        const at = fake.clock.now(fake.clock.context, io);
        if (options.stale_after_ms != scheduler.default_stale_after_ms + 10) return error.InvalidOptions;
        if (index == 0) {
            const time: *clock_fixture.TestClock = @ptrCast(@alignCast(fake.clock.context orelse return error.Store));
            const elapsed = time.read().monotonic_ms;
            _ = time.advanceToward(elapsed + 4) catch return error.Store;
            return .{ .at = at, .watermark = at };
        }
        return error.RunnerUnavailable;
    }
};

const HostObserver = struct {
    tick_failures: usize = 0,

    fn report(context: ?*anyopaque, event: host.Observer.Failure) void {
        const self: *HostObserver = @ptrCast(@alignCast(context orelse return));
        if (event.stage == .tick and event.cause == error.RunnerUnavailable) self.tick_failures += 1;
    }
};

fn retryAndRenew(
    allocator: Allocator,
    io: std.Io,
    time: *clock_fixture.TestClock,
    clock: common.Clock,
    a: host.RoundStore,
    b: host.RoundStore,
) !void {
    try time.setWall(70_000);
    var count: std.atomic.Value(u32) = .init(0);
    var wake: ScriptWake = .{ .time = time, .advances = 3 };
    var observer: HostObserver = .{};
    const failing: host.Host(FakeTick) = .{
        .scheduler = .{ .clock = clock, .count = &count },
        .rounds = a,
        .wake = wake.service(),
        .observer = .{ .context = &observer, .failure = HostObserver.report },
    };
    try std.testing.expectError(error.Canceled, failing.run(allocator, io, .{
        .tick = .{ .host = "failing" },
        .poll_interval_ms = 10,
        .failure_backoff_max_ms = 25,
    }));
    try std.testing.expectEqualSlices(u32, &.{ 10, 10, 20, 25 }, wake.idle_waits[0..wake.used]);
    try std.testing.expectEqual(@as(usize, 3), observer.tick_failures);
    const due = time.read().wall_ms + 25;
    const retry = (try claim(b, io, "failing", due, 1_000)).owned;
    try std.testing.expectEqual(@as(?i64, 70_000), retry.watermark);
    try std.testing.expectEqual(@as(u5, 3), retry.failures);

    try time.setWall(90_000);
    var gate: std.Io.Event = .unset;
    const sleeper: host.Wake = .{ .context = time, .wait = Sleep.wait };
    const held: host.Host(FakeTick) = .{
        .scheduler = .{ .clock = clock, .count = &count, .gate = &gate },
        .rounds = a,
        .wake = sleeper,
    };
    const options: host.Options = .{ .tick = .{ .host = "renewing" }, .lease_ms = 30, .poll_interval_ms = 10 };
    var running = try io.concurrent(@TypeOf(held).run, .{ held, allocator, io, options });
    defer if (running.any_future != null) {
        running.cancel(io) catch |err| if (err != error.Canceled) {
            std.log.err("canceling scheduler host fixture: {t}", .{err});
        };
    };
    try time.waitForSleeps(1);
    const now_at = time.read().monotonic_ms;
    _ = try time.advanceToward(now_at + 10);
    // The next renewal timer is registered after the write commits.
    try time.waitForSleeps(1);
    try std.testing.expectEqual(@as(i64, 90_040), (try claim(b, io, "renewing", 90_031, 30)).wait_until_ms);
    try std.testing.expectError(error.Canceled, running.cancel(io));
    try std.testing.expectEqual(@as(usize, 0), time.pendingSleeps());
    try std.testing.expectEqual(@as(i64, 90_040), (try claim(b, io, "renewing", 90_039, 30)).wait_until_ms);
    const vacant = (try claim(b, io, "renewing", 90_040, 30)).owned;
    try std.testing.expectEqual(@as(u64, 2), vacant.generation);
    try std.testing.expect(vacant.watermark == null);
}

const Sleep = struct {
    fn wait(context: ?*anyopaque, _: std.Io, request: host.Wake.Request) Error!void {
        const time: *clock_fixture.TestClock = @ptrCast(@alignCast(context orelse return error.Store));
        return time.sleep(request.max_wait_ms);
    }
};
