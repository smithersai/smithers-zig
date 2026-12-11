//! Exercises the one-shot scheduler over a real fire ledger and a synthetic runner.
const std = @import("std");
const common = @import("common.zig");
const scheduler = @import("scheduler.zig");

pub fn sqliteConformance(
    comptime Store: type,
    comptime db: type,
    comptime sqlite: type,
    allocator: std.mem.Allocator,
    io: std.Io,
    library_path: []const u8,
) !void {
    const Fixture = struct {
        at: i64 = 1,
        starts: usize = 0,
        cancels: usize = 0,
        state: scheduler.RunState = .active,
        mode: enum { start, timeout, unavailable, refused } = .timeout,
        fail_cancel: bool = false,
        keys: [8][96]u8 = undefined,
        lengths: [8]usize = @splat(0),
        malformed: usize = 0,

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return self.at;
        }

        fn start(context: ?*anyopaque, scratch: std.mem.Allocator, runtime: std.Io, request: scheduler.StartInput) common.Error![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, request.flow_id, "fixture") or request.input != .object or
                request.input.object.get("value") == null)
                return error.Runner;
            const index = self.starts;
            if (index >= self.keys.len or request.idempotency_key.len > self.keys[index].len) return error.Runner;
            self.starts += 1;
            @memcpy(self.keys[index][0..request.idempotency_key.len], request.idempotency_key);
            self.lengths[index] = request.idempotency_key.len;
            switch (self.mode) {
                .timeout => try runtime.sleep(.fromMilliseconds(2000), .awake),
                .unavailable => return error.RunnerUnavailable,
                .refused => return error.Runner,
                .start => {},
            }
            return std.fmt.allocPrint(scratch, "run-{d}", .{self.starts});
        }

        fn inspect(context: ?*anyopaque, _: std.Io, _: []const u8) common.Error!scheduler.RunState {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            return self.state;
        }

        fn cancel(context: ?*anyopaque, _: std.Io, _: []const u8) common.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.cancels += 1;
            if (self.fail_cancel) return error.RunnerUnavailable;
        }

        fn observe(context: ?*anyopaque, event: scheduler.Observer.Event) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (event.stage == .declaration and std.mem.eql(u8, event.trigger_id orelse "", "broken")) self.malformed += 1;
        }

        fn databaseObserve(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

        fn corrupt(_: ?*anyopaque, transaction: *db.Transaction) db.DatabaseError!void {
            const changed = try transaction.execute("UPDATE flows_triggers SET input_json = X'FF' WHERE trigger_id = 'broken'", &.{}, null);
            if (changed != 1) return error.Schema;
        }

        fn key(self: *const @This(), index: usize) []const u8 {
            return self.keys[index][0..self.lengths[index]];
        }
    };

    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch @panic("could not close trigger scheduler fixture");
    var writer: db.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Fixture.databaseObserve },
    };
    var fixture: Fixture = .{};
    const clock: common.Clock = .{ .context = &fixture, .now = Fixture.now };
    const port: Store = .{ .writer = &writer, .clock = clock };
    const service: scheduler.Service(Store) = .{
        .store = port,
        .clock = clock,
        .runner = .{ .context = &fixture, .start = Fixture.start, .inspect = Fixture.inspect, .cancel = Fixture.cancel },
        .observer = .{ .context = &fixture, .failure = Fixture.observe },
    };
    try port.initialize();
    const json =
        \\{"id":"primary","flowId":"fixture","input":{"value":1},"cron":"* * * * *",
        \\ "overlap":"buffer-one","catchUp":"one","maxCatchUp":1,"enabled":true}
    ;
    var declaration = try std.json.parseFromSlice(std.json.Value, allocator, json, .{});
    defer declaration.deinit();
    _ = (try port.register(allocator, declaration.value)).admitted;
    declaration.value.object.getPtr("id").?.* = .{ .string = "broken" };
    _ = (try port.register(allocator, declaration.value)).admitted;
    try writer.write(.{ .context = null, .run = Fixture.corrupt });
    declaration.value.object.getPtr("id").?.* = .{ .string = "primary" };
    var options: scheduler.Options = .{ .host = "synthetic-host", .concurrency = 1, .since = 1, .start_timeout_ms = 50 };

    fixture.at = 61_000;
    const timed_out = try service.tick(allocator, io, options);
    try std.testing.expectEqual(@as(?i64, 61_000), timed_out.watermark);
    try std.testing.expectEqual(@as(usize, 1), fixture.starts);
    try std.testing.expectEqual(@as(usize, 1), fixture.malformed);
    var held = (try port.get(allocator, "primary")).?;
    defer held.deinit();
    try std.testing.expectEqual(@as(?i64, 60_000), held.pending_at);
    try std.testing.expectEqual(@as(?[]const u8, null), held.active_run_id);
    try std.testing.expectEqualStrings("primary:1970-01-01T00:01:00.000Z", fixture.key(0));

    fixture.at = 62_000;
    fixture.mode = .start;
    options.since = timed_out.watermark;
    options.start_timeout_ms = 2_000;
    const retried = try service.tick(allocator, io, options);
    try std.testing.expectEqualStrings(fixture.key(0), fixture.key(1));
    try std.testing.expectEqual(@as(?i64, 62_000), retried.watermark);

    fixture.at = 120_001;
    options.since = retried.watermark;
    const buffered = try service.tick(allocator, io, options);
    try std.testing.expectEqual(@as(usize, 2), fixture.starts);
    try std.testing.expectEqual(@as(u64, 0), try port.pruneFires(200_000));

    fixture.at = 121_000;
    fixture.state = .completed;
    options.since = buffered.watermark;
    const resumed = try service.tick(allocator, io, options);
    try std.testing.expectEqual(@as(usize, 3), fixture.starts);
    try std.testing.expectEqualStrings("primary:1970-01-01T00:02:00.000Z", fixture.key(2));

    declaration.value.object.getPtr("enabled").?.* = .{ .bool = false };
    _ = (try port.register(allocator, declaration.value)).admitted;
    fixture.at = 181_000;
    fixture.state = .failed;
    options.since = resumed.watermark;
    const disabled = try service.tick(allocator, io, options);
    try std.testing.expectEqual(@as(?i64, 181_000), disabled.watermark);
    try std.testing.expectEqual(@as(usize, 3), fixture.starts);
    try std.testing.expectEqual(@as(?[]u8, null), try port.inspectActive(allocator, "primary"));

    try std.testing.expectError(error.InvalidOptions, port.history(allocator, .{ .limit = 0 }));
    var newest = try port.history(allocator, .{ .trigger_id = "primary", .limit = 1 });
    defer newest.deinit();
    try std.testing.expectEqual(@as(usize, 1), newest.items.len);
    try std.testing.expectEqual(@as(i64, 120_000), newest.items[0].fire.occurrence);
    try std.testing.expectEqual(.failed, newest.items[0].outcome.?);
    try std.testing.expectEqualStrings("run-3", newest.items[0].run_id.?);
    var older = try port.history(allocator, .{ .trigger_id = "primary", .cursor = newest.next_cursor.? });
    defer older.deinit();
    try std.testing.expectEqual(@as(usize, 1), older.items.len);
    try std.testing.expectEqual(.completed, older.items[0].outcome.?);
    var beat = (try port.lastHeartbeat(allocator)).?;
    defer beat.deinit();
    try std.testing.expectEqualStrings("synthetic-host", beat.host);
    try std.testing.expectEqual(@as(i64, 181_000), beat.ticked_at);
    try std.testing.expectEqual(@as(u64, 2), try port.pruneFires(200_000));

    fixture.at = 200_000;
    fixture.state = .active;
    declaration.value.object.getPtr("id").?.* = .{ .string = "replacement" };
    declaration.value.object.getPtr("overlap").?.* = .{ .string = "supersede" };
    declaration.value.object.getPtr("enabled").?.* = .{ .bool = true };
    _ = (try port.register(allocator, declaration.value)).admitted;

    fixture.at = 240_000;
    options.since = disabled.watermark;
    const predecessor = try service.tick(allocator, io, options);
    try std.testing.expectEqual(@as(usize, 4), fixture.starts);

    fixture.at = 300_000;
    fixture.fail_cancel = true;
    options.since = predecessor.watermark;
    const canceled = try service.tick(allocator, io, options);
    try std.testing.expectEqual(predecessor.watermark, canceled.watermark);
    try std.testing.expectEqual(@as(usize, 4), fixture.starts);
    try std.testing.expectEqual(@as(usize, 1), fixture.cancels);
    var waiting = (try port.get(allocator, "replacement")).?;
    defer waiting.deinit();
    try std.testing.expectEqual(@as(?i64, 300_000), waiting.pending_at);
    try std.testing.expectEqualStrings("run-4", waiting.active_run_id.?);
    try std.testing.expectError(error.StaleOwner, port.restorePending(.{
        .trigger_id = "replacement",
        .occurrence = 300_000,
        .reservation_id = "trigger-reservation:replacement:stale:300000",
    }));

    fixture.at = 300_001;
    fixture.fail_cancel = false;
    options.since = canceled.watermark;
    const replaced = try service.tick(allocator, io, options);
    try std.testing.expectEqual(@as(?i64, 300_001), replaced.watermark);
    try std.testing.expectEqual(@as(usize, 5), fixture.starts);
    try std.testing.expectEqual(@as(usize, 2), fixture.cancels);
    var replacements = try port.history(allocator, .{ .trigger_id = "replacement" });
    defer replacements.deinit();
    try std.testing.expectEqual(@as(usize, 2), replacements.items.len);
    try std.testing.expectEqual(.launched, replacements.items[0].outcome.?);
    try std.testing.expectEqual(.superseded, replacements.items[1].outcome.?);
    try std.testing.expectEqualStrings("run-4", replacements.items[1].run_id.?);

    fixture.at = 320_000;
    declaration.value.object.getPtr("enabled").?.* = .{ .bool = false };
    _ = (try port.register(allocator, declaration.value)).admitted;
    declaration.value.object.getPtr("id").?.* = .{ .string = "refusal" };
    declaration.value.object.getPtr("enabled").?.* = .{ .bool = true };
    _ = (try port.register(allocator, declaration.value)).admitted;
    fixture.at = 360_000;
    fixture.mode = .refused;
    options.since = replaced.watermark;
    const refused = try service.tick(allocator, io, options);
    try std.testing.expectEqual(@as(?i64, 360_000), refused.watermark);
    var refusal = try port.history(allocator, .{ .trigger_id = "refusal", .outcome = .failed });
    defer refusal.deinit();
    try std.testing.expectEqual(@as(usize, 1), refusal.items.len);
    try std.testing.expectEqualStrings("Runner", refusal.items[0].detail.?);
    try std.testing.expectEqual(@as(?[]const u8, null), refusal.items[0].run_id);

    fixture.at = 390_000;
    declaration.value.object.getPtr("enabled").?.* = .{ .bool = false };
    _ = (try port.register(allocator, declaration.value)).admitted;
    declaration.value.object.getPtr("enabled").?.* = .{ .bool = true };
    declaration.value.object.getPtr("id").?.* = .{ .string = "alpha" };
    _ = (try port.register(allocator, declaration.value)).admitted;
    declaration.value.object.getPtr("id").?.* = .{ .string = "beta" };
    _ = (try port.register(allocator, declaration.value)).admitted;
    const Concurrent = struct {
        started: std.atomic.Value(usize) = .init(0),
        startup_refusals: std.atomic.Value(usize) = .init(0),
        both: std.Io.Event = .unset,

        fn start(context: ?*anyopaque, scratch: std.mem.Allocator, runtime: std.Io, request: scheduler.StartInput) common.Error![]const u8 {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.started.fetchAdd(1, .acq_rel) == 1) self.both.set(runtime);
            try self.both.wait(runtime);
            return scratch.dupe(u8, request.idempotency_key);
        }

        fn inspect(_: ?*anyopaque, _: std.Io, _: []const u8) common.Error!scheduler.RunState {
            return .active;
        }

        fn cancel(_: ?*anyopaque, _: std.Io, _: []const u8) common.Error!void {
            return error.Runner;
        }

        fn observe(context: ?*anyopaque, event: scheduler.Observer.Event) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (event.stage == .worker_start and event.err == error.RunnerUnavailable) {
                _ = self.startup_refusals.fetchAdd(1, .release);
                return;
            }
            if (event.stage != .declaration) {
                std.log.warn("parallel fixture: {s} at {d}, stage {t}, error {t}", .{
                    event.trigger_id orelse "scheduler", event.occurrence orelse 0, event.stage, event.err,
                });
            }
        }
    };
    var concurrent: Concurrent = .{};
    var parallel = service;
    parallel.runner = .{ .context = &concurrent, .start = Concurrent.start, .inspect = Concurrent.inspect, .cancel = Concurrent.cancel };
    parallel.observer = .{ .context = &concurrent, .failure = Concurrent.observe };
    fixture.at = 420_000;
    options.concurrency = 2;
    options.since = refused.watermark;
    {
        var limited = std.Io.Threaded.init(allocator, .{ .async_limit = .nothing, .concurrent_limit = .limited(1) });
        defer limited.deinit();
        writer.io = limited.io();
        defer writer.io = io;
        var larger = options;
        larger.concurrency = 3;
        try std.testing.expectError(error.RunnerUnavailable, parallel.tick(allocator, limited.io(), larger));
    }
    try std.testing.expectEqual(@as(usize, 1), concurrent.startup_refusals.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), concurrent.started.load(.acquire));
    for ([_][]const u8{ "alpha", "beta" }) |id| {
        var empty = try port.history(allocator, .{ .trigger_id = id, .limit = 1 });
        defer empty.deinit();
        try std.testing.expectEqual(@as(usize, 0), empty.items.len);
    }
    // Force the same eager-async behavior as the one-CPU reproducer, on any host.
    const simultaneous = blk: {
        var eager = std.Io.Threaded.init(allocator, .{ .async_limit = .nothing });
        defer eager.deinit();
        writer.io = eager.io();
        defer writer.io = io;
        break :blk try parallel.tick(allocator, eager.io(), options);
    };
    try std.testing.expectEqual(@as(?i64, 420_000), simultaneous.watermark);
    try std.testing.expectEqual(@as(usize, 2), concurrent.started.load(.acquire));
    for ([_][]const u8{ "alpha", "beta" }) |id| {
        var history = try port.history(allocator, .{ .trigger_id = id, .limit = 1 });
        defer history.deinit();
        try std.testing.expectEqual(@as(usize, 1), history.items.len);
        try std.testing.expectEqual(@as(i64, 420_000), history.items[0].fire.occurrence);
        try std.testing.expectEqual(@as(?@import("claim.zig").Outcome, .launched), history.items[0].outcome);
    }
    var first = try port.history(allocator, .{ .outcome = .launched, .limit = 1 });
    defer first.deinit();
    try std.testing.expectEqualStrings("beta", first.items[0].fire.trigger_id);
    var second = try port.history(allocator, .{ .outcome = .launched, .limit = 1, .cursor = first.next_cursor.? });
    defer second.deinit();
    try std.testing.expectEqualStrings("alpha", second.items[0].fire.trigger_id);
}
