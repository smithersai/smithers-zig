const std = @import("std");
const wake = @import("wake_bus.zig");
const delivery = @import("wake_delivery.zig");
const polling = @import("wake_poll.zig");

const Io = std.Io;
const testing = std.testing;

test "WakeBus fans out by execution, drops prior edges, and releases canceled waiters" {
    const io = testing.io;
    var bus: wake.Bus = .{};
    defer bus.close(io);
    const service = bus.service();
    service.wake(io, "A");
    var first = try io.concurrent(await, .{ service, io, "A" });
    defer _ = first.cancel(io) catch |err| checkCleanup(err);
    var second = try io.concurrent(await, .{ service, io, "A" });
    defer _ = second.cancel(io) catch |err| checkCleanup(err);
    var other = try io.concurrent(await, .{ service, io, "B" });
    defer _ = other.cancel(io) catch |err| checkCleanup(err);
    try until(service, io, "A", 2);
    try until(service, io, "B", 1);
    service.wake(io, "A");
    try testing.expectEqual(.wake, try first.await(io));
    try testing.expectEqual(.wake, try second.await(io));
    try testing.expectEqual(@as(usize, 0), service.waiters(io, "A"));
    try testing.expectEqual(@as(usize, 1), service.waiters(io, "B"));
    try testing.expectError(error.Canceled, other.cancel(io));
    try testing.expectEqual(@as(usize, 0), service.waiters(io, "B"));
}

test "WakeBus releases timed waits, bounds live registrations, and closes safely" {
    const io = testing.io;
    var bus: wake.Bus = .{ .capacity = 1 };
    defer bus.close(io);
    const service = bus.service();
    const expired: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(1) } };
    try testing.expectEqual(.poll, try service.awaitWake(io, "A", expired));
    try testing.expectEqual(@as(usize, 0), service.waiters(io, "A"));
    try testing.expectEqual(@as(usize, 0), bus.registered);

    var held = try io.concurrent(await, .{ service, io, "A" });
    defer _ = held.cancel(io) catch |err| checkCleanup(err);
    try until(service, io, "A", 1);
    try testing.expectError(error.SubscriptionLimit, service.awaitWake(io, "B", expired));
    bus.close(io);
    try testing.expectEqual(.closed, try held.await(io));
    try testing.expectError(error.WakeBusClosed, service.awaitWake(io, "B", expired));
    try testing.expectEqual(@as(usize, 0), bus.registered);

    wake.Service.noop.wake(io, "A");
    try testing.expectEqual(.poll, try wake.Service.noop.awaitWake(io, "A", expired));
    try testing.expectEqual(@as(usize, 0), wake.Service.noop.waiters(io, "A"));
}

test "committed wake requests the parked engine host before the coordinator and bus" {
    const Fixture = struct {
        const Stage = enum { host, coordinator, active, bus };
        records: [10]Stage = undefined,
        len: usize = 0,

        fn remember(self: *@This(), value: Stage) void {
            self.records[self.len] = value;
            self.len += 1;
        }

        fn requestHost(ctx: ?*anyopaque, _: Io, run: []const u8, reason: delivery.EngineReason) delivery.Error!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!std.mem.eql(u8, run, "run") or reason != .clock) return error.WakeDeliveryFailed;
            self.remember(.host);
        }

        fn requestCoordinator(ctx: ?*anyopaque, _: Io, _: []const u8, mode: delivery.Coordinator.Mode) delivery.Error!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.remember(if (mode == .local) .coordinator else .active);
        }

        fn notify(ctx: ?*anyopaque, _: Io, _: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.remember(.bus);
        }
    };
    var fixture: Fixture = .{};
    var service = wake.Service.noop;
    service.context = &fixture;
    service.notify = Fixture.notify;
    var publisher: delivery.Publisher = .{
        .bus = service,
        .host = .{ .context = &fixture, .request = Fixture.requestHost },
        .coordinator = .{ .context = &fixture, .request = Fixture.requestCoordinator },
    };
    try publisher.committed(testing.io, "run", .{ .engine = .clock }, true);
    publisher.hosted = true;
    try publisher.committed(testing.io, "run", .operator, true);
    try publisher.committed(testing.io, "run", .{ .engine = .deferred }, false);
    try testing.expectEqual(@as(usize, 7), fixture.len);
    try testing.expectEqualSlices(Fixture.Stage, &.{ .host, .coordinator, .bus, .active, .bus, .active, .bus }, fixture.records[0..7]);
}

test "suspended poll spends attempts on timeout alone and preserves elapsed expiration" {
    const Fixture = struct {
        now_ms: i64 = 1_000,
        signaled: bool = true,
        requested: usize = 0,

        fn now(ctx: ?*anyopaque, _: Io) @import("../effect_clock.zig").Clock.Error!i64 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            return self.now_ms;
        }

        fn wait(ctx: ?*anyopaque, _: Io, _: []const u8, _: Io.Timeout) wake.Error!wake.Delivery {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            return if (self.signaled) .wake else .poll;
        }

        fn poll(ctx: ?*anyopaque, _: Io, execution: []const u8) polling.Error!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!std.mem.eql(u8, execution, "run")) return error.WakeDeliveryFailed;
            self.requested += 1;
        }
    };
    var fixture: Fixture = .{};
    var service = wake.Service.noop;
    service.context = &fixture;
    service.subscribe = Fixture.wait;
    var random: std.Random.DefaultPrng = .init(701);
    var poller = try polling.Poller.begin(testing.io, .{ .context = &fixture, .now_ms = Fixture.now }, .{
        .initial_ms = 10,
        .factor = 2,
        .max_ms = 100,
        .max_attempts = 3,
        .expiration_ms = 90,
    }, random.random(), service);
    const host: polling.Resume = .{ .context = &fixture, .poll = Fixture.poll };

    fixture.now_ms = 990;
    try testing.expect((try poller.turn(testing.io, "run", host)) == .woken);
    try testing.expectEqual(@as(u64, 1), poller.attempt);
    try testing.expectEqual(@as(usize, 0), fixture.requested);
    fixture.signaled = false;
    try testing.expect((try poller.turn(testing.io, "run", host)) == .polled);
    try testing.expectEqual(@as(u64, 2), poller.attempt);
    try testing.expectEqual(@as(usize, 1), fixture.requested);
    fixture.now_ms = 1_090;
    const expired = try poller.turn(testing.io, "run", host);
    try testing.expectEqual(.expired, expired.gave_up.reason);
    try testing.expectEqual(@as(f64, 90), expired.gave_up.elapsed_ms);
    fixture.now_ms = 1_010;
    try testing.expect((try poller.turn(testing.io, "run", host)) == .polled);
    const exhausted = try poller.turn(testing.io, "run", host);
    try testing.expectEqual(.exhausted, exhausted.gave_up.reason);
    try testing.expectEqual(@as(usize, 2), fixture.requested);
}

fn await(service: wake.Service, io: Io, execution: []const u8) wake.Error!wake.Delivery {
    return service.awaitWake(io, execution, .none);
}

fn until(service: wake.Service, io: Io, execution: []const u8, count: usize) !void {
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (service.waiters(io, execution) != count) {
        if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.TestUnexpectedResult;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
}

fn checkCleanup(err: wake.Error) wake.Delivery {
    if (err != error.Canceled) std.log.err("wake fixture cleanup: {t}", .{err});
    return .closed;
}
