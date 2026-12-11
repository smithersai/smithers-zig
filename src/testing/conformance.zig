//! Local conformance fixtures for native test services. No provider or wall-time I/O.
const std = @import("std");
const clock_fixture = @import("clock.zig");
const scripted_model = @import("scripted_model.zig");
const turn_gate = @import("turn_gate.zig");
const model = @import("../model/route.zig");
const failure = @import("../model/failure.zig");
const retry = @import("../model/retry.zig");

test "the test clock steps to the earliest deadline before an outstanding target" {
    const Waiting = struct {
        fn sleep(adapters: retry.Clock, io: std.Io, delay: u32) std.Io.Cancelable!void {
            return adapters.sleep(adapters.context, io, delay);
        }
    };
    const io = std.testing.io;
    var clock: clock_fixture.TestClock = .init(io, .{ .wall_ms = 100 });
    defer clock.close();
    const adapters = clock.retryClock();
    var later = try io.concurrent(Waiting.sleep, .{ adapters, io, 20 });
    errdefer later.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };
    try clock.waitForSleeps(1);
    var first = try io.concurrent(Waiting.sleep, .{ adapters, io, 10 });
    errdefer first.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };
    try clock.waitForSleeps(2);
    var same = try io.concurrent(Waiting.sleep, .{ adapters, io, 10 });
    errdefer same.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };
    try clock.waitForSleeps(3);
    try std.testing.expectEqual(clock_fixture.Advancement{
        .time = .{ .wall_ms = 109, .monotonic_ms = 9 },
        .woken = 0,
    }, try clock.advanceToward(9));
    try std.testing.expectEqual(clock_fixture.Advancement{
        .time = .{ .wall_ms = 110, .monotonic_ms = 10 },
        .woken = 2,
    }, try clock.advanceToward(50));
    try first.await(io);
    try same.await(io);
    try std.testing.expectEqual(@as(usize, 1), clock.pendingSleeps());
    try clock.setWall(5);
    try std.testing.expectEqual(clock_fixture.Advancement{
        .time = .{ .wall_ms = 15, .monotonic_ms = 20 },
        .woken = 1,
    }, try clock.advanceToward(50));
    try later.await(io);
    const final = try clock.advanceToward(50);
    try std.testing.expectEqual(clock_fixture.Time{ .wall_ms = 45, .monotonic_ms = 50 }, final.time);
    try std.testing.expectError(error.ClockReversal, clock.advanceToward(49));
    const engine = clock.engineClock();
    try std.testing.expectEqual(@as(i64, 45), engine.now_ms(engine.context, io));
}

test "a canceled sleep is detached and clock close cancels outstanding sleepers" {
    const io = std.testing.io;
    var clock: clock_fixture.TestClock = .init(io, .{});
    defer clock.close();
    var canceled = try io.concurrent(clock_fixture.TestClock.sleep, .{ &clock, 10 });
    errdefer canceled.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };
    try clock.waitForSleeps(1);
    try std.testing.expectError(error.Canceled, canceled.cancel(io));
    try std.testing.expectEqual(@as(usize, 0), clock.pendingSleeps());
    try std.testing.expectEqual(@as(usize, 0), (try clock.advanceToward(20)).woken);
    var interrupted = try io.concurrent(clock_fixture.TestClock.sleep, .{ &clock, 30 });
    errdefer interrupted.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };
    try clock.waitForSleeps(1);
    clock.close();
    try std.testing.expectError(error.Canceled, interrupted.await(io));
    try std.testing.expectError(error.Canceled, clock.sleep(0));
    try std.testing.expectError(error.TestClockClosed, clock.advanceToward(80));
    try std.testing.expectError(error.TestClockClosed, clock.waitForSleeps(1));
}

test "stepping a clock lets a released caller schedule its next sleep at the due time" {
    const Fixture = struct {
        fn chain(clock: *clock_fixture.TestClock) std.Io.Cancelable!void {
            try clock.sleep(7);
            try clock.sleep(13);
        }
    };
    const io = std.testing.io;
    var clock: clock_fixture.TestClock = .init(io, .{});
    defer clock.close();
    var task = try io.concurrent(Fixture.chain, .{&clock});
    errdefer task.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };
    try clock.waitForSleeps(1);
    try std.testing.expectEqual(@as(u64, 7), (try clock.advanceToward(100)).time.monotonic_ms);
    try clock.waitForSleeps(1);
    try std.testing.expectEqual(@as(u64, 20), (try clock.advanceToward(100)).time.monotonic_ms);
    try task.await(io);
    try std.testing.expectEqual(@as(u64, 100), (try clock.advanceToward(100)).time.monotonic_ms);
}

test "wall overflow leaves a due sleeper registered until the wall is corrected" {
    const io = std.testing.io;
    var clock: clock_fixture.TestClock = .init(io, .{ .wall_ms = std.math.maxInt(i64) });
    defer clock.close();
    var task = try io.concurrent(clock_fixture.TestClock.sleep, .{ &clock, 1 });
    errdefer task.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };
    try clock.waitForSleeps(1);
    try std.testing.expectError(error.ClockOverflow, clock.advanceToward(1));
    try std.testing.expectEqual(@as(u64, 0), clock.read().monotonic_ms);
    try std.testing.expectEqual(@as(usize, 1), clock.pendingSleeps());
    try clock.setWall(-1);
    try std.testing.expectEqual(@as(usize, 1), (try clock.advanceToward(1)).woken);
    try task.await(io);
    try std.testing.expectEqual(@as(i64, 0), clock.read().wall_ms);
}

test "the model retry and engine random ports consume the seeded host stream" {
    const io = std.testing.io;
    var host: clock_fixture.TestClock = .init(io, .{});
    defer host.close();
    var other: clock_fixture.TestClock = .init(io, .{});
    defer other.close();
    const policy: retry.Policy = .{ .clock = host.retryClock() };
    const refusal: failure.ModelError = .{ .code = .rate_limited, .message = "fixture" };
    try std.testing.expectEqual(@as(?u32, 520), retry.delay(policy, io, 0, 0, refusal));
    const state = other.retryClock();
    try std.testing.expectEqual(@as(f64, 0.6011037519201636), state.random(state.context, io));
    var bytes: [6]u8 = undefined;
    host.random().bytes(&bytes);
    try std.testing.expectEqual(@as(u32, 1925393290), std.mem.readInt(u32, bytes[0..4], .little));
    try std.testing.expectEqual(@as(u16, @truncate(@as(u32, 3661312704))), std.mem.readInt(u16, bytes[4..6], .little));
    try std.testing.expectEqual(@as(usize, 0), (try host.advanceToward(60_000)).woken);
    try std.testing.expect(retry.delay(policy, io, 0, 0, refusal) == null);
}

test "sticky gate releases duplicate turns with owned, arrival-ordered observations" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var gate: turn_gate.TurnGate = .init(allocator, io, .{});
    defer gate.deinit();
    var first = try io.concurrent(turn_gate.TurnGate.hold, .{ &gate, "alpha" });
    errdefer first.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.warn("first hold ended during fixture cleanup: {s}", .{@errorName(err)}),
    };
    try gate.waitForHeld(1);
    var middle = try io.concurrent(turn_gate.TurnGate.hold, .{ &gate, "beta" });
    errdefer middle.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.warn("middle hold ended during fixture cleanup: {s}", .{@errorName(err)}),
    };
    try gate.waitForHeld(2);
    var last = try io.concurrent(turn_gate.TurnGate.hold, .{ &gate, "alpha" });
    errdefer last.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.warn("last hold ended during fixture cleanup: {s}", .{@errorName(err)}),
    };
    try gate.waitForHeld(3);
    var snapshot = try gate.held(allocator);
    defer snapshot.deinit();
    var key = "alpha".*;
    try gate.release(&key);
    key[0] = 'z';
    try first.await(io);
    try last.await(io);
    try gate.hold("alpha");
    try gate.release("alpha");
    var remaining = try gate.held(allocator);
    defer remaining.deinit();
    try std.testing.expectEqual(@as(usize, 1), remaining.keys.len);
    try std.testing.expectEqualStrings("beta", remaining.keys[0]);
    try std.testing.expectEqual(@as(usize, 3), snapshot.keys.len);
    for ([_][]const u8{ "alpha", "beta", "alpha" }, snapshot.keys) |expected, observed| {
        try std.testing.expectEqualStrings(expected, observed);
    }
    try gate.release("beta");
    try middle.await(io);
}

test "gate bounds and failed sticky allocation leave existing turns unchanged" {
    const io = std.testing.io;
    var memory = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1 });
    var gate: turn_gate.TurnGate = .init(memory.allocator(), io, .{
        .max_key_bytes = 4,
        .max_held = 1,
        .max_released = 1,
    });
    defer gate.deinit();
    var held = try io.concurrent(turn_gate.TurnGate.hold, .{ &gate, "one" });
    errdefer held.cancel(io) catch |err| switch (err) {
        error.Canceled, error.TurnGateClosed => {},
        else => std.log.warn("gate wait ended during fixture cleanup: {s}", .{@errorName(err)}),
    };
    try gate.waitForHeld(1);
    try std.testing.expectError(error.TooManyHeldTurns, gate.hold("two"));
    try std.testing.expectError(error.TurnKeyTooLong, gate.release("long-key"));
    try std.testing.expectError(error.OutOfMemory, gate.release("one"));
    var still_held = try gate.held(std.testing.allocator);
    defer still_held.deinit();
    try std.testing.expectEqual(@as(usize, 1), still_held.keys.len);
    try std.testing.expectEqualStrings("one", still_held.keys[0]);
    gate.close();
    try std.testing.expectError(error.TurnGateClosed, held.await(io));
    try std.testing.expectError(error.TurnGateClosed, gate.hold("one"));
    try std.testing.expectError(error.TurnGateClosed, gate.release("one"));

    var sticky: turn_gate.TurnGate = .init(std.testing.allocator, io, .{ .max_held = 0, .max_released = 1 });
    defer sticky.deinit();
    try sticky.release("one");
    try sticky.release("one");
    try std.testing.expectError(error.TooManyReleasedKeys, sticky.release("two"));
    try sticky.hold("one");
    try std.testing.expectError(error.TooManyHeldTurns, sticky.hold("two"));
}

test "the gated model preserves events and cancels without calling the inner model" {
    const Fixture = struct {
        calls: std.atomic.Value(usize) = .init(0),
        events: std.atomic.Value(usize) = .init(0),
        heartbeats: std.atomic.Value(usize) = .init(0),

        fn key(_: ?*anyopaque, request: std.json.Value) ?[]const u8 {
            return if (request == .string) request.string else null;
        }

        fn stream(ctx: ?*anyopaque, _: std.mem.Allocator, io: std.Io, _: std.json.Value, sink: model.EventSink, liveness: ?model.Liveness) anyerror!?failure.ModelError {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = fixture.calls.fetchAdd(1, .monotonic);
            if (liveness) |heartbeat| try heartbeat.beat(heartbeat.context, io);
            try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
            return .{ .code = .rate_limited, .message = "synthetic refusal" };
        }

        fn receive(ctx: ?*anyopaque, event: model.ModelEvent) anyerror!void {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            try std.testing.expect(event == .settle);
            _ = fixture.events.fetchAdd(1, .monotonic);
        }

        fn beat(ctx: ?*anyopaque, _: std.Io) std.Io.Cancelable!void {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = fixture.heartbeats.fetchAdd(1, .monotonic);
        }

        fn held(service: model.Model, allocator: std.mem.Allocator, io: std.Io, sink: model.EventSink, liveness: model.Liveness) anyerror!?failure.ModelError {
            return service.stream(service.context, allocator, io, .{ .string = "pause" }, sink, liveness);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var gate: turn_gate.TurnGate = .init(allocator, io, .{});
    defer gate.deinit();
    var wrapper: turn_gate.GatedModel = .{
        .gate = &gate,
        .inner = .{ .context = &fixture, .stream = Fixture.stream, .provider_name = "synthetic" },
        .select = .{ .context = null, .key = Fixture.key },
    };
    const service = wrapper.service();
    const sink: model.EventSink = .{ .context = &fixture, .receive = Fixture.receive };
    const liveness: model.Liveness = .{ .context = &fixture, .beat = Fixture.beat };
    try std.testing.expectEqualStrings("synthetic", service.provider_name);
    const bypass = try service.stream(service.context, allocator, io, .null, sink, liveness);
    try std.testing.expectEqual(failure.ModelErrorCode.rate_limited, bypass.?.code);
    var task = try io.concurrent(Fixture.held, .{ service, allocator, io, sink, liveness });
    errdefer _ = task.cancel(io) catch |err| switch (err) {
        error.Canceled => null,
        else => blk: {
            std.log.warn("model ended during fixture cleanup: {s}", .{@errorName(err)});
            break :blk null;
        },
    };
    try gate.waitForHeld(1);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls.load(.monotonic));
    try std.testing.expectError(error.Canceled, task.cancel(io));
    var empty = try gate.held(allocator);
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.keys.len);
    try gate.release("pause");
    const resumed = try service.stream(service.context, allocator, io, .{ .string = "pause" }, sink, liveness);
    try std.testing.expectEqualStrings("synthetic refusal", resumed.?.message);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), fixture.events.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), fixture.heartbeats.load(.monotonic));
}

test "scripted model dispatches the first matching turn before its hold and settles before usage" {
    const Fixture = struct {
        dispatch: ?scripted_model.Dispatch = null,
        recorded: std.Io.Event = .unset,
        events: [5]model.ModelEvent = undefined,
        count: std.atomic.Value(usize) = .init(0),

        fn yes(_: ?*const anyopaque, _: std.json.Value) bool {
            return true;
        }

        fn reply(_: ?*const anyopaque, request: std.json.Value) []const u8 {
            return request.string;
        }

        fn hold(_: ?*const anyopaque, _: std.json.Value) ?[]const u8 {
            return "checkpoint";
        }

        fn record(ctx: ?*anyopaque, io: std.Io, dispatch: scripted_model.Dispatch) anyerror!void {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            fixture.dispatch = dispatch;
            fixture.recorded.set(io);
        }

        fn receive(ctx: ?*anyopaque, event: model.ModelEvent) anyerror!void {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            const index = fixture.count.load(.monotonic);
            if (index == fixture.events.len) return error.UnexpectedModelEvent;
            fixture.events[index] = event;
            fixture.count.store(index + 1, .monotonic);
        }

        fn run(service: model.Model, allocator: std.mem.Allocator, io: std.Io, fixture: *@This()) anyerror!?failure.ModelError {
            return service.stream(service.context, allocator, io, .{ .string = "fixture reply" }, .{
                .context = fixture,
                .receive = receive,
            }, null);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var gate: turn_gate.TurnGate = .init(allocator, io, .{});
    defer gate.deinit();
    const rules: scripted_model.OrderedTurns = .{ .turns = &.{
        .{ .name = "first", .when = Fixture.yes, .reply = Fixture.reply, .hold = Fixture.hold },
        .{ .name = "second", .when = Fixture.yes, .reply = Fixture.reply },
    } };
    var script: scripted_model.ScriptedModel = .{
        .script = rules.script(),
        .gate = &gate,
        .observer = .{ .context = &fixture, .record = Fixture.record },
        .usage = .{ .input = 4, .output = 6 },
    };
    var task = try io.concurrent(Fixture.run, .{ script.service(), allocator, io, &fixture });
    errdefer _ = task.cancel(io) catch |err| switch (err) {
        error.Canceled => null,
        else => blk: {
            std.log.warn("scripted model ended during fixture cleanup: {s}", .{@errorName(err)});
            break :blk null;
        },
    };
    try fixture.recorded.wait(io);
    try gate.waitForHeld(1);
    try std.testing.expectEqualStrings("first", fixture.dispatch.?.name);
    try std.testing.expectEqualStrings("checkpoint", fixture.dispatch.?.hold.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.count.load(.monotonic));
    try gate.release("checkpoint");
    try std.testing.expect((try task.await(io)) == null);
    try std.testing.expectEqual(@as(usize, 5), fixture.count.load(.monotonic));
    try std.testing.expectEqualStrings("scripted", fixture.events[0].@"text-start".id);
    try std.testing.expectEqualStrings("fixture reply", fixture.events[1].@"text-delta".text);
    try std.testing.expectEqualStrings("scripted", fixture.events[2].@"text-end".id);
    try std.testing.expectEqual(model.StopReason.stop, fixture.events[3].settle.stopReason);
    try std.testing.expectEqual(@as(?f64, 4), fixture.events[4].usage.inputTokens);
    try std.testing.expectEqual(@as(?f64, 6), fixture.events[4].usage.outputTokens);
    try std.testing.expectEqual(@as(?f64, 10), fixture.events[4].usage.totalTokens);
}

test "scripted model distinguishes a refusal, an unmatched request and an injected fallback" {
    const Fixture = struct {
        count: usize = 0,
        dispatch: ?scripted_model.Dispatch = null,

        fn decision(_: ?*const anyopaque, request: std.json.Value) scripted_model.Decision {
            return if (request == .string) .{ .refused = "synthetic refusal" } else .unmatched;
        }

        fn record(ctx: ?*anyopaque, _: std.Io, dispatch: scripted_model.Dispatch) anyerror!void {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            fixture.dispatch = dispatch;
        }

        fn unexpected(_: ?*anyopaque, _: model.ModelEvent) anyerror!void {
            return error.UnexpectedModelEvent;
        }

        fn fallback(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: std.json.Value, _: model.EventSink, _: ?model.Liveness) anyerror!?failure.ModelError {
            const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
            fixture.count += 1;
            return null;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const sink: model.EventSink = .{ .context = null, .receive = Fixture.unexpected };
    var script: scripted_model.ScriptedModel = .{
        .script = .{ .context = null, .evaluate = Fixture.decision },
        .observer = .{ .context = &fixture, .record = Fixture.record },
    };
    const service = script.service();
    const refused = (try service.stream(service.context, allocator, io, .{ .string = "refuse" }, sink, null)).?;
    try std.testing.expectEqual(failure.ModelErrorCode.invalid_request, refused.code);
    try std.testing.expectEqual(@as(?u16, 400), refused.httpStatus);
    try std.testing.expect(fixture.dispatch == null);
    try std.testing.expectError(error.UnscriptedModelError, service.stream(service.context, allocator, io, .null, sink, null));
    try std.testing.expectEqualStrings("unscripted", fixture.dispatch.?.name);
    script.fallback = .{ .provider_name = "backup", .context = &fixture, .stream = Fixture.fallback };
    const with_fallback = script.service();
    try std.testing.expectEqualStrings("backup", with_fallback.provider_name);
    try std.testing.expect((try with_fallback.stream(with_fallback.context, allocator, io, .null, sink, null)) == null);
    try std.testing.expectEqual(@as(usize, 1), fixture.count);
}
