const std = @import("std");
const bounds = @import("action_bounds.zig");
const Io = std.Io;

test "an expired whole attempt joins the interrupted body and preserves its cleanup error" {
    const Fixture = struct {
        joined: bool = false,

        fn wait(fixture: *@This(), io: Io, _: bounds.Heartbeat) (Io.Cancelable || error{CleanupFailed})!i32 {
            var pending: Io.Event = .unset;
            pending.wait(io) catch |err| switch (err) {
                error.Canceled => {
                    fixture.joined = true;
                    return error.CleanupFailed;
                },
            };
            return 5;
        }
    };
    var fixture: Fixture = .{};
    const result = try bounds.run(std.testing.io, .{ .attempt_ms = 100 }, Fixture.wait, .{ &fixture, std.testing.io });
    try std.testing.expect(result == .expired);
    try std.testing.expectEqual(.attempt, result.expired.bound);
    try std.testing.expect(fixture.joined);
    try std.testing.expectError(error.CleanupFailed, result.expired.body);
}

test "a missed heartbeat joins the interrupted action" {
    const Fixture = struct {
        fn run(io: Io, _: bounds.Heartbeat) Io.Cancelable!void {
            var pending: Io.Event = .unset;
            try pending.wait(io);
        }
    };
    const result = try bounds.run(std.testing.io, .{ .heartbeat_ms = 150 }, Fixture.run, .{std.testing.io});
    try std.testing.expect(result == .expired);
    try std.testing.expectEqual(.heartbeat, result.expired.bound);
    try std.testing.expectError(error.Canceled, result.expired.body);
}

test "an unbounded child receives a no-op heartbeat" {
    const Fixture = struct {
        fn parent(io: Io, heartbeat: bounds.Heartbeat) bounds.Error!void {
            if (heartbeat.watchdog == null) return error.AttemptCompletionLost;
            const result = try bounds.run(io, .{}, child, .{io});
            if (result != .complete) return error.AttemptCompletionLost;
            return result.complete;
        }

        fn child(io: Io, heartbeat: bounds.Heartbeat) bounds.Error!void {
            if (heartbeat.watchdog != null) return error.AttemptCompletionLost;
            try heartbeat.beat(io);
        }
    };
    const io = std.testing.io;
    const result = try bounds.run(io, .{ .heartbeat_ms = 10_000 }, Fixture.parent, .{io});
    try std.testing.expect(result == .complete);
    try result.complete;
}

test "bounded work returns a successful body unchanged and rejects unsafe bounds" {
    const Work = struct {
        fn apply(value: u8, _: bounds.Heartbeat) Io.Cancelable!u8 {
            return value;
        }
    };
    const io = std.testing.io;
    const result = try bounds.run(io, .{ .attempt_ms = 10_000 }, Work.apply, .{@as(u8, 7)});
    try std.testing.expect(result == .complete);
    try std.testing.expectEqual(7, try result.complete);
    try std.testing.expectError(error.InvalidAttemptTimeout, bounds.run(io, .{ .attempt_ms = 0 }, Work.apply, .{@as(u8, 7)}));
    try std.testing.expectError(error.InvalidHeartbeatTimeout, bounds.run(io, .{ .heartbeat_ms = 1 << 53 }, Work.apply, .{@as(u8, 7)}));
}
