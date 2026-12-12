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

test "heartbeat resets its own gap while an unbounded child receives a no-op heartbeat" {
    const Fixture = struct {
        pulses: usize = 0,

        fn run(fixture: *@This(), io: Io, heartbeat: bounds.Heartbeat) bounds.Error!usize {
            for (0..4) |_| {
                try Io.sleep(io, .fromMilliseconds(40), .awake);
                try heartbeat.beat(io);
                fixture.pulses += 1;
            }
            const child = try bounds.run(io, .{}, childPulse, .{io});
            if (child != .complete) return error.AttemptCompletionLost;
            _ = try child.complete;
            var pending: Io.Event = .unset;
            try pending.wait(io);
            return fixture.pulses;
        }

        fn childPulse(io: Io, heartbeat: bounds.Heartbeat) Io.Cancelable!usize {
            try heartbeat.beat(io);
            return 1;
        }
    };
    var fixture: Fixture = .{};
    const result = try bounds.run(std.testing.io, .{ .heartbeat_ms = 150 }, Fixture.run, .{ &fixture, std.testing.io });
    try std.testing.expect(result == .expired);
    try std.testing.expectEqual(.heartbeat, result.expired.bound);
    try std.testing.expectEqual(4, fixture.pulses);
    try std.testing.expectError(error.Canceled, result.expired.body);
}

test "bounded work returns a successful body unchanged and rejects unsafe bounds" {
    const Work = struct {
        fn apply(value: u8, _: bounds.Heartbeat) Io.Cancelable!u8 {
            return value;
        }
    };
    const io = std.testing.io;
    const result = try bounds.run(io, .{ .attempt_ms = 300 }, Work.apply, .{@as(u8, 7)});
    try std.testing.expect(result == .complete);
    try std.testing.expectEqual(7, try result.complete);
    try std.testing.expectError(error.InvalidAttemptTimeout, bounds.run(io, .{ .attempt_ms = 0 }, Work.apply, .{@as(u8, 7)}));
    try std.testing.expectError(error.InvalidHeartbeatTimeout, bounds.run(io, .{ .heartbeat_ms = 1 << 53 }, Work.apply, .{@as(u8, 7)}));
}
