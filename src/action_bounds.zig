//! Attempt and heartbeat deadlines for one scoped native action.
const std = @import("std");
const plan_wire = @import("plan/wire.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Error = Io.Cancelable || Io.ConcurrentError || error{ InvalidAttemptTimeout, InvalidHeartbeatTimeout, AttemptCompletionLost };
pub const Bound = enum { attempt, heartbeat };
const max_timeout_ms = (1 << 53) - 1;

pub const Bounds = struct {
    attempt_ms: ?u64 = null,
    heartbeat_ms: ?u64 = null,

    pub fn validate(bounds: Bounds) Error!void {
        if (bounds.attempt_ms) |value| {
            if (value == 0 or value > max_timeout_ms) return error.InvalidAttemptTimeout;
        }
        if (bounds.heartbeat_ms) |value| {
            if (value == 0 or value > max_timeout_ms) return error.InvalidHeartbeatTimeout;
        }
    }

    pub fn active(bounds: Bounds) bool {
        return bounds.attempt_ms != null or bounds.heartbeat_ms != null;
    }
};

pub const Heartbeat = struct {
    watchdog: ?*Watchdog = null,

    /// The invocation owns this heartbeat. All users join before it returns.
    pub fn beat(heartbeat: Heartbeat, io: Io) Io.Cancelable!void {
        try io.checkCancel();
        if (heartbeat.watchdog) |watchdog| try watchdog.beat(io);
    }
};

pub const AttemptTimedOut = struct {
    pub const tag = "@smthrs/flow/AttemptTimedOut";
    pub const code = "attempt_timed_out";

    action_name: []const u8,
    attempt: u53,
    bound: Bound,
    timeout_ms: u53,

    pub fn wire(failure: AttemptTimedOut, arena: Allocator) Allocator.Error!std.json.Value {
        const clause = switch (failure.bound) {
            .attempt => "ran past",
            .heartbeat => "sent no heartbeat for",
        };
        const message = try std.fmt.allocPrint(arena, "Action \"{s}\" attempt {d} {s} {d}ms", .{ failure.action_name, failure.attempt, clause, failure.timeout_ms });
        errdefer arena.free(message);
        return plan_wire.object(arena, &.{
            .{ .name = "_tag", .value = plan_wire.str(tag) },
            .{ .name = "code", .value = plan_wire.str(code) },
            .{ .name = "actionName", .value = plan_wire.str(failure.action_name) },
            .{ .name = "attempt", .value = .{ .integer = failure.attempt } },
            .{ .name = "bound", .value = plan_wire.str(@tagName(failure.bound)) },
            .{ .name = "timeoutMs", .value = .{ .integer = failure.timeout_ms } },
            .{ .name = "message", .value = plan_wire.str(message) },
        });
    }
};

pub fn Result(comptime Response: type) type {
    return union(enum) {
        complete: Response,
        /// The body has exited before this result is returned. The caller
        /// classifies its non-cancellation failures as cleanup evidence.
        expired: struct { bound: Bound, body: Response },
    };
}

/// The callback receives its own heartbeat as the last argument. Its
/// response uses caller-owned storage and remains valid through cancellation.
pub fn run(io: Io, bounds: Bounds, comptime work: anytype, args: anytype) Error!Result(@typeInfo(@TypeOf(work)).@"fn".return_type.?) {
    const Response = @typeInfo(@TypeOf(work)).@"fn".return_type.?;
    try bounds.validate();
    try io.checkCancel();
    if (!bounds.active()) return .{ .complete = @call(.auto, work, args ++ .{Heartbeat{}}) };

    const Task = struct {
        fn execute(ready: *Io.Event, inner_io: Io, inner_args: @TypeOf(args), watchdog: *Watchdog) Response {
            try ready.wait(inner_io);
            watchdog.start(inner_io);
            const heartbeat: Heartbeat = .{ .watchdog = if (watchdog.bounds.heartbeat_ms != null) watchdog else null };
            return @call(.auto, work, inner_args ++ .{heartbeat});
        }
    };
    const Completion = union(enum) { body: Response, timer: Io.Cancelable!Bound };
    var queue: [2]Completion = undefined;
    var choice = Io.Select(Completion).init(io, &queue);
    defer choice.cancelDiscard();
    var ready: Io.Event = .unset;
    var watchdog: Watchdog = .{ .bounds = bounds };
    try choice.concurrent(.body, Task.execute, .{ &ready, io, args, &watchdog });
    try choice.concurrent(.timer, Watchdog.wait, .{ &watchdog, io });
    ready.set(io);
    switch (try choice.await()) {
        .body => |result| return .{ .complete = result },
        .timer => |result| {
            const bound = try result;
            while (choice.cancel()) |late| {
                if (late == .body) return .{ .expired = .{ .bound = bound, .body = late.body } };
            }
            return error.AttemptCompletionLost;
        },
    }
}

const Watchdog = struct {
    bounds: Bounds,
    started: Io.Event = .unset,
    lock: Io.Mutex = .init,
    changed: Io.Condition = .init,
    attempt: ?Io.Clock.Timestamp = null,
    heartbeat: ?Io.Clock.Timestamp = null,
    expired: bool = false,

    fn start(watchdog: *Watchdog, io: Io) void {
        watchdog.startAt(Io.Clock.Timestamp.now(io, .awake));
        watchdog.started.set(io);
    }

    fn startAt(watchdog: *Watchdog, now: Io.Clock.Timestamp) void {
        if (watchdog.bounds.attempt_ms) |ms| watchdog.attempt = deadline(now, ms);
        if (watchdog.bounds.heartbeat_ms) |ms| watchdog.heartbeat = deadline(now, ms);
    }

    fn beat(watchdog: *Watchdog, io: Io) Io.Cancelable!void {
        try watchdog.lock.lock(io);
        defer watchdog.lock.unlock(io);
        if (watchdog.beatAt(Io.Clock.Timestamp.now(io, .awake))) watchdog.changed.signal(io);
    }

    fn beatAt(watchdog: *Watchdog, now: Io.Clock.Timestamp) bool {
        if (watchdog.expired) return false;
        const ms = watchdog.bounds.heartbeat_ms orelse return false;
        if (watchdog.heartbeat.?.raw.nanoseconds < now.raw.nanoseconds) return false;
        watchdog.heartbeat = deadline(now, ms);
        return true;
    }

    fn wait(watchdog: *Watchdog, io: Io) Io.Cancelable!Bound {
        try watchdog.started.wait(io);
        try watchdog.lock.lock(io);
        defer watchdog.lock.unlock(io);
        while (true) {
            const expiry = watchdog.next();
            watchdog.changed.waitTimeout(io, &watchdog.lock, .{ .deadline = expiry.at }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Timeout => {
                    const latest = watchdog.next();
                    if (latest.at.raw.nanoseconds > Io.Clock.awake.now(io).nanoseconds) continue;
                    watchdog.expired = true;
                    return latest.bound;
                },
            };
        }
    }

    fn next(watchdog: *const Watchdog) struct { at: Io.Clock.Timestamp, bound: Bound } {
        if (watchdog.attempt) |at| {
            if (watchdog.heartbeat == null or at.raw.nanoseconds <= watchdog.heartbeat.?.raw.nanoseconds)
                return .{ .at = at, .bound = .attempt };
        }
        return .{ .at = watchdog.heartbeat.?, .bound = .heartbeat };
    }
};

test "heartbeats extend their deadline and preserve the whole attempt deadline" {
    const testing = std.testing;
    const origin: Io.Clock.Timestamp = .{ .raw = .zero, .clock = .awake };
    var watchdog: Watchdog = .{ .bounds = .{ .attempt_ms = 260, .heartbeat_ms = 150 } };
    watchdog.startAt(origin);
    try testing.expectEqual(.heartbeat, watchdog.next().bound);
    try testing.expectEqual(150, watchdog.next().at.raw.toMilliseconds());
    for ([_]u64{ 40, 80, 120, 160 }) |pulse| {
        try testing.expect(watchdog.beatAt(deadline(origin, pulse)));
        try testing.expectEqual(@as(i64, @intCast(pulse + 150)), watchdog.heartbeat.?.raw.toMilliseconds());
    }
    try testing.expectEqual(.attempt, watchdog.next().bound);
    try testing.expectEqual(260, watchdog.next().at.raw.toMilliseconds());
    try testing.expect(!watchdog.beatAt(deadline(origin, 311)));
    try testing.expectEqual(310, watchdog.heartbeat.?.raw.toMilliseconds());
    watchdog.expired = true;
    try testing.expect(!watchdog.beatAt(deadline(origin, 160)));
}

fn deadline(now: Io.Clock.Timestamp, ms: u64) Io.Clock.Timestamp {
    return .{ .clock = now.clock, .raw = now.raw.addDuration(.fromMilliseconds(@intCast(ms))) };
}

test {
    _ = @import("action_bounds_conformance.zig");
}
