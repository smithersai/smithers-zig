//! The system sleep action resolves one deadline and addresses the clock by invocation identity.
const std = @import("std");
const canonical = @import("canonical.zig");
const effect_clock = @import("effect_clock.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Clock = effect_clock.Clock;
pub const tag = "system/sleep";
pub const latest_deadline = std.math.maxInt(u53);
pub const Error = canonical.CanonicalError || Clock.Error || Timer.Error || error{MissingInvocationKey};

pub const SleepRequestInvalid = struct {
    pub const tag = "@smthrs/flow/SleepRequestInvalid";
    pub const Code = enum { missing_deadline, ambiguous_deadline, invalid_deadline };

    code: Code,
    message: []const u8,
};

pub const Payload = struct { millis: ?f64 = null, until: ?f64 = null };
pub const Invocation = struct { flow: []const u8, execution: []const u8, key: ?[]const u8 };

pub const Deadline = struct {
    flow: []const u8,
    execution: []const u8,
    clock_name: []const u8,
    deferred_name: []const u8,
    wake_at_ms: i64,
};

pub const Timer = struct {
    context: ?*anyopaque,
    /// Registers the first deadline or resumes from its stored completion.
    wait: *const fn (?*anyopaque, Allocator, Io, Deadline) Timer.Error!Status,

    pub const Status = union(enum) { fired, waiting_at: i64 };
    pub const Error = Allocator.Error || Io.Cancelable || error{
        StoreUnavailable,
        CommitUncertain,
        InvalidTimerState,
        FenceLost,
    };
};

pub const Waiting = struct { reason: []const u8 = "timer", wake_at_ms: i64 };
pub const Outcome = union(enum) {
    finished,
    waiting: Waiting,
    failed: SleepRequestInvalid,

    pub fn deinit(outcome: *Outcome, allocator: Allocator) void {
        if (outcome.* == .failed) allocator.free(outcome.failed.message);
        outcome.* = undefined;
    }
};

pub fn drive(allocator: Allocator, io: Io, clock: Clock, timer: Timer, invocation: Invocation, payload: Payload) Error!Outcome {
    try io.checkCancel();
    const now = try clock.now_ms(clock.context, io);
    if (now < 0) return error.InvalidClock;
    const wake = switch (try resolve(allocator, payload, now)) {
        .deadline => |deadline| deadline,
        .failed => |failure| return .{ .failed = failure },
    };
    if (wake <= @as(f64, @floatFromInt(now))) return .finished;
    const key = invocation.key orelse return error.MissingInvocationKey;
    if (key.len == 0) return error.MissingInvocationKey;
    const clock_name = try std.fmt.allocPrint(allocator, "Sleep/{s}", .{key});
    defer allocator.free(clock_name);
    const deferred_name = try std.mem.concat(allocator, u8, &.{ "DurableClock/", clock_name });
    defer allocator.free(deferred_name);
    return switch (try timer.wait(timer.context, allocator, io, .{
        .flow = invocation.flow,
        .execution = invocation.execution,
        .clock_name = clock_name,
        .deferred_name = deferred_name,
        .wake_at_ms = @intFromFloat(wake),
    })) {
        .fired => .finished,
        .waiting_at => |due| position: {
            if (due < 0 or due > latest_deadline) return error.InvalidTimerState;
            break :position .{ .waiting = .{ .wake_at_ms = due } };
        },
    };
}

const Resolution = union(enum) { deadline: f64, failed: SleepRequestInvalid };

fn resolve(allocator: Allocator, payload: Payload, now: i64) Error!Resolution {
    if (payload.millis != null and payload.until != null)
        return invalid(allocator, .ambiguous_deadline, tag ++ " was called with both \"millis\" and \"until\". A sleep names one deadline: a relative duration, or an absolute epoch time.", .{});
    if (payload.millis) |millis| {
        var scratch: [64]u8 = undefined;
        const stated = try numberText(&scratch, millis);
        if (!std.math.isFinite(millis) or millis < 0)
            return invalid(allocator, .invalid_deadline, tag ++ " was called with millis {s}. A deadline is a finite number of milliseconds that is not negative; the sleep would be over before it started, or never over at all.", .{stated});
        const wake = @as(f64, @floatFromInt(now)) + millis;
        if (!std.math.isFinite(wake)) {
            var wake_buffer: [64]u8 = undefined;
            const actual = try numberText(&wake_buffer, wake);
            return invalid(allocator, .invalid_deadline, tag ++ " was called with millis {s} at current time {d}, which produces {s}. A deadline is a finite epoch time in milliseconds.", .{ stated, now, actual });
        }
        const rounded = @ceil(wake);
        if (rounded > latest_deadline)
            return invalid(allocator, .invalid_deadline, tag ++ " was called with millis {s} at current time {d}, which ends after {d}, the latest epoch millisecond a durable timer records.", .{ stated, now, latest_deadline });
        return .{ .deadline = rounded };
    }
    if (payload.until) |until| {
        var scratch: [64]u8 = undefined;
        if (!std.math.isFinite(until))
            return invalid(allocator, .invalid_deadline, tag ++ " was called with until {s}. A deadline is a finite epoch time in milliseconds; the sleep must end at a real point in time.", .{try numberText(&scratch, until)});
        const rounded = @ceil(until);
        if (rounded > latest_deadline)
            return invalid(allocator, .invalid_deadline, tag ++ " was called with until {s}, which ends after {d}, the latest epoch millisecond a durable timer records.", .{ try numberText(&scratch, until), latest_deadline });
        return .{ .deadline = rounded };
    }
    return invalid(allocator, .missing_deadline, tag ++ " was called with neither \"millis\" nor \"until\", so there is no deadline to wait for.", .{});
}

fn numberText(buffer: []u8, value: f64) Error![]const u8 {
    if (std.math.isNan(value)) return "NaN";
    if (std.math.isInf(value)) return if (value < 0) "-Infinity" else "Infinity";
    var writer: Io.Writer = .fixed(buffer);
    try canonical.writeNumber(&writer, value);
    return writer.buffered();
}

fn invalid(allocator: Allocator, code: SleepRequestInvalid.Code, comptime fmt: []const u8, args: anytype) Error!Resolution {
    return .{ .failed = .{ .code = code, .message = try std.fmt.allocPrint(allocator, fmt, args) } };
}

test "Sleep rounds up, uses a distinct invocation identity, and honors the original timer after replay" {
    const Fixture = struct {
        now: i64 = 100,
        arms: usize = 0,
        ready: bool = false,

        fn clock(context: ?*anyopaque, _: Io) Clock.Error!i64 {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidClock));
            return self.now;
        }

        fn wait(context: ?*anyopaque, _: Allocator, _: Io, deadline: Deadline) Timer.Error!Timer.Status {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTimerState));
            if (!std.mem.eql(u8, deadline.flow, "batch") or !std.mem.eql(u8, deadline.execution, "run-1"))
                return error.InvalidTimerState;
            if (self.arms < 3) {
                if (!std.mem.eql(u8, deadline.clock_name, "Sleep/key-1") or
                    !std.mem.eql(u8, deadline.deferred_name, "DurableClock/Sleep/key-1")) return error.InvalidTimerState;
            } else if (!std.mem.eql(u8, deadline.clock_name, "Sleep/key-2")) return error.InvalidTimerState;
            if (deadline.wake_at_ms != self.now + 1) return error.InvalidTimerState;
            self.arms += 1;
            if (self.ready) return .fired;
            return .{ .waiting_at = 101 };
        }
    };
    var fixture: Fixture = .{};
    const clock: Clock = .{ .context = &fixture, .now_ms = Fixture.clock };
    const timer: Timer = .{ .context = &fixture, .wait = Fixture.wait };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var invocation: Invocation = .{ .flow = "batch", .execution = "run-1", .key = "key-1" };
    try std.testing.expectEqual(@as(i64, 101), (try drive(allocator, io, clock, timer, invocation, .{ .millis = 0.125 })).waiting.wake_at_ms);
    fixture.now = 110;
    try std.testing.expectEqual(@as(i64, 101), (try drive(allocator, io, clock, timer, invocation, .{ .millis = 0.125 })).waiting.wake_at_ms);
    fixture.ready = true;
    try std.testing.expectEqual(.finished, try drive(allocator, io, clock, timer, invocation, .{ .millis = 0.125 }));
    invocation.key = "key-2";
    try std.testing.expectEqual(.finished, try drive(allocator, io, clock, timer, invocation, .{ .millis = 0.125 }));
    try std.testing.expectEqual(@as(usize, 4), fixture.arms);
}

test "Sleep refuses ambiguous, non-finite and overflowing deadlines before arming" {
    const Fixture = struct {
        fn clock(_: ?*anyopaque, _: Io) Clock.Error!i64 {
            return latest_deadline - 1;
        }
        fn wait(_: ?*anyopaque, _: Allocator, _: Io, _: Deadline) Timer.Error!Timer.Status {
            return error.InvalidTimerState;
        }
    };
    const clock: Clock = .{ .context = null, .now_ms = Fixture.clock };
    const timer: Timer = .{ .context = null, .wait = Fixture.wait };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const invocation: Invocation = .{ .flow = "batch", .execution = "run-1", .key = null };
    var ambiguous = try drive(allocator, io, clock, timer, invocation, .{ .millis = 0, .until = 0 });
    defer ambiguous.deinit(allocator);
    try std.testing.expectEqual(.ambiguous_deadline, ambiguous.failed.code);
    var missing = try drive(allocator, io, clock, timer, invocation, .{});
    defer missing.deinit(allocator);
    try std.testing.expectEqual(.missing_deadline, missing.failed.code);
    var past_limit = try drive(allocator, io, clock, timer, invocation, .{ .millis = 2 });
    defer past_limit.deinit(allocator);
    try std.testing.expectEqual(.invalid_deadline, past_limit.failed.code);
    try std.testing.expect(std.mem.endsWith(u8, past_limit.failed.message, "9007199254740991, the latest epoch millisecond a durable timer records."));
    var nan = try drive(allocator, io, clock, timer, invocation, .{ .until = std.math.nan(f64) });
    defer nan.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, nan.failed.message, "until NaN") != null);
    try std.testing.expectEqual(.finished, try drive(allocator, io, clock, timer, invocation, .{ .until = -5 }));
    try std.testing.expectError(error.MissingInvocationKey, drive(allocator, io, clock, timer, invocation, .{ .millis = 1 }));
}
