//! An authored action may retry explicit infrastructure interrupt markers
//! inside one durable attempt.
const std = @import("std");
const engine = @import("engine.zig");
const wire = @import("plan/wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const InfraInterrupt = struct {
    pub const tag = "@smthrs/flow/InfraInterrupt";
    pub const code = "infra_interrupt";
    reason: ?Json = null,

    pub fn document(marker: InfraInterrupt, arena: Allocator) Allocator.Error!Json {
        var value = try wire.object(arena, &.{
            .{ .name = "_tag", .value = wire.str(tag) },
            .{ .name = "code", .value = wire.str(code) },
        });
        errdefer value.object.deinit(arena);
        if (marker.reason) |reason| try value.object.put(arena, "reason", reason);
        return value;
    }

    fn matches(value: Json) bool {
        if (value != .object) return false;
        const name = value.object.get("_tag") orelse return false;
        return name == .string and std.mem.eql(u8, name.string, tag);
    }
};

pub const InfraInterruptRetriesExhausted = struct {
    pub const tag = "@smthrs/flow/InfraInterruptRetriesExhausted";
    pub const code = "infra_interrupt_retries_exhausted";

    action_name: []const u8,
    attempts: u53,
    interrupt: Json,

    pub fn document(exhausted: InfraInterruptRetriesExhausted, arena: Allocator) Allocator.Error!Json {
        const message = try std.fmt.allocPrint(arena, "Action \"{s}\" infrastructure interrupt retry attempts exhausted after {d} attempts.", .{ exhausted.action_name, exhausted.attempts });
        errdefer arena.free(message);
        return wire.object(arena, &.{
            .{ .name = "_tag", .value = wire.str(tag) },
            .{ .name = "code", .value = wire.str(code) },
            .{ .name = "actionName", .value = wire.str(exhausted.action_name) },
            .{ .name = "attempts", .value = .{ .integer = exhausted.attempts } },
            .{ .name = "interrupt", .value = exhausted.interrupt },
            .{ .name = "message", .value = wire.str(message) },
        });
    }
};

pub const Policy = union(enum) {
    recurs: u53,
    spaced: Io.Duration,
    custom: Driver,

    pub const Step = struct { attempts: u53, elapsed: Io.Duration, failure: Json };
    pub const Driver = struct {
        context: ?*anyopaque,
        next: *const fn (?*anyopaque, Allocator, Io, Step) engine.RuntimeError!?Io.Duration,
    };

    pub fn valid(policy: Policy) bool {
        return policy != .spaced or policy.spaced.nanoseconds >= 0;
    }

    fn delay(policy: Policy, allocator: Allocator, io: Io, step: Step) engine.RuntimeError!?Io.Duration {
        return switch (policy) {
            .recurs => |times| if (step.attempts <= times) .zero else null,
            .spaced => |duration| duration,
            .custom => |driver| driver.next(driver.context, allocator, io, step),
        };
    }
};

/// The engine bounds this entire loop as one attempt. The callback keeps its
/// invocation identity, attempt number, and heartbeat through each retry.
pub fn run(arena: Allocator, io: Io, name: []const u8, policy: Policy, work: anytype, args: anytype) engine.RuntimeError!engine.ActionOutcome {
    if (!policy.valid()) return error.InvalidInterruptRetrySchedule;
    var attempts: u53 = 0;
    var started: ?Io.Timestamp = null;
    while (true) {
        try io.checkCancel();
        const outcome = try @call(.auto, work, args);
        if (outcome != .failure) return outcome;
        attempts += 1;
        const now = Io.Clock.awake.now(io);
        const first = started orelse now;
        started = first;
        const delay = if (attempts == std.math.maxInt(u53)) null else try policy.delay(arena, io, .{
            .attempts = attempts,
            .elapsed = first.durationTo(now),
            .failure = outcome.failure,
        });
        // Effect's Schedule.while samples the schedule before its predicate.
        if (!InfraInterrupt.matches(outcome.failure)) return outcome;
        const wait = delay orelse {
            const exhausted: InfraInterruptRetriesExhausted = .{ .action_name = name, .attempts = attempts, .interrupt = outcome.failure };
            return .{ .defect = try exhausted.document(arena) };
        };
        if (wait.nanoseconds < 0) return error.InvalidInterruptRetrySchedule;
        if (wait.nanoseconds != 0) try Io.sleep(io, wait, .awake);
    }
}

test {
    _ = @import("action_infra_interrupt_conformance.zig");
}
