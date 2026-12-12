//! An authored action may retry explicit infrastructure interrupt markers
//! inside one durable attempt.
const std = @import("std");
const engine = @import("engine.zig");
const json_clone = @import("json_clone.zig");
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
pub fn run(arena: Allocator, io: Io, name: []const u8, policy: Policy, work: anytype, context: ?*anyopaque, invocation: anytype) engine.RuntimeError!engine.ActionOutcome {
    if (!policy.valid()) return error.InvalidInterruptRetrySchedule;
    var scratch: std.heap.ArenaAllocator = .init(arena);
    defer scratch.deinit();
    const turn = scratch.allocator();
    var attempts: u53 = 0;
    var started: ?Io.Timestamp = null;
    while (true) {
        try io.checkCancel();
        const outcome = try work(context, turn, io, invocation);
        if (outcome != .failure) return detach(arena, turn, outcome);
        attempts += 1;
        const now = Io.Clock.awake.now(io);
        const first = started orelse now;
        started = first;
        const delay = if (attempts == std.math.maxInt(u53)) null else try policy.delay(turn, io, .{
            .attempts = attempts,
            .elapsed = first.durationTo(now),
            .failure = outcome.failure,
        });
        // Effect's Schedule.while samples the schedule before its predicate.
        if (!InfraInterrupt.matches(outcome.failure)) return detach(arena, turn, outcome);
        const wait = delay orelse {
            const interrupt = try clone(arena, turn, outcome.failure);
            const exhausted: InfraInterruptRetriesExhausted = .{ .action_name = name, .attempts = attempts, .interrupt = interrupt };
            return .{ .defect = try exhausted.document(arena) };
        };
        if (!scratch.reset(.retain_capacity)) return error.OutOfMemory;
        if (wait.nanoseconds < 0) return error.InvalidInterruptRetrySchedule;
        if (wait.nanoseconds != 0) try Io.sleep(io, wait, .awake);
    }
}

fn detach(arena: Allocator, scratch: Allocator, outcome: engine.ActionOutcome) engine.RuntimeError!engine.ActionOutcome {
    return switch (outcome) {
        .success => |value| .{ .success = try clone(arena, scratch, value) },
        .failure => |value| .{ .failure = try clone(arena, scratch, value) },
        .defect => |value| .{ .defect = try clone(arena, scratch, value) },
        .park => |waiting| .{ .park = .{
            .reason = try arena.dupe(u8, waiting.reason),
            .wakeAt = waiting.wakeAt,
            .token = if (waiting.token) |token| try arena.dupe(u8, token) else null,
            .request = if (waiting.request) |request| try arena.dupe(u8, request) else null,
        } },
    };
}

fn clone(arena: Allocator, scratch: Allocator, value: Json) engine.RuntimeError!Json {
    return json_clone.copy(arena, scratch, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidData => error.InvalidRunState,
    };
}

test {
    _ = @import("action_infra_interrupt_conformance.zig");
}
