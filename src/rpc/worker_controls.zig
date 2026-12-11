//! Worker action eligibility shared across host adapters.
const std = @import("std");

pub const Status = enum { requested, queued, running, waiting, parked, done, failed, cancelled };
pub const Action = enum { stop, retry, model, wait, steer, thinking, @"resume", inspect, approval };

pub const Worker = struct {
    status: Status,
    failure_actions: []const []const u8 = &.{},
    live_model_switch: bool = false,
};

pub fn live(status: Status) bool {
    return switch (status) {
        .requested, .queued, .running, .waiting, .parked => true,
        .done, .failed, .cancelled => false,
    };
}

pub fn allowed(action: Action, worker: Worker) bool {
    const status = worker.status;
    return switch (action) {
        .stop => live(status),
        .retry => status == .failed or status == .cancelled,
        .model => status == .failed or (worker.live_model_switch and (status == .running or status == .parked)),
        .wait => status == .failed and hasWait(worker.failure_actions),
        .steer => status == .running,
        .thinking => status == .running or status == .parked,
        .@"resume" => status == .waiting or status == .parked,
        .approval => status == .waiting,
        .inspect => true,
    };
}

fn hasWait(actions: []const []const u8) bool {
    for (actions) |action| if (std.mem.eql(u8, action, "wait")) return true;
    return false;
}

test "worker actions depend on status, advertised model support and explicit wait recovery" {
    const Row = struct { status: Status, unfinished: bool, switch_model: bool, actions: []const Action };
    const cases: []const Row = &.{
        .{ .status = .requested, .unfinished = true, .switch_model = false, .actions = &.{ .stop, .inspect } },
        .{ .status = .queued, .unfinished = true, .switch_model = false, .actions = &.{ .stop, .inspect } },
        .{ .status = .running, .unfinished = true, .switch_model = true, .actions = &.{
            .stop, .steer, .thinking, .inspect,
        } },
        .{ .status = .waiting, .unfinished = true, .switch_model = false, .actions = &.{
            .stop, .@"resume", .inspect, .approval,
        } },
        .{ .status = .parked, .unfinished = true, .switch_model = true, .actions = &.{
            .stop, .thinking, .@"resume", .inspect,
        } },
        .{ .status = .done, .unfinished = false, .switch_model = false, .actions = &.{.inspect} },
        .{ .status = .failed, .unfinished = false, .switch_model = true, .actions = &.{ .retry, .model, .inspect } },
        .{ .status = .cancelled, .unfinished = false, .switch_model = false, .actions = &.{ .retry, .inspect } },
    };
    for (cases) |case| {
        try std.testing.expectEqual(case.unfinished, live(case.status));
        for (std.enums.values(Action)) |action| {
            const expected = std.mem.findScalar(Action, case.actions, action) != null;
            try std.testing.expectEqual(expected, allowed(action, .{ .status = case.status }));
        }
        const opted_in: Worker = .{ .status = case.status, .live_model_switch = true, .failure_actions = &.{"wait"} };
        try std.testing.expectEqual(case.switch_model, allowed(.model, opted_in));
        try std.testing.expectEqual(case.status == .failed, allowed(.wait, opted_in));
    }
    try std.testing.expect(!allowed(.wait, .{ .status = .failed, .failure_actions = &.{"retry"} }));
}
