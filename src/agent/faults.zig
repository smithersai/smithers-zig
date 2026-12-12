//! Stable fault rows owned by agent admission, budget and guard boundaries.
const faults = @import("../flow_fault.zig");
const evaluator = @import("../model/evaluator.zig");

pub fn register(registry: *faults.Registry) faults.Error!void {
    const seats = [_]faults.Code{
        .{ .name = "interrupted", .class = .infra },
        .{ .name = "no_candidates", .class = .factory },
    } ++ evaluator.fault_rows;
    try registry.register(.{ .tag = "@smthrs/agent/Seat/SeatUnresolved", .table = .{ .whole = .user } });
    try registry.register(.{ .tag = "@smthrs/agent/Seat/SeatUnrouted", .field = "reason", .table = .{ .codes = &seats } });
    for ([_]faults.Registration{
        .{ .tag = "flows/agent/BudgetExceeded", .table = .{ .whole = .policy } },
        .{ .tag = "flows/agent/Skipped", .table = .{ .whole = .policy } },
        .{ .tag = "flows/agent/BudgetConfigurationError", .table = .{ .whole = .bug } },
        .{ .tag = "flows/agent/BudgetAccountingUnavailable", .table = .{ .whole = .infra } },
        .{ .tag = "flows/agent/Timeout", .table = .{ .whole = .policy } },
        .{ .tag = "flows/agent/RunawayGuard/Stopped", .table = .{ .whole = .policy } },
        .{ .tag = "flows/agent/RunawayGuard/CallLimit", .table = .{ .whole = .policy } },
        .{ .tag = "FramesExhausted", .table = .{ .whole = .factory } },
    }) |row| try registry.register(row);
}
