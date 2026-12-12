//! Connects the native scheduler to its owner-fenced SQL plan and source world.
const std = @import("std");
const capability = @import("../capability.zig");
const plan = @import("../plan.zig");
const scheduler = @import("plan_scheduler.zig");
const commit = @import("plan_merge_commit.zig");
const graph = @import("plan_merge_graph.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub fn service(adapter: *commit.Adapter) scheduler.Evolution {
    return .{ .context = adapter, .list = list, .open = open, .intend = intend, .commit = append };
}

fn identity(run: scheduler.RunIdentity) scheduler.Error!commit.Identity {
    return .{
        .run_id = run.run_id,
        .plan_id = run.plan_id,
        .base_digest = run.base_key orelse return error.InvalidPlan,
        .environment = run.environment,
        .owner = run.owner,
        .source_id = run.source_id,
    };
}

fn list(context: ?*anyopaque, arena: Allocator, _: Io, run: scheduler.RunIdentity) scheduler.Error![]const graph.Decision {
    const adapter: *commit.Adapter = @ptrCast(@alignCast(context orelse return error.PlanEvolutionFailed));
    return adapter.list(arena, try identity(run)) catch |err| map(err);
}

fn open(context: ?*anyopaque, allocator: Allocator, io: Io, run: scheduler.RunIdentity, compiled: plan.Plan, authority: ?*const capability.CapabilitySet) scheduler.Error!void {
    const adapter: *commit.Adapter = @ptrCast(@alignCast(context orelse return error.PlanEvolutionFailed));
    adapter.open(allocator, io, try identity(run), compiled, authority) catch |err| return map(err);
}

fn intend(context: ?*anyopaque, arena: Allocator, io: Io, run: scheduler.RunIdentity, intent: graph.Intent) scheduler.Error!graph.Intent {
    const adapter: *commit.Adapter = @ptrCast(@alignCast(context orelse return error.PlanEvolutionFailed));
    return adapter.intend(arena, io, try identity(run), intent) catch |err| map(err);
}

fn append(
    context: ?*anyopaque,
    allocator: Allocator,
    io: Io,
    run: scheduler.RunIdentity,
    current: plan.Plan,
    intent: graph.Intent,
    prepared: graph.Prepared,
    authority: ?*const capability.CapabilitySet,
) scheduler.Error!void {
    const adapter: *commit.Adapter = @ptrCast(@alignCast(context orelse return error.PlanEvolutionFailed));
    adapter.commit(allocator, io, try identity(run), current, intent, prepared, authority) catch |err| return map(err);
}

fn map(err: commit.Error) scheduler.Error {
    return switch (err) {
        error.OutOfMemory, error.CorruptState, error.InvalidPlan, error.PlanChanged, error.BoundaryUnavailable, error.InvalidBoundary, error.KeyUncomputable, error.ElaborationFailed => |specific| specific,
        error.Canceled, error.FenceLost => error.Canceled,
        error.IncompatibleState => error.PlanChanged,
        else => error.PlanEvolutionFailed,
    };
}
