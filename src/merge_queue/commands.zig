//! Reconciliations implied by a queue position.
const std = @import("std");
const model = @import("model.zig");
const policy = @import("policy.zig");
const target = @import("target.zig");
const predict = @import("predict.zig");
const Allocator = std.mem.Allocator;

pub const Job = struct {
    run: model.Id,
    from: model.Natural,
    tree: model.Tree,
    checks: []const model.Id,
    eta: model.Natural,
};

pub const Commands = struct {
    settled: model.Natural,
    advance: ?target.Advance,
    jobs: []const Job,
    briefs: []const policy.FixBrief,
};

pub fn commands(
    arena: Allocator,
    config: model.Config,
    state: model.State,
    settled: model.Natural,
) model.Error!Commands {
    var estimates = try predict.Estimates.init(arena, config, state.history);
    defer estimates.deinit();
    var jobs: std.ArrayList(Job) = .empty;
    for (state.runs) |run| {
        if (!policy.wantsCi(config, state, run)) continue;
        const checks = try estimates.remaining(arena, config, run.results);
        const eta = if (checks.len == 0) 0 else estimates.estimate(checks[0]);
        try jobs.append(arena, .{
            .run = run.id,
            .from = settled,
            .tree = try run.parts().copy(arena),
            .checks = checks,
            .eta = eta,
        });
    }
    return .{
        .settled = settled,
        .advance = try target.desiredAdvance(arena, config, state),
        .jobs = try jobs.toOwnedSlice(arena),
        .briefs = try policy.fixBriefs(arena, state),
    };
}
