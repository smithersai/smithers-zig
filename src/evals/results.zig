//! Folds ordered trial batches into the fixed-suite result shape.
const std = @import("std");
const common = @import("common.zig");
const model = @import("model.zig");
const trials = @import("trials.zig");
const suite = @import("suite.zig");
const Allocator = common.Allocator;

pub const Options = struct { run_id: []const u8, suite_name: []const u8, k: usize = 1 };

/// Each input batch is one trial in declaration order. Evidence in the result borrows from the batches.
pub fn assemble(
    arena: Allocator,
    options: Options,
    batches: []const []const model.CaseResult,
) Allocator.Error!common.Result(model.RunResult) {
    const id = common.trim(options.run_id) orelse "";
    if (id.len == 0) {
        return invalid(.invalid_run_options, "Deterministic runs require a non-empty runId", "options.runId");
    }
    if (batches.len == 0 or batches.len > suite.limits.trials) {
        return invalid(.invalid_trials, "trials must be an integer from 1 to 1000", "options.trials");
    }
    if (options.k == 0 or options.k > batches.len) {
        return invalid(.invalid_trials, "k must be an integer from 1 to trials", "options.k");
    }
    const first = batches[0];
    for (batches[1..]) |batch| {
        if (batch.len != first.len) return invalid(.scorer_protocol, "Trial case counts differ", "cases");
        for (first, batch) |prior, current| {
            if (!std.mem.eql(u8, prior.case_name, current.case_name)) {
                return invalid(.scorer_protocol, "Trial cases must stay in declaration order", "cases");
            }
        }
    }
    const cases = try arena.alloc(model.CaseResult, first.len);
    var aggregate_cases: std.ArrayList(trials.Case) = .empty;
    var all: std.ArrayList(model.Observation) = .empty;
    for (first, cases, 0..) |original, *out, index| {
        var case_observations: std.ArrayList(model.Observation) = .empty;
        var outcomes: std.ArrayList(bool) = .empty;
        var first_error: ?common.EvalError = null;
        var unbound = false;
        for (batches) |batch| {
            const attempt = batch[index];
            if (first_error == null) first_error = attempt.failure;
            unbound = unbound or attempt.ungraded == .unbound;
            for (attempt.observations) |*observation| {
                var retained = observation.*;
                retained.origin = observation.reference();
                try case_observations.append(arena, retained);
            }
            if (attempt.ungraded == .sampled_out) continue;
            try outcomes.append(arena, passed(attempt));
        }
        const summarized = if (outcomes.items.len > 0) blk: {
            try aggregate_cases.append(arena, .{ .name = original.case_name, .outcomes = outcomes.items });
            break :blk trials.summarize(outcomes.items, @min(options.k, outcomes.items.len)) catch {
                return invalid(.invalid_trials, "A counted trial has no outcomes", "cases");
            };
        } else null;
        const observations = try case_observations.toOwnedSlice(arena);
        try all.appendSlice(arena, observations);
        out.* = .{
            .case_name = original.case_name,
            .execution = original.execution,
            .failure = first_error,
            .observations = observations,
            .ungraded = if (unbound) .unbound else if (summarized == null) .sampled_out else null,
            .trials_summary = summarized,
        };
    }
    const summary = try trials.aggregate(arena, aggregate_cases.items, options.k);
    return switch (summary) {
        .refused => |failure| .{ .refused = failure },
        .ok => |value| .{ .ok = .{
            .run_id = options.run_id,
            .suite = options.suite_name,
            .cases = cases,
            .observations = try all.toOwnedSlice(arena),
            .trials_summary = value,
            .k = options.k,
        } },
    };
}

fn passed(attempt: model.CaseResult) bool {
    if (attempt.failure != null or attempt.observations.len == 0) return false;
    for (attempt.observations) |observation| if (observation.value() != 1) return false;
    return true;
}

fn invalid(comptime code: common.Code, message: []const u8, path: []const u8) common.Result(model.RunResult) {
    return .{ .refused = common.errorAt(code, message, path) };
}
