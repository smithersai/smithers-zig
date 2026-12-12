//! Batches the scorers selected by target identity and replay-stable sampling.
const std = @import("std");
const bounds = @import("../action_bounds.zig");
const clone = @import("../json_clone.zig");
const journal = @import("../journal.zig");
const scorers = @import("../scorers.zig");
const scoring = scorers.Scoring;
const store = scorers.ScoreStore;
const scrub = @import("../scorers/score_observation.zig");
const common = @import("common.zig");
const model = @import("model.zig");
const suites = @import("suite.zig").Module(scorers);
const protocol = @import("score_protocol.zig");

const Allocator = common.Allocator;
const Io = std.Io;
const Error = common.Error || Io.ConcurrentError || error{EvalDeadlineFailed};
const Observations = common.Result([]const store.Observation);
pub const Context = struct {
    at: []const u8,
    millis: i64,
    run_id: []const u8,
    sample: []const u8,
    timeout_ms: ?u64,
    override: ?ScoreRunner,
};

pub const ScoreRunner = union(enum) {
    inline_store: scoring.Services,
    unavailable,
    correlated: Correlated,
    order_only: OrderOnly,

    pub const Correlated = struct {
        context: ?*anyopaque,
        run: *const fn (?*anyopaque, Allocator, Io, []const scoring.Job, scoring.Options) Error!common.Result([]const protocol.BatchResult),
    };
    pub const OrderOnly = struct {
        context: ?*anyopaque,
        run: *const fn (?*anyopaque, Allocator, Io, []const scoring.Job, scoring.Options) Error!common.Result([]const ?store.Observation),
    };
};

const Pending = struct {
    job: scoring.Job,
    request: protocol.Request,
    case_index: usize,
};

pub fn scoreTrial(allocator: Allocator, arena: Allocator, io: Io, runner: ScoreRunner, redactor: journal.Redactor, suite: suites.Suite, context: Context, cases: []model.CaseResult) Error!?common.EvalError {
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    var pending: std.ArrayList(Pending) = .empty;
    defer pending.deinit(scratch);
    for (cases, suite.cases, 0..) |*result, case_, index| {
        const execution = result.execution orelse continue;
        var bound = false;
        var selected = false;
        for (suite.bindings, 0..) |binding, binding_index| {
            if (!binding.applies_to.same(execution.target)) continue;
            bound = true;
            const key = &binding.scorer.scorer_key;
            const included = binding.sampling.decide(execution.step_key, key) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |cause| return cause,
                else => {
                    const label = try common.label(arena, key, binding.scorer.name);
                    const message = try std.fmt.allocPrint(arena, "Invalid sampling policy for scorer {s}", .{label});
                    const path = try std.fmt.allocPrint(arena, "bindings[{d}].sampling", .{binding_index});
                    return common.errorAt(.invalid_suite, message, path);
                },
            };
            if (!included) continue;
            selected = true;
            const captured = try scratch.create(Evaluation);
            captured.* = .{
                .allocator = allocator,
                .scorer = binding.scorer,
                .case_ = case_,
                .execution = execution,
                .binding = binding,
                .timeout_ms = context.timeout_ms,
            };
            var digits: [24]u8 = undefined;
            const ordinal = std.fmt.bufPrint(&digits, "{d}", .{pending.items.len}) catch return error.OutOfMemory;
            const identity = try common.tupleKey(scratch, &.{
                suite.name, context.run_id, context.sample, case_.name, execution.step_key, key, ordinal,
            });
            // The scorer key is inline in the captured binding. Never retain
            // the address of the per-iteration value above.
            const scorer_key = &captured.scorer.scorer_key;
            try pending.append(scratch, .{
                .case_index = index,
                .request = .{
                    .identity = identity,
                    .case_name = case_.name,
                    .scorer_name = binding.scorer.name,
                    .target_step_key = execution.step_key,
                    .scorer_key = scorer_key,
                },
                .job = .{
                    .identity = identity,
                    .at = context.millis,
                    .observation = .{ .target_step_key = execution.step_key, .scorer_key = scorer_key },
                    .evaluate = .{ .context = captured, .score = Evaluation.invoke },
                },
            });
        }
        if (!selected) result.ungraded = if (bound) .sampled_out else .unbound;
    }
    if (pending.items.len == 0) return null;
    const requests = try scratch.alloc(protocol.Request, pending.items.len);
    const jobs = try scratch.alloc(scoring.Job, pending.items.len);
    for (pending.items, requests, jobs) |item, *request, *job| {
        request.* = item.request;
        job.* = item.job;
    }
    var inline_batch: ?scoring.Batch = null;
    defer if (inline_batch) |*batch| batch.deinit();
    const selected = try runBatch(allocator, scratch, io, runner, redactor, requests, jobs, suite.concurrency, &inline_batch);
    const values = switch (selected) {
        .ok => |observations| observations,
        .refused => |failure| return copyFailure(arena, failure),
    };
    var offsets = try scratch.alloc(usize, cases.len + 1);
    @memset(offsets, 0);
    for (pending.items) |item| offsets[item.case_index + 1] += 1;
    for (offsets[1..], 0..) |*after, index| after.* += offsets[index];
    const all = try arena.alloc(model.Observation, pending.items.len);
    for (pending.items, values, all) |item, observed, *out| {
        out.* = try project(allocator, arena, item.request, observed, context.at);
        out.origin = out;
    }
    for (cases, 0..) |*case_, index| {
        case_.observations = all[offsets[index]..offsets[index + 1]];
    }
    return null;
}

fn copyFailure(arena: Allocator, failure: common.EvalError) Allocator.Error!?common.EvalError {
    return .{
        .code = failure.code,
        .message = try arena.dupe(u8, failure.message),
        .path = if (failure.path) |path| try arena.dupe(u8, path) else null,
    };
}

fn runBatch(allocator: Allocator, arena: Allocator, io: Io, runner: ScoreRunner, redactor: journal.Redactor, requests: []const protocol.Request, jobs: []const scoring.Job, concurrency: usize, inline_batch: *?scoring.Batch) Error!Observations {
    const options: scoring.Options = .{ .concurrency = concurrency };
    switch (runner) {
        .unavailable => return batchFailure(arena, redactor, jobs, common.errorAt(.scorer_unavailable, "No scorer batch runner is available", null)),
        .inline_store => |services| {
            inline_batch.* = try scoring.runBatchCorrelated(allocator, io, services, jobs, options);
            const outcomes = inline_batch.*.?.items;
            const rows = try arena.alloc(protocol.BatchResult, outcomes.len);
            for (outcomes, rows) |outcome, *row| {
                row.* = .{ .identity = outcome.identity, .observation = outcome.observation, .recorded = outcome.recorded };
            }
            return protocol.alignCorrelated(arena, requests, rows);
        },
        .correlated => |adapter| switch (try adapter.run(adapter.context, arena, io, jobs, options)) {
            .ok => |rows| return protocol.alignCorrelated(arena, requests, rows),
            .refused => |failure| return batchFailure(arena, redactor, jobs, failure),
        },
        .order_only => |adapter| {
            if (try protocol.beforeOrderOnly(arena, requests)) |failure| return .{ .refused = failure };
            switch (try adapter.run(adapter.context, arena, io, jobs, options)) {
                .ok => |rows| return protocol.alignOrderOnly(arena, requests, rows),
                .refused => |failure| return batchFailure(arena, redactor, jobs, failure),
            }
        },
    }
}

fn batchFailure(arena: Allocator, redactor: journal.Redactor, jobs: []const scoring.Job, failure: common.EvalError) Error!Observations {
    const raw = try std.fmt.allocPrint(arena, "Scorer execution was inconclusive: {s}: {s}", .{ common.EvalError.tag, failure.message });
    const reason = try scrub.redactReason(redactor, arena, raw);
    const rows = try arena.alloc(store.Observation, jobs.len);
    for (jobs, rows) |job, *row| {
        row.* = .{
            .target_step_key = job.observation.target_step_key,
            .scorer_key = job.observation.scorer_key,
            .at = job.at,
            .value = .{ .inconclusive = .{ .reason = reason, .code = .inconclusive } },
        };
    }
    return .{ .ok = rows };
}

const Evaluation = struct {
    allocator: Allocator,
    scorer: scorers.Scorer,
    case_: model.Case,
    execution: model.Execution,
    binding: suites.Binding,
    timeout_ms: ?u64,

    fn invoke(context: ?*anyopaque, arena: Allocator, io: Io) common.Error!scorers.Outcome {
        const evaluation: *const Evaluation = @ptrCast(@alignCast(context orelse return rejected(.inconclusive, "Scorer evaluation context is missing")));
        const result = bounds.run(io, .{ .attempt_ms = evaluation.timeout_ms }, execute, .{ evaluation, arena, io }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return rejected(.inconclusive, "Could not schedule the scorer deadline"),
        };
        return switch (result) {
            .complete => |body| body,
            .expired => |late| timeout: {
                if (late.body) |_| {} else |err| if (err == error.OutOfMemory) return err;
                const millis = evaluation.timeout_ms orelse return rejected(.inconclusive, "Scorer deadline is unavailable");
                const label = try common.label(arena, &evaluation.scorer.scorer_key, evaluation.scorer.name);
                const duration = try common.durationText(arena, millis);
                break :timeout rejected(.inconclusive, try std.fmt.allocPrint(arena, "Scorer {s} timed out after {s}", .{ label, duration }));
            },
        };
    }

    fn execute(evaluation: *const Evaluation, arena: Allocator, io: Io, _: bounds.Heartbeat) common.Error!scorers.Outcome {
        const cloned = evaluation.cloneInputs(arena) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidData => return rejected(.invalid_request, "Scorer input is not structured-cloneable"),
        };
        var run = try evaluation.scorer.score(evaluation.allocator, io, cloned);
        defer run.deinit();
        return switch (run.outcome) {
            .failed => |failure| rejected(failure.code, try arena.dupe(u8, failure.message)),
            .scored => |scored| .{ .scored = .{
                .score = scored.score,
                .reason = if (scored.reason) |reason| try arena.dupe(u8, reason) else null,
                .meta = if (scored.meta) |meta| clone.copy(arena, evaluation.allocator, meta) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => return rejected(.invalid_observation, "Score observation metadata is not structured-cloneable"),
                } else null,
            } },
        };
    }

    fn cloneInputs(evaluation: *const Evaluation, arena: Allocator) clone.Error!scorers.Input {
        const allocator = evaluation.allocator;
        const ground_truth = evaluation.binding.expected(evaluation.case_);
        return .{
            .input = try clone.copy(arena, allocator, evaluation.case_.input),
            .output = try clone.copy(arena, allocator, evaluation.execution.output),
            .ground_truth = if (ground_truth) |value| try clone.copy(arena, allocator, value) else null,
            .context = if (evaluation.binding.context) |value| try clone.copy(arena, allocator, value) else null,
            .latency_ms = evaluation.execution.latency_ms,
        };
    }
};

fn rejected(code: scorers.ScorerErrorCode, message: []const u8) scorers.Outcome {
    return .{ .failed = .{ .code = code, .message = message } };
}

fn project(allocator: Allocator, arena: Allocator, request: protocol.Request, observation: store.Observation, at: []const u8) Allocator.Error!model.Observation {
    return .{
        .case_name = try arena.dupe(u8, request.case_name),
        .scorer = try arena.dupe(u8, request.scorer_key),
        .scorer_name = if (request.scorer_name) |name| try arena.dupe(u8, name) else null,
        .step_key = try arena.dupe(u8, request.target_step_key),
        .at = at,
        .outcome = switch (observation.value) {
            .inconclusive => |failure| .{ .inconclusive = .{ .reason = if (failure.reason.len > 0)
                try boundedReason(arena, failure.reason)
            else
                try invalidReason(arena, request, "returned an inconclusive observation with no reason") } },
            .score => |grade| if (!common.validScore(grade.score)) invalid: {
                const value = try common.numberText(arena, grade.score);
                const message = try std.fmt.allocPrint(arena, "returned a score outside [0, 1]: {s}", .{value});
                break :invalid .{ .inconclusive = .{ .reason = try invalidReason(arena, request, message) } };
            } else .{ .score = .{
                .value = grade.score,
                .reason = if (grade.reason) |reason| try boundedReason(arena, reason) else null,
                .meta = if (grade.meta) |meta| clone.copy(arena, allocator, meta) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => .{ .string = "[REDACTED]" },
                } else null,
            } },
        },
    };
}

fn invalidReason(arena: Allocator, request: protocol.Request, message: []const u8) Allocator.Error![]const u8 {
    const label = try common.label(arena, request.scorer_key, request.scorer_name);
    return boundedReason(arena, try std.fmt.allocPrint(arena, "Scorer {s} {s}", .{ label, message }));
}

fn boundedReason(arena: Allocator, text: []const u8) Allocator.Error![]const u8 {
    var iter = (std.unicode.Utf8View.init(text) catch return "[REDACTED]").iterator();
    var units: usize = 0;
    while (true) {
        const start = iter.i;
        const point = iter.nextCodepoint() orelse return arena.dupe(u8, text);
        units += if (point > 0xffff) @as(usize, 2) else 1;
        if (units > 2048) return std.mem.concat(arena, u8, &.{ text[0..start], "[truncated]" });
    }
}
