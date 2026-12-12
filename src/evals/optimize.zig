//! Sequential prompt optimization over a fixed, injected evaluation suite.
const std = @import("std");
const clone = @import("../json_clone.zig");
const scorers = @import("../scorers.zig");
const common = @import("common.zig");
const model = @import("model.zig");
const suite = @import("suite.zig").Module(scorers);
const runner = @import("runner.zig");

const Allocator = common.Allocator;
const Io = std.Io;
pub const Error = runner.Error;
pub const meanScore = model.meanScore;
pub const OnMaxReached = enum { return_best, fail };
pub const Status = enum { Converged, Exhausted };

pub const CandidateAttempt = struct {
    iteration: usize,
    prompt: []const u8,
    score: f64,
    run: model.RunResult,
};

pub const ProposeContext = struct {
    best_prompt: []const u8,
    best_score: f64,
    current_prompt: []const u8,
    current_score: f64,
    current_run: model.RunResult,
    history: []const CandidateAttempt,
    iteration: usize,
};

pub const Result = struct {
    status: Status,
    best_prompt: []const u8,
    best_score: f64,
    best_run: model.RunResult,
    history: []const CandidateAttempt,
};

pub const Options = struct {
    suite: suite.Suite,
    initial_prompt: []const u8,
    max_iterations: usize,
    target_score: ?f64 = null,
    on_max_reached: OnMaxReached = .return_best,
    run_id_prefix: []const u8,
    at: []const u8,
};

pub const ExecutorFactory = struct {
    context: ?*anyopaque,
    bind: *const fn (?*anyopaque, Allocator, Io, []const u8) Error!common.Result(model.CaseExecutor),
};

pub const Proposer = struct {
    context: ?*anyopaque,
    propose: *const fn (?*anyopaque, Allocator, Io, ProposeContext) Error!common.Result([]const u8),
};

pub const Services = struct {
    factory: ExecutorFactory,
    proposer: Proposer,
    scoring: scorers.Scoring.Services,
    scorer: ?runner.ScoreRunner = null,
    tracing: ?runner.Tracing = null,
};

pub const Owned = struct {
    arena: *std.heap.ArenaAllocator,
    runs: std.ArrayList(common.Owned(model.RunResult)) = .empty,
    result: common.Result(Result) = undefined,

    pub fn deinit(owned: *Owned) void {
        for (owned.runs.items) |*run_result| run_result.deinit();
        const allocator = owned.arena.child_allocator;
        owned.arena.deinit();
        allocator.destroy(owned.arena);
        owned.* = undefined;
    }
};

/// The resulting owner retains every completed attempt and its observations.
pub fn run(allocator: Allocator, io: Io, services: Services, options: Options) Error!Owned {
    const storage = try allocator.create(std.heap.ArenaAllocator);
    storage.* = .init(allocator);
    var owned: Owned = .{ .arena = storage };
    errdefer owned.deinit();
    const arena = storage.allocator();
    try io.checkCancel();
    if (validate(options)) |failure| {
        owned.result = .{ .refused = failure };
        return owned;
    }
    var history: std.ArrayList(CandidateAttempt) = .empty;
    var prompt: []const u8 = try arena.dupe(u8, options.initial_prompt);
    var best: usize = 0;
    var iteration: usize = 1;
    while (true) : (iteration += 1) {
        try io.checkCancel();
        const index = iteration - 1;
        const run_id = try std.fmt.allocPrint(arena, "{s}-{d}", .{ options.run_id_prefix, iteration });
        const bound = try services.factory.bind(services.factory.context, arena, io, prompt);
        const executor = switch (bound) {
            .ok => |executor| executor,
            .refused => |failure| {
                owned.result = .{ .refused = try copyFailure(allocator, arena, failure) };
                return owned;
            },
        };
        var evaluation = try runner.run(allocator, io, .{
            .executor = executor,
            .scorer = services.scorer,
            .scoring = services.scoring,
            .tracing = services.tracing,
        }, options.suite, .{ .run_id = run_id, .at = options.at });
        owned.runs.append(arena, evaluation) catch |err| {
            evaluation.deinit();
            return err;
        };
        const result = switch (evaluation.result) {
            .ok => |result| result,
            .refused => |failure| {
                owned.result = .{ .refused = failure };
                return owned;
            },
        };
        const score = meanScore(result) orelse {
            owned.result = .{ .refused = common.errorAt(.no_scores, try std.fmt.allocPrint(arena, "Iteration {d} produced no scored observations", .{iteration}), null) };
            return owned;
        };
        const current: CandidateAttempt = .{ .iteration = iteration, .prompt = prompt, .score = score, .run = result };
        try history.append(arena, current);
        if (index == 0 or score > history.items[best].score) best = index;
        const leader = history.items[best];
        const converged = if (options.target_score) |target| score >= target else false;
        if (converged or iteration == options.max_iterations) {
            owned.result = try settle(arena, options, leader, history.items, converged);
            return owned;
        }

        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        const next = try services.proposer.propose(services.proposer.context, scratch, io, .{
            .best_prompt = leader.prompt,
            .best_score = leader.score,
            .current_prompt = current.prompt,
            .current_score = current.score,
            .current_run = current.run,
            .history = try scratch.dupe(CandidateAttempt, history.items),
            .iteration = iteration,
        });
        switch (next) {
            .ok => |candidate| prompt = try arena.dupe(u8, candidate),
            .refused => |failure| {
                owned.result = .{ .refused = try copyFailure(allocator, arena, failure) };
                return owned;
            },
        }
    }
}

fn validate(options: Options) ?common.EvalError {
    if (options.max_iterations == 0 or options.max_iterations > (1 << 53) - 1)
        return invalid("maxIterations", "maxIterations must be a positive safe integer");
    if (options.target_score) |target| {
        if (!common.validScore(target)) return invalid("targetScore", "targetScore must be finite and between 0 and 1");
    }
    if (options.on_max_reached == .fail and options.target_score == null)
        return invalid("onMaxReached", "onMaxReached 'fail' requires a targetScore");
    const prompt: []const u8 = common.trim(options.initial_prompt) orelse "";
    if (prompt.len == 0) return invalid("initialPrompt", "initialPrompt must be non-empty");
    const prefix: []const u8 = common.trim(options.run_id_prefix) orelse "";
    if (prefix.len == 0) return invalid("runIdPrefix", "runIdPrefix must be non-empty");
    return null;
}

fn invalid(comptime option: []const u8, message: []const u8) common.EvalError {
    return common.errorAt(.invalid_run_options, message, "options." ++ option);
}

fn settle(arena: Allocator, options: Options, best: CandidateAttempt, history: []const CandidateAttempt, converged: bool) Allocator.Error!common.Result(Result) {
    if (!converged and options.on_max_reached == .fail) {
        if (options.target_score) |target| {
            const message = try std.fmt.allocPrint(
                arena,
                "Best score {s} fell short of targetScore {s} after {d} iterations",
                .{ try common.numberText(arena, best.score), try common.numberText(arena, target), history.len },
            );
            return .{ .refused = common.errorAt(.target_not_reached, message, null) };
        }
    }
    return .{ .ok = .{
        .status = if (converged) .Converged else .Exhausted,
        .best_prompt = best.prompt,
        .best_score = best.score,
        .best_run = best.run,
        .history = history,
    } };
}

fn copyFailure(allocator: Allocator, arena: Allocator, original: common.EvalError) Allocator.Error!common.EvalError {
    return .{
        .code = original.code,
        .message = try arena.dupe(u8, original.message),
        .path = if (original.path) |path| try arena.dupe(u8, path) else null,
        .cause = if (original.cause) |cause| clone.copy(arena, allocator, cause) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidData => .{ .string = "[REDACTED]" },
        } else null,
    };
}

test "eval optimizer retains the first best candidate and stops before another proposal" {
    const Fixture = struct {
        target: model.Target,
        binds: usize = 0,
        proposals: usize = 0,
        refusal: bool = false,

        const Candidate = struct { target: model.Target, prompt: []const u8 };

        fn bind(context: ?*anyopaque, allocator: Allocator, _: Io, prompt: []const u8) Error!common.Result(model.CaseExecutor) {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            fixture.binds += 1;
            const candidate = try allocator.create(Candidate);
            candidate.* = .{ .target = fixture.target, .prompt = prompt };
            return .{ .ok = .{ .context = candidate, .run = execute } };
        }

        fn execute(context: ?*anyopaque, _: Allocator, _: Io, _: model.Case) common.Error!common.Result(model.Execution) {
            const candidate: *const Candidate = @ptrCast(@alignCast(context orelse return error.Canceled));
            const score: f64 = if (std.mem.eql(u8, candidate.prompt, "first")) 0.25 else 0.75;
            return .{ .ok = .{ .output = .{ .float = score }, .step_key = "step", .latency_ms = 1, .target = candidate.target } };
        }

        fn grade(_: ?*anyopaque, _: Allocator, _: Io, input: scorers.Input) common.Error!scorers.Outcome {
            return .{ .scored = .{ .score = if (input.output == .float) input.output.float else 0 } };
        }

        fn propose(context: ?*anyopaque, allocator: Allocator, _: Io, state: ProposeContext) Error!common.Result([]const u8) {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            fixture.proposals += 1;
            if (fixture.refusal) return .{ .refused = common.errorAt(.executor, try allocator.dupe(u8, "proposer unavailable"), null) };
            if (state.history.len != state.iteration or
                !std.mem.eql(u8, state.history[state.iteration - 1].run.run_id, state.current_run.run_id) or
                !std.mem.eql(u8, state.history[state.iteration - 1].prompt, state.current_prompt))
            {
                return .{ .refused = common.errorAt(.invalid_run_options, "invalid proposer context", null) };
            }
            const prompt = if (state.iteration == 1) "candidate" else "tie";
            return .{ .ok = try allocator.dupe(u8, prompt) };
        }
    };
    const allocator = std.testing.allocator;
    var token: u8 = 0;
    var fixture: Fixture = .{ .target = .{ .name = "target", .identity = &token } };
    const scorer = try scorers.make(allocator, .standard, .{
        .declaration = .{ .id = "measure", .version = "1" },
        .score = .{ .context = null, .score = Fixture.grade },
    });
    var admitted = try suite.make(allocator, .{
        .name = "fixtures",
        .concurrency = 1,
        .cases = &.{.{ .name = "one", .input = .null }},
        .bindings = &.{.{ .scorer = scorer, .applies_to = fixture.target }},
    });
    defer admitted.deinit();
    const services: Services = .{
        .factory = .{ .context = &fixture, .bind = Fixture.bind },
        .proposer = .{ .context = &fixture, .propose = Fixture.propose },
        .scoring = .{ .store = .noop, .redactor = .structural },
    };
    var options: Options = .{
        .suite = admitted.result.ok,
        .initial_prompt = "first",
        .max_iterations = 3,
        .run_id_prefix = "a",
        .target_score = 0.75,
        .at = "2026-01-01T00:00:00.000Z",
    };

    var converged = try run(allocator, std.testing.io, services, options);
    defer converged.deinit();
    try std.testing.expectEqual(.Converged, converged.result.ok.status);
    try std.testing.expectEqual(@as(f64, 0.75), converged.result.ok.best_score);
    try std.testing.expectEqualStrings("candidate", converged.result.ok.best_prompt);
    try std.testing.expectEqualStrings("a-2", converged.result.ok.best_run.run_id);
    try std.testing.expectEqualStrings("a-1", converged.result.ok.history[0].run.run_id);
    try std.testing.expectEqual(@as(usize, 2), fixture.binds);
    try std.testing.expectEqual(@as(usize, 1), fixture.proposals);

    options.target_score = 0.9;
    var exhausted = try run(allocator, std.testing.io, services, options);
    defer exhausted.deinit();
    try std.testing.expectEqual(.Exhausted, exhausted.result.ok.status);
    try std.testing.expectEqualStrings("candidate", exhausted.result.ok.best_prompt);
    try std.testing.expectEqualStrings("a-2", exhausted.result.ok.best_run.run_id);
    try std.testing.expectEqualStrings("a-3", exhausted.result.ok.history[2].run.run_id);
    try std.testing.expectEqualStrings("tie", exhausted.result.ok.history[2].prompt);
    try std.testing.expectEqual(@as(f64, 0.75), exhausted.result.ok.history[2].score);
    try std.testing.expectEqual(@as(usize, 5), fixture.binds);
    try std.testing.expectEqual(@as(usize, 3), fixture.proposals);

    options.on_max_reached = .fail;
    var failed = try run(allocator, std.testing.io, services, options);
    defer failed.deinit();
    try std.testing.expectEqual(.target_not_reached, failed.result.refused.code);
    try std.testing.expectEqualStrings("Best score 0.75 fell short of targetScore 0.9 after 3 iterations", failed.result.refused.message);

    fixture.refusal = true;
    var proposal_failed = try run(allocator, std.testing.io, services, options);
    defer proposal_failed.deinit();
    try std.testing.expectEqual(.executor, proposal_failed.result.refused.code);
    try std.testing.expectEqualStrings("proposer unavailable", proposal_failed.result.refused.message);

    options.on_max_reached = .return_best;
    options.target_score = 0;
    const before_zero = fixture.proposals;
    var zero = try run(allocator, std.testing.io, services, options);
    defer zero.deinit();
    try std.testing.expectEqual(.Converged, zero.result.ok.status);
    try std.testing.expectEqual(@as(usize, 1), zero.result.ok.history.len);
    try std.testing.expectEqual(before_zero, fixture.proposals);

    options.suite.bindings = &.{};
    var ungraded = try run(allocator, std.testing.io, services, options);
    defer ungraded.deinit();
    try std.testing.expectEqual(.no_scores, ungraded.result.refused.code);
    try std.testing.expectEqualStrings("Iteration 1 produced no scored observations", ungraded.result.refused.message);
    try std.testing.expectEqual(before_zero, fixture.proposals);

    options.max_iterations = 0;
    const before_invalid = fixture.binds;
    var invalid_limit = try run(allocator, std.testing.io, services, options);
    defer invalid_limit.deinit();
    try std.testing.expectEqual(.invalid_run_options, invalid_limit.result.refused.code);
    try std.testing.expectEqualStrings("options.maxIterations", invalid_limit.result.refused.path.?);
    try std.testing.expectEqual(before_invalid, fixture.binds);
}
