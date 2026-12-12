//! Fixed-suite execution with injected targets and scoring batches.
const std = @import("std");
const calendar = @import("../triggers/calendar.zig");
const clone = @import("../json_clone.zig");
const bounds = @import("../action_bounds.zig");
const scorers = @import("../scorers.zig");
const common = @import("common.zig");
const model = @import("model.zig");
const suites = @import("suite.zig");
const assembly = @import("results.zig");
const scoring = @import("score_runner.zig");

const Allocator = common.Allocator;
const Io = std.Io;
const Json = common.Json;
const Suites = suites.Module(scorers);

pub const Error = common.Error || Io.ConcurrentError || error{EvalDeadlineFailed};
pub const ScoreRunner = scoring.ScoreRunner;
pub const Options = struct {
    run_id: []const u8,
    at: []const u8,
    sample_id: []const u8 = "default",
    trials: ?usize = null,
    k: usize = 1,
    case_timeout_ms: ?u64 = null,
    scorer: ?ScoreRunner = null,
};

pub const Services = struct {
    executor: model.CaseExecutor,
    scorer: ?ScoreRunner = null,
    scoring: scorers.Scoring.Services,
};

const Attempt = struct {
    trial: []model.CaseResult,
    arenas: []std.heap.ArenaAllocator,

    fn init(allocator: Allocator, count: usize) Allocator.Error!Attempt {
        const trial = try allocator.alloc(model.CaseResult, count);
        errdefer allocator.free(trial);
        const arenas = try allocator.alloc(std.heap.ArenaAllocator, count);
        for (arenas) |*arena| arena.* = .init(allocator);
        return .{ .trial = trial, .arenas = arenas };
    }

    fn deinit(attempt: Attempt, allocator: Allocator) void {
        for (attempt.arenas) |*arena| arena.deinit();
        allocator.free(attempt.arenas);
        allocator.free(attempt.trial);
    }
};

/// Injected services and allocator backing must support the suite's concurrency.
pub fn run(allocator: Allocator, io: Io, services: Services, suite: Suites.Suite, options: Options) Error!common.Owned(model.RunResult) {
    var owned = try common.Owned(model.RunResult).init(allocator);
    errdefer owned.deinit();
    const arena = owned.arena.allocator();
    const millis = try validate(arena, options, suite);
    const time = switch (millis) {
        .ok => |value| value,
        .refused => |failure| {
            owned.result = .{ .refused = failure };
            return owned;
        },
    };
    const run_id = try arena.dupe(u8, options.run_id);
    const at = try arena.dupe(u8, options.at);
    const count = options.trials orelse suite.trials;
    const batches = try arena.alloc([]const model.CaseResult, count);
    for (batches, 0..) |*batch, index| {
        const sample = if (batches.len == 1) options.sample_id else blk: {
            var digits: [24]u8 = undefined;
            const index_text = std.fmt.bufPrint(&digits, "{d}", .{index}) catch return error.OutOfMemory;
            break :blk try common.tupleKey(arena, &.{ options.sample_id, index_text });
        };
        const result = try runTrial(allocator, arena, io, services, suite, .{
            .at = at,
            .millis = time,
            .run_id = run_id,
            .sample = sample,
            .timeout_ms = options.case_timeout_ms,
            .override = options.scorer,
        });
        switch (result) {
            .ok => |cases| batch.* = cases,
            .refused => |failure| {
                owned.result = .{ .refused = failure };
                return owned;
            },
        }
    }
    owned.result = try assembly.assemble(arena, .{
        .run_id = run_id,
        .suite_name = try arena.dupe(u8, suite.name),
        .k = options.k,
    }, batches);
    return owned;
}

fn validate(arena: Allocator, options: Options, suite: Suites.Suite) Allocator.Error!common.Result(i64) {
    const id: []const u8 = common.trim(options.run_id) orelse "";
    if (id.len == 0) return .{ .refused = common.errorAt(.invalid_run_options, "Deterministic runs require a non-empty runId", "options.runId") };
    const valid = blk: {
        if (options.at.len != 24) break :blk null;
        const time = calendar.parseIso(options.at) orelse break :blk null;
        const formatted = calendar.iso(arena, time) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => break :blk null,
        };
        defer arena.free(formatted);
        break :blk if (std.mem.eql(u8, options.at, formatted)) time else null;
    };
    const millis = valid orelse {
        const safe = try common.flatten(arena, options.at);
        const message = try std.fmt.allocPrint(
            arena,
            "Deterministic runs require a canonical UTC timestamp such as 2026-01-01T00:00:00.000Z, got '{s}'",
            .{safe},
        );
        return .{ .refused = common.errorAt(.invalid_run_options, message, "options.at") };
    };
    if (options.case_timeout_ms) |duration| {
        if (duration == 0 or duration > (1 << 53) - 1) return .{ .refused = common.errorAt(
            .invalid_run_options,
            "caseTimeout must be a finite positive duration such as '30 seconds'",
            "options.caseTimeout",
        ) };
    }
    const n = options.trials orelse suite.trials;
    if (n == 0 or n > suites.limits.trials or options.k == 0 or options.k > n) return .{ .refused = common.errorAt(
        .invalid_trials,
        "trials must be an integer from 1 to 1000 and k must be an integer from 1 to trials",
        if (n == 0 or n > suites.limits.trials) "options.trials" else "options.k",
    ) };
    if (suite.concurrency == 0 or suite.concurrency > suites.limits.concurrency) return .{ .refused = common.errorAt(
        .invalid_suite,
        "Suite concurrency must be an integer from 1 to 1024",
        "concurrency",
    ) };
    return .{ .ok = millis };
}

fn runTrial(allocator: Allocator, arena: Allocator, io: Io, services: Services, suite: Suites.Suite, context: scoring.Context) Error!common.Result([]const model.CaseResult) {
    const attempt = try Attempt.init(allocator, suite.cases.len);
    defer attempt.deinit(allocator);
    const width = @min(suite.concurrency, suite.cases.len);
    if (width <= 1) {
        for (suite.cases, attempt.trial, attempt.arenas) |entry, *case_result, *storage| {
            try execute(services.executor, storage, io, entry, context.timeout_ms, case_result);
        }
    } else {
        const Completion = union(enum) { case: Error!void };
        const events = try allocator.alloc(Completion, width);
        defer allocator.free(events);
        var running: Io.Select(Completion) = .init(io, events);
        defer running.cancelDiscard();
        for (0..width) |index| {
            try running.concurrent(.case, execute, .{ services.executor, &attempt.arenas[index], io, suite.cases[index], context.timeout_ms, &attempt.trial[index] });
        }
        for (0..suite.cases.len) |complete| {
            try (try running.await()).case;
            if (complete < suite.cases.len - width) {
                const index = width + complete;
                try running.concurrent(.case, execute, .{ services.executor, &attempt.arenas[index], io, suite.cases[index], context.timeout_ms, &attempt.trial[index] });
            }
        }
    }
    const copied = try arena.alloc(model.CaseResult, suite.cases.len);
    for (attempt.trial, copied) |item, *result| {
        result.* = item;
        result.case_name = try arena.dupe(u8, item.case_name);
        if (item.execution) |execution| {
            result.execution = .{
                .output = clone.copy(arena, allocator, execution.output) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => return .{ .refused = common.errorAt(.executor, "Executor output could not be retained", null) },
                },
                .step_key = try arena.dupe(u8, execution.step_key),
                .latency_ms = execution.latency_ms,
                .target = .{ .name = try arena.dupe(u8, execution.target.name), .identity = execution.target.identity },
            };
        }
        if (item.failure) |failure| {
            result.failure = .{
                .code = failure.code,
                .message = try arena.dupe(u8, failure.message),
                .path = if (failure.path) |path| try arena.dupe(u8, path) else null,
                .cause = if (failure.cause) |cause| clone.copy(arena, allocator, cause) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => .{ .string = "[REDACTED]" },
                } else null,
            };
        }
    }
    const adapter: ScoreRunner = context.override orelse services.scorer orelse .{ .inline_store = services.scoring };
    if (try scoring.scoreTrial(allocator, arena, io, adapter, services.scoring.redactor, suite, context, copied)) |failure| return .{ .refused = failure };
    return .{ .ok = copied };
}

fn execute(executor: model.CaseExecutor, storage: *std.heap.ArenaAllocator, io: Io, item: model.Case, timeout: ?u64, result: *model.CaseResult) Error!void {
    try io.checkCancel();
    const arena = storage.allocator();
    result.* = .{ .case_name = item.name };
    const path = try std.fmt.allocPrint(arena, "cases['{s}']", .{item.name});
    const captured = copyCase(arena, storage.child_allocator, item) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidData => {
            result.failure = common.errorAt(.executor, "Case input is not structured-cloneable", path);
            return;
        },
    };
    const completed = bounds.run(io, .{ .attempt_ms = timeout }, call, .{ executor, arena, io, captured }) catch |err| return classifyDeadline(err);
    switch (completed) {
        .expired => |expired| {
            if (expired.body) |_| {} else |err| if (err == error.OutOfMemory) return err;
            const duration = try common.durationText(arena, timeout orelse return error.EvalDeadlineFailed);
            const message = try std.fmt.allocPrint(arena, "timed out after {s}", .{duration});
            result.failure = try caseError(arena, item.name, path, common.errorAt(.executor, message, path));
        },
        .complete => |body| switch (try body) {
            .refused => |failure| result.failure = try caseError(arena, item.name, path, failure),
            .ok => |execution| {
                if (!common.validIdentity(execution.step_key)) {
                    const field = try std.fmt.allocPrint(arena, "{s}.stepKey", .{path});
                    const message = if (common.firstControl(execution.step_key)) |point|
                        try std.fmt.allocPrint(arena, "executor returned a stepKey containing the control character U+{X:0>4}", .{point})
                    else
                        "executor returned a stepKey containing invalid text";
                    result.failure = try caseError(arena, item.name, path, common.errorAt(.executor, message, field));
                    return;
                }
                if (!std.math.isFinite(execution.latency_ms) or execution.latency_ms < 0) {
                    const field = try std.fmt.allocPrint(arena, "{s}.latencyMs", .{path});
                    const actual = try common.numberText(arena, execution.latency_ms);
                    const message = try std.fmt.allocPrint(arena, "executor returned a latencyMs that is not a finite non-negative number ({s})", .{actual});
                    result.failure = try caseError(arena, item.name, path, common.errorAt(.executor, message, field));
                    return;
                }
                const output = clone.copy(arena, storage.child_allocator, execution.output) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => {
                        const field = try std.fmt.allocPrint(arena, "{s}.output", .{path});
                        result.failure = try caseError(arena, item.name, path, common.errorAt(.executor, "executor returned an output that is not structured-cloneable", field));
                        return;
                    },
                };
                result.execution = execution;
                result.execution.?.output = output;
            },
        },
    }
}

fn copyCase(arena: Allocator, scratch: Allocator, item: model.Case) clone.Error!model.Case {
    return .{
        .name = try arena.dupe(u8, item.name),
        .input = try clone.copy(arena, scratch, item.input),
        .expected = if (item.expected) |value| try clone.copy(arena, scratch, value) else null,
    };
}

fn call(executor: model.CaseExecutor, arena: Allocator, io: Io, item: model.Case, _: bounds.Heartbeat) common.Error!common.Result(model.Execution) {
    return executor.run(executor.context, arena, io, item);
}

fn classifyDeadline(err: bounds.Error) Error {
    return switch (err) {
        error.Canceled, error.ConcurrencyUnavailable => |cause| cause,
        else => error.EvalDeadlineFailed,
    };
}

fn caseError(arena: Allocator, case_name: []const u8, path: []const u8, original: common.EvalError) Allocator.Error!common.EvalError {
    var cause: std.json.ObjectMap = .empty;
    try cause.ensureTotalCapacity(arena, 6);
    cause.putAssumeCapacity("_tag", .{ .string = common.EvalError.tag });
    cause.putAssumeCapacity("code", .{ .string = @tagName(original.code) });
    cause.putAssumeCapacity("message", .{ .string = original.message });
    cause.putAssumeCapacity("name", .{ .string = common.EvalError.tag });
    if (original.path) |field| cause.putAssumeCapacity("path", .{ .string = field });
    if (original.cause) |nested| cause.putAssumeCapacity("cause", nested);
    const raw = try std.fmt.allocPrint(arena, "Target failed for case '{s}': {s}", .{ case_name, original.message });
    return .{ .code = original.code, .message = try common.flatten(arena, raw), .path = original.path orelse path, .cause = .{ .object = cause } };
}

test "eval runner isolates inputs and counts sampled and unbound attempts correctly" {
    const Fixture = struct {
        bound: model.Target,
        unbound: model.Target,
        sampled_out: model.Target,

        fn executeCase(context: ?*anyopaque, allocator: Allocator, _: Io, entry: model.Case) common.Error!common.Result(model.Execution) {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            if (entry.input == .object) entry.input.object.values()[0] = .{ .integer = 4 };
            const target = if (std.mem.eql(u8, entry.name, "unbound")) fixture.unbound else if (std.mem.eql(u8, entry.name, "sampled")) fixture.sampled_out else fixture.bound;
            return .{ .ok = .{ .target = target, .step_key = try allocator.dupe(u8, "shared"), .output = .null, .latency_ms = 5 } };
        }

        fn grade(_: ?*anyopaque, _: Allocator, _: Io, input: scorers.Input) common.Error!scorers.Outcome {
            const expected = input.ground_truth orelse return .{ .scored = .{ .score = 0 } };
            const initial = if (input.input == .object) input.input.object.get("original") orelse .null else .null;
            const pass = initial == .integer and initial.integer == 1 and expected == .null and input.output == .null;
            return .{ .scored = .{ .score = if (pass) 1 else 0 } };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var main: u8 = 0;
    var unbound: u8 = 0;
    var never: u8 = 0;
    var fixture: Fixture = .{
        .bound = .{ .name = "target", .identity = &main },
        .unbound = .{ .name = "target", .identity = &unbound },
        .sampled_out = .{ .name = "target", .identity = &never },
    };
    const scorer = try scorers.make(allocator, .standard, .{
        .declaration = .{ .id = "fixture", .version = "1" },
        .score = .{ .context = null, .score = Fixture.grade },
    });
    const input = try std.json.parseFromSlice(Json, allocator, "{\"original\":1}", .{});
    defer input.deinit();
    var admitted = try Suites.make(allocator, .{
        .name = "fixture-suite",
        .concurrency = 2,
        .trials = 2,
        .cases = &.{
            .{ .name = "first", .input = input.value, .expected = .null },
            .{ .name = "second", .input = input.value, .expected = .null },
            .{ .name = "unbound", .input = .null },
            .{ .name = "sampled", .input = .null },
        },
        .bindings = &.{
            .{ .scorer = scorer, .applies_to = fixture.bound, .ground_truth = .{ .bool = true } },
            .{ .scorer = scorer, .applies_to = fixture.sampled_out, .sampling = .none },
        },
    });
    defer admitted.deinit();
    const services: Services = .{ .executor = .{ .context = &fixture, .run = Fixture.executeCase }, .scoring = .{ .store = .noop, .redactor = .structural } };
    var owned = try run(allocator, io, services, admitted.result.ok, .{ .run_id = "fixture-run", .at = "2026-01-01T00:00:00.000Z", .k = 2 });
    defer owned.deinit();
    const result = owned.result.ok;
    try std.testing.expectEqual(@as(usize, 4), result.cases.len);
    try std.testing.expectEqual(@as(usize, 4), result.observations.len);
    try std.testing.expectEqual(@as(?f64, 1), model.meanScore(result));
    try std.testing.expectEqualStrings("first", result.observations[0].case_name);
    try std.testing.expectEqualStrings("second", result.observations[2].case_name);
    try std.testing.expectEqual(.unbound, result.cases[2].ungraded.?);
    try std.testing.expectEqual(.sampled_out, result.cases[3].ungraded.?);
    try std.testing.expectEqual(@as(usize, 3), result.trials_summary.?.cases);
    try std.testing.expectEqual(@as(usize, 2), result.cases[0].trials_summary.?.passes);
    try std.testing.expectEqual(@as(?@import("trials.zig").Summary, null), result.cases[3].trials_summary);
    try std.testing.expectEqual(@as(i64, 1), admitted.result.ok.cases[0].input.object.get("original").?.integer);
    var invalid = try run(allocator, io, services, admitted.result.ok, .{ .run_id = "fixture-run", .at = "2026-02-31T00:00:00.000Z" });
    defer invalid.deinit();
    try std.testing.expectEqual(.invalid_run_options, invalid.result.refused.code);
    try std.testing.expectEqualStrings("options.at", invalid.result.refused.path.?);
}

test "eval runner locates executor timeouts and retains scorer timeouts as observations" {
    const Fixture = struct {
        target: model.Target,
        ended: std.atomic.Value(usize) = .init(0),

        fn executeCase(context: ?*anyopaque, _: Allocator, io: Io, entry: model.Case) common.Error!common.Result(model.Execution) {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            if (std.mem.eql(u8, entry.name, "target-timeout")) {
                defer _ = fixture.ended.fetchAdd(1, .monotonic);
                try io.sleep(.fromSeconds(20), .awake);
            }
            return .{ .ok = .{ .target = fixture.target, .step_key = entry.name, .output = .null, .latency_ms = 1 } };
        }

        fn grade(context: ?*anyopaque, _: Allocator, io: Io, _: scorers.Input) common.Error!scorers.Outcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            defer _ = fixture.ended.fetchAdd(1, .monotonic);
            try io.sleep(.fromSeconds(20), .awake);
            return .{ .scored = .{ .score = 1 } };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var token: u8 = 0;
    var fixture: Fixture = .{ .target = .{ .name = "target", .identity = &token } };
    const scorer = try scorers.make(allocator, .standard, .{
        .declaration = .{ .id = "deadline", .version = "1" },
        .score = .{ .context = &fixture, .score = Fixture.grade },
    });
    var suite = try Suites.make(allocator, .{
        .name = "suite",
        .concurrency = 2,
        .cases = &.{
            .{ .name = "target-timeout", .input = .null },
            .{ .name = "score-timeout", .input = .null },
        },
        .bindings = &.{.{ .scorer = scorer, .applies_to = fixture.target }},
    });
    defer suite.deinit();
    const services: Services = .{ .executor = .{ .context = &fixture, .run = Fixture.executeCase }, .scoring = .{ .store = .noop, .redactor = .structural } };
    var result = try run(allocator, io, services, suite.result.ok, .{
        .run_id = "fixture",
        .at = "2026-01-01T00:00:00.000Z",
        .case_timeout_ms = 100,
    });
    defer result.deinit();
    const cases = result.result.ok.cases;
    try std.testing.expectEqual(.executor, cases[0].failure.?.code);
    try std.testing.expectEqualStrings("cases['target-timeout']", cases[0].failure.?.path.?);
    try std.testing.expect(cases[1].execution != null);
    try std.testing.expect(std.mem.endsWith(u8, cases[1].observations[0].outcome.inconclusive.reason, "timed out after 100ms"));
    try std.testing.expectEqual(@as(usize, 2), fixture.ended.load(.monotonic));
}

test "eval runner attributes reordered scorer batches and rejects ambiguous order-only jobs" {
    const protocol = @import("score_protocol.zig");
    const Fixture = struct {
        target: model.Target,
        calls: usize = 0,
        fail_write: bool = false,

        fn executeCase(context: ?*anyopaque, _: Allocator, _: Io, _: model.Case) common.Error!common.Result(model.Execution) {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            return .{ .ok = .{ .target = fixture.target, .output = .null, .step_key = "shared", .latency_ms = 1 } };
        }

        fn correlate(context: ?*anyopaque, arena: Allocator, _: Io, jobs: []const scorers.Scoring.Job, _: scorers.Scoring.Options) Error!common.Result([]const protocol.BatchResult) {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            fixture.calls += 1;
            const batch = try arena.alloc(protocol.BatchResult, jobs.len);
            for (jobs, 0..) |job, index| {
                const i = jobs.len - 1 - index;
                batch[i] = .{
                    .identity = job.identity,
                    .observation = .{
                        .target_step_key = job.observation.target_step_key,
                        .scorer_key = job.observation.scorer_key,
                        .at = job.at,
                        .value = .{ .score = .{ .score = if (i == 0) 0.75 else 0.25 } },
                    },
                    .recorded = if (fixture.fail_write and i == 1) .failed else .persisted,
                };
            }
            return .{ .ok = batch };
        }

        fn positional(context: ?*anyopaque, _: Allocator, _: Io, _: []const scorers.Scoring.Job, _: scorers.Scoring.Options) Error!common.Result([]const ?scorers.ScoreStore.Observation) {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            fixture.calls += 1;
            return .{ .ok = &.{} };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var token: u8 = 0;
    var fixture: Fixture = .{ .target = .{ .name = "fixture", .identity = &token } };
    const scorer = try scorers.exact(allocator, .standard);
    var suite = try Suites.make(allocator, .{
        .name = "suite",
        .concurrency = 2,
        .cases = &.{
            .{ .name = "one", .input = .null },
            .{ .name = "two", .input = .null },
        },
        .bindings = &.{.{ .scorer = scorer, .applies_to = fixture.target }},
    });
    defer suite.deinit();
    const services: Services = .{
        .executor = .{ .context = &fixture, .run = Fixture.executeCase },
        .scorer = .unavailable,
        .scoring = .{ .store = .noop, .redactor = .structural },
    };
    var options: Options = .{ .run_id = "fixture", .at = "2026-01-01T00:00:00.000Z" };
    options.scorer = .{ .order_only = .{ .context = &fixture, .run = Fixture.positional } };
    var ambiguous = try run(allocator, io, services, suite.result.ok, options);
    defer ambiguous.deinit();
    try std.testing.expectEqual(.ambiguous_score_job, ambiguous.result.refused.code);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    options.scorer = .{ .correlated = .{ .context = &fixture, .run = Fixture.correlate } };
    var ordered = try run(allocator, io, services, suite.result.ok, options);
    defer ordered.deinit();
    try std.testing.expectEqual(@as(?f64, 0.25), ordered.result.ok.cases[0].observations[0].value());
    try std.testing.expectEqual(@as(?f64, 0.75), ordered.result.ok.cases[1].observations[0].value());
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    fixture.fail_write = true;
    var failed = try run(allocator, io, services, suite.result.ok, options);
    defer failed.deinit();
    try std.testing.expectEqual(.scorer_unavailable, failed.result.refused.code);
    try std.testing.expectEqualStrings("runBatchCorrelated[1]", failed.result.refused.path.?);
}
