//! Stable scorer identity and baseline adjudication over passive scenario captures.
const std = @import("std");
const evals = @import("../evals.zig");
const scorers = @import("../scorers.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const scenarios = @import("scenarios.zig");
const observation = @import("observation.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Text = []const u8;

pub const at = "1970-01-01T00:00:00.000Z";
const target_identity: u8 = 0;
pub const target: evals.Target = .{ .name = scenarios.target_name, .identity = &target_identity };
pub const Error = evals.Error || scorers.Error || error{ InvalidScenarioSelection, UnfinishedCases, InvalidBaseline };

pub fn behaviour(allocator: Allocator, digest: crypto.Digest) scorers.Error!scorers.Scorer {
    return scorers.make(allocator, digest, .{
        .declaration = .{ .id = scenarios.scorer_id, .version = scenarios.scorer_version, .name = scenarios.scorer_name },
        .score = .{ .score = compareObservations },
    });
}

/// The fixed public suite reuses the same declared expectations as the CLI gate.
pub fn suite(allocator: Allocator, digest: crypto.Digest) Error!evals.Owned(evals.Suite) {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const named = try arena.alloc(evals.Case, scenarios.cases.len);
    for (scenarios.cases, named) |scenario, *entry| {
        var input: std.json.ObjectMap = .empty;
        try input.ensureTotalCapacity(arena, 2);
        input.putAssumeCapacity("scenario", .{ .string = scenario.name });
        input.putAssumeCapacity("summary", .{ .string = scenario.summary });
        entry.* = .{
            .name = scenario.name,
            .input = .{ .object = input },
            .expected = try (try scenario.expectedObservation(arena)).json(arena),
        };
    }
    const scorer = try behaviour(allocator, digest);
    return evals.Suites.make(allocator, .{
        .name = scenarios.declared_suite_name,
        .concurrency = 1,
        .cases = named,
        .bindings = &.{.{ .scorer = scorer, .applies_to = target }},
    });
}

/// Select exact case names and keep declaration order. A null selection reads
/// all 23 declared cases. There is no default capture source.
pub fn run(allocator: Allocator, io: std.Io, digest: crypto.Digest, reader: observation.Reader, selection: ?[]const Text) Error!evals.Owned(evals.RunResult) {
    try io.checkCancel();
    if (selection) |names| {
        if (names.len == 0 or names.len > scenarios.cases.len) return error.InvalidScenarioSelection;
        for (names, 0..) |name, at_index| {
            if (scenarios.find(name) == null or contains(names[0..at_index], name)) return error.InvalidScenarioSelection;
        }
    }
    var owned = try evals.Owned(evals.RunResult).init(allocator);
    errdefer owned.deinit();
    const arena = owned.arena.allocator();
    const scorer = try behaviour(allocator, digest);
    const scorer_key = try arena.dupe(u8, &scorer.scorer_key);
    const results = try arena.alloc(evals.CaseResult, if (selection) |names| names.len else scenarios.cases.len);
    var count: usize = 0;
    for (scenarios.cases) |scenario| {
        if (selection) |names| if (!contains(names, scenario.name)) continue;
        results[count] = try executeCase(arena, allocator, io, reader, scenario, scorer, scorer_key);
        count += 1;
    }
    owned.result = try evals.Results.assemble(arena, .{ .run_id = scenarios.suite_name, .suite_name = scenarios.suite_name }, &.{results[0..count]});
    return owned;
}

fn executeCase(arena: Allocator, allocator: Allocator, io: std.Io, reader: observation.Reader, scenario: scenarios.Scenario, scorer: scorers.Scorer, scorer_key: Text) Error!evals.CaseResult {
    try io.checkCancel();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temp = scratch.allocator();
    const capture = reader.read(reader.context, temp, io, scenario.name) catch |failure| switch (failure) {
        error.OutOfMemory, error.Canceled => |err| return err,
        error.CaptureUnavailable => return failed(scenario, "Scenario capture is unavailable"),
    };
    const actual = try observation.reduce(arena, allocator, capture orelse return failed(scenario, "Scenario capture is missing"), scenario.required_failure_code);
    if (actual != .ok) return .{ .case_name = scenario.name, .failure = actual.refused };
    const expected = try (try scenario.expectedObservation(temp)).json(temp);
    const output = try actual.ok.json(arena);
    const step_key = try std.mem.concat(arena, u8, &.{ scenarios.step_prefix, scenario.name });
    var score = try scorer.score(allocator, io, .{ .input = .null, .output = output, .ground_truth = expected });
    defer score.deinit();
    const entry: evals.Observation = .{
        .case_name = scenario.name,
        .scorer = scorer_key,
        .scorer_name = scorer.name,
        .step_key = step_key,
        .at = at,
        .outcome = switch (score.outcome) {
            .scored => |value| .{ .score = .{ .value = value.score, .reason = if (value.reason) |reason| try arena.dupe(u8, reason) else null } },
            .failed => |failure| .{ .inconclusive = .{ .reason = try arena.dupe(u8, failure.message) } },
        },
    };
    return .{
        .case_name = scenario.name,
        .execution = .{ .output = output, .step_key = step_key, .latency_ms = 0, .target = target },
        .observations = try arena.dupe(evals.Observation, &.{entry}),
    };
}

fn failed(scenario: scenarios.Scenario, message: Text) evals.CaseResult {
    return .{ .case_name = scenario.name, .failure = .{ .code = .executor, .message = message } };
}

fn compareObservations(_: ?*anyopaque, allocator: Allocator, io: std.Io, input: scorers.Input) scorers.EvalError!scorers.Outcome {
    try io.checkCancel();
    const expected = input.ground_truth orelse return malformedScore();
    if (expected != .object or input.output != .object) return malformedScore();
    const left = canonical.serialize(allocator, expected) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return malformedScore(),
    };
    defer allocator.free(left);
    const right = canonical.serialize(allocator, input.output) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return malformedScore(),
    };
    defer allocator.free(right);
    if (std.mem.eql(u8, left, right)) return .{ .scored = .{ .score = 1, .reason = "the observation matched the declared expectation" } };
    for ([_]Text{ "kind", "value", "failure", "modelCalls", "flowCalls" }) |field| {
        const want = expected.object.get(field);
        const found = input.output.object.get(field);
        if (try mismatch(allocator, want, found)) return .{ .scored = .{
            .score = 0,
            .reason = try std.fmt.allocPrint(allocator, "the observation differed at {s}", .{field}),
        } };
    }
    return .{ .scored = .{ .score = 0, .reason = "the observation differed from the declared shape" } };
}

fn mismatch(allocator: Allocator, left: ?Json, right: ?Json) Allocator.Error!bool {
    const first = left orelse return right != null;
    const second = right orelse return true;
    const a = canonical.serialize(allocator, first) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return true,
    };
    defer allocator.free(a);
    const b = canonical.serialize(allocator, second) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return true,
    };
    defer allocator.free(b);
    return !std.mem.eql(u8, a, b);
}

fn malformedScore() scorers.Outcome {
    return .{ .failed = .{ .code = .invalid_observation, .message = "The behavior scorer requires comparable observations" } };
}

pub const BaselineReader = struct {
    context: ?*anyopaque,
    /// The caller-supplied allocator owns the snapshot bytes.
    read: *const fn (?*anyopaque, Allocator, std.Io, usize) (evals.Error || error{BaselineUnavailable})![]const u8,
};

pub const Check = struct {
    arena: *std.heap.ArenaAllocator,
    baseline: ?evals.Owned(evals.Baseline) = null,
    grade: scorers.ScoreGate.Grade = .{ .exit_code = 5, .summary = "could not grade the regression suite" },
    report: ?evals.Regression.Report = null,
    failure: ?evals.EvalError = null,

    pub fn deinit(check_result: *Check) void {
        if (check_result.baseline) |*baseline| baseline.deinit();
        const parent = check_result.arena.child_allocator;
        check_result.arena.deinit();
        parent.destroy(check_result.arena);
        check_result.* = undefined;
    }
};

/// The report borrows the run. Gate 1 takes precedence over missing or
/// unfinished observations, and an unreadable baseline gates inconclusive.
pub fn check(allocator: Allocator, io: std.Io, reader: BaselineReader, result: evals.RunResult) evals.Error!Check {
    try io.checkCancel();
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    var checked: Check = .{ .arena = arena };
    errdefer checked.deinit();
    const owned = arena.allocator();
    const raw = reader.read(reader.context, owned, io, evals.baseline_max_length) catch |failure| switch (failure) {
        error.OutOfMemory, error.Canceled => |err| return err,
        error.BaselineUnavailable => {
            checked.failure = .{ .code = .invalid_baseline, .message = "Could not read the eval baseline" };
            return checked;
        },
    };
    if (raw.len > evals.baseline_max_length) {
        checked.failure = .{ .code = .invalid_baseline, .message = "Eval baseline exceeds the byte limit" };
        return checked;
    }
    checked.baseline = try evals.Baselines.load(allocator, raw);
    const decoded = checked.baseline.?.result;
    if (decoded == .refused) {
        checked.failure = decoded.refused;
        return checked;
    }
    const report = try evals.Regression.compare(owned, decoded.ok, result, .{});
    if (report == .refused) {
        checked.failure = report.refused;
        return checked;
    }
    checked.report = report.ok;
    const assessment = try evals.Gate.check(owned, report.ok, .{ .mean = 1, .min = 1 });
    if (assessment != .verdict) {
        checked.failure = .{ .code = .scorer_protocol, .message = "Could not evaluate the strict score gate" };
        return checked;
    }
    checked.grade = try evals.Gate.ciGrade(owned, assessment.verdict);
    return checked;
}

/// Build the canonical replacement artifact only from fully scored cases.
/// Ownership, approval and publication of its bytes belong to the caller.
pub fn baselineArtifact(allocator: Allocator, io: std.Io, result: evals.RunResult) Error![]u8 {
    try io.checkCancel();
    if (result.cases.len == 0 or result.cases.len != result.observations.len) return error.UnfinishedCases;
    for (result.cases, result.observations) |entry, published| {
        if (entry.failure != null or entry.observations.len != 1 or entry.observations[0].value() == null or
            !std.mem.eql(u8, entry.case_name, published.case_name)) return error.UnfinishedCases;
        const stored = entry.observations[0];
        if (!std.mem.eql(u8, stored.scorer, published.scorer) or !std.mem.eql(u8, stored.step_key, published.step_key) or
            stored.value() != published.value()) return error.UnfinishedCases;
    }
    var baseline = try evals.Baselines.fromRun(allocator, result);
    defer baseline.deinit();
    if (baseline.result != .ok) return error.InvalidBaseline;
    return evals.Baselines.write(allocator, baseline.result.ok);
}

fn contains(names: []const Text, name: Text) bool {
    for (names) |entry| if (std.mem.eql(u8, entry, name)) return true;
    return false;
}
