//! Headless fixed-suite declarations and deterministic evaluation comparison.
const std = @import("std");
const common = @import("evals/common.zig");
const model = @import("evals/model.zig");
const scorers = @import("scorers.zig");
const baseline = @import("evals/baseline.zig");
const case_suites = @import("evals/suite.zig");

pub const EvalError = common.EvalError;
pub const EvalErrorCode = common.Code;
pub const Error = common.Error;
pub const Result = common.Result;
pub const Owned = common.Owned;

pub const Suites = case_suites.Module(scorers);
pub const Suite = Suites.Suite;
pub const DurableData = @import("evals/durable_data.zig");
pub const DurableJson = @import("evals/durable_json.zig");
pub const Binding = Suites.Binding;
pub const Case = model.Case;
pub const Target = model.Target;
pub const CaseExecutor = model.CaseExecutor;
pub const Execution = model.Execution;
pub const CaseResult = model.CaseResult;
pub const Observation = model.Observation;
pub const RunResult = model.RunResult;
pub const Ungraded = model.Ungraded;
pub const meanScore = model.meanScore;
pub const limits = case_suites.limits;
pub const Baseline = baseline.Baseline;
pub const BaselineRecord = baseline.Record;
pub const Baselines = baseline.Module(@import("canonical.zig"));
pub const baseline_version = baseline.version;
pub const baseline_max_length = baseline.max_length;
pub const Regression = @import("evals/regression.zig");
pub const Gate = @import("evals/gate.zig").Module(scorers.ScoreGate);
pub const Trials = @import("evals/trials.zig");
pub const Results = @import("evals/results.zig");
pub const ScoreProtocol = @import("evals/score_protocol.zig");
pub const Runner = @import("evals/runner.zig");
pub const Report = @import("evals/report.zig");
pub const Optimize = @import("evals/optimize.zig");

test {
    std.testing.refAllDecls(@This());
}

test "owned suites retain explicit null and clone shared cyclic case data" {
    const allocator = std.testing.allocator;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var source: std.json.ObjectMap = .empty;
    try source.ensureTotalCapacity(arena, 2);
    source.putAssumeCapacity("self", .null);
    source.putAssumeCapacity("value", .{ .integer = 1 });
    source.getPtr("self").?.* = .{ .object = source };
    var token: u8 = 1;
    var other: u8 = 2;
    var seed = [_]u8{'s'};
    const scorer = try scorers.exact(allocator, .standard);
    var owned = try Suites.make(allocator, .{
        .name = "fixture",
        .concurrency = 1,
        .cases = &.{.{ .name = "cycle", .input = .{ .object = source }, .expected = .null }},
        .bindings = &.{.{
            .scorer = scorer,
            .applies_to = .{ .name = "fixture target", .identity = &token },
            .ground_truth = .{ .integer = 3 },
            .sampling = .{ .ratio = .{ .value = 0.5, .seed = &seed } },
        }},
    });
    defer owned.deinit();
    const suite = owned.result.ok;
    source.getPtr("value").?.* = .{ .integer = 2 };
    seed[0] = 'm';
    const actual = suite.cases[0].input.object;
    try std.testing.expectEqual(@as(i64, 1), actual.get("value").?.integer);
    try std.testing.expectEqual(actual.keys().ptr, actual.get("self").?.object.keys().ptr);
    try std.testing.expectEqual(std.json.Value.null, suite.cases[0].expected.?);
    const binding = suite.bindings[0];
    try std.testing.expectEqualStrings("s", binding.sampling.ratio.seed);
    try std.testing.expect(!binding.applies_to.same(.{ .name = "fixture target", .identity = &other }));
    try std.testing.expectEqual(std.json.Value.null, binding.expected(suite.cases[0]).?);
    try std.testing.expectEqual(@as(usize, 1), suite.trials);
}

test "JSON Lines attaches path diagnostics and accepts BOM, CRLF, and explicit null" {
    const allocator = std.testing.allocator;
    const options: Suites.JsonLinesOptions = .{ .name = "s", .concurrency = 2 };
    var valid = try Suites.fromJsonLines(
        allocator,
        "\xef\xbb\xbf\r\n{\"name\":\"one\",\"input\":1,\"expected\":null}\r\n",
        options,
    );
    defer valid.deinit();
    try std.testing.expectEqual(std.json.Value.null, valid.result.ok.cases[0].expected.?);
    var invalid = try Suites.fromJsonLines(allocator, "\n{\"name\":\"one\",\"input\":1}\n{\"oops\":3}", options);
    defer invalid.deinit();
    try std.testing.expectEqualStrings("line[3]", invalid.result.refused.path.?);
    var repeated = try Suites.fromJsonLines(
        allocator,
        "{\"name\":\"one\",\"input\":1}\n{\"name\":\"one\",\"input\":2}",
        options,
    );
    defer repeated.deinit();
    try std.testing.expectEqualStrings("cases[1].name", repeated.result.refused.path.?);
}

test "legacy baselines infer ownership and write stable canonical bytes" {
    const allocator = std.testing.allocator;
    const legacy =
        \\{"version":1,"records":[
        \\  {"suite":"s","case":"z","scorer":"k","stepKey":"x","score":-0.0},
        \\  {"suite":"s","case":"a","scorer":"k","scorerName":"judge","stepKey":"x","score":0.2}
        \\]}
    ;
    var baseline_result = try Baselines.load(allocator, legacy);
    defer baseline_result.deinit();
    try std.testing.expectEqualStrings("s", baseline_result.result.ok.suite);
    const bytes = try Baselines.write(allocator, baseline_result.result.ok);
    defer allocator.free(bytes);
    const expected = "{\"records\":[" ++
        "{\"case\":\"a\",\"score\":0.2,\"scorer\":\"k\",\"scorerName\":\"judge\",\"stepKey\":\"x\",\"suite\":\"s\"}," ++
        "{\"case\":\"z\",\"score\":0,\"scorer\":\"k\",\"stepKey\":\"x\",\"suite\":\"s\"}]," ++
        "\"suite\":\"s\",\"version\":1}\n";
    try std.testing.expectEqualStrings(expected, bytes);
    var empty = try Baselines.load(allocator, "{\"version\":1,\"records\":[]}");
    defer empty.deinit();
    try std.testing.expectEqualStrings("suite", empty.result.refused.path.?);
}

test "comparisons pair repeat scores by key before leftovers and gates retain independent faults" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const expected: Baseline = .{ .suite = "s", .records = &.{
        .{ .suite = "s", .case_name = "c", .scorer = "x", .step_key = "same", .score = 0.8 },
        .{ .suite = "s", .case_name = "c", .scorer = "x", .step_key = "same", .score = 0.4 },
        .{ .suite = "s", .case_name = "c", .scorer = "x", .step_key = "old", .score = 0.8 },
        .{ .suite = "s", .case_name = "missing", .scorer = "x", .step_key = "old", .score = 1 },
    } };
    const observed: RunResult = .{
        .run_id = "r",
        .suite = "s",
        .cases = &.{.{ .case_name = "unbound", .ungraded = .unbound }},
        .observations = &.{
            .{
                .case_name = "c",
                .scorer = "x",
                .step_key = "same",
                .at = "",
                .outcome = .{ .score = .{ .value = 0.4 } },
            },
            .{
                .case_name = "c",
                .scorer = "x",
                .step_key = "same",
                .at = "",
                .outcome = .{ .score = .{ .value = 0.9 } },
            },
            .{
                .case_name = "c",
                .scorer = "x",
                .step_key = "new",
                .at = "",
                .outcome = .{ .score = .{ .value = 0.6 } },
            },
            .{
                .case_name = "other",
                .scorer = "fault",
                .step_key = "none",
                .at = "",
                .outcome = .{ .inconclusive = .{ .reason = "judge\u{9b}\nfailed" } },
            },
        },
    };
    const report = (try Regression.compare(arena, expected, observed, .{})).ok;
    try std.testing.expectEqual(@as(usize, 1), report.regressions.len);
    try std.testing.expectEqual(@as(usize, 1), report.nondeterminism.len);
    try std.testing.expectEqual(@as(usize, 1), report.missing.len);
    const tolerances: Regression.Tolerances = .{ .absolute = 0.1 };
    const equal_at_tolerance = (try Regression.compare(arena, expected, observed, tolerances)).ok;
    try std.testing.expectEqual(@as(usize, 0), equal_at_tolerance.nondeterminism.len);
    const verdict = (try Gate.check(arena, report, .{ .mean = 0.7 })).verdict;
    try std.testing.expectEqual(@as(usize, 3), verdict.failed.reasons.len);
    const grade = try Gate.ciGrade(arena, verdict);
    try std.testing.expectEqual(@as(u8, 1), grade.exit_code);
    try std.testing.expect(common.validIdentity(grade.summary));
    try std.testing.expect(std.mem.indexOf(u8, grade.summary, "judge  failed") != null);
}

test "trial assembly retains scoring and failure chronology while excluding sampled-out attempts" {
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const first = Observation{
        .case_name = "measured",
        .scorer = "judge",
        .step_key = "a",
        .at = "2026-01-01T00:00:00.000Z",
        .outcome = .{ .score = .{ .value = 1 } },
    };
    var second = first;
    second.step_key = "b";
    second.outcome.score.value = 0.95;
    const sampled: CaseResult = .{ .case_name = "sampled", .ungraded = .sampled_out };
    const failure: EvalError = .{ .code = .executor, .message = "fixture unavailable" };
    const result = (try Results.assemble(arena, .{ .run_id = "first", .suite_name = "suite", .k = 2 }, &.{
        &.{ .{ .case_name = "measured", .observations = &.{first} }, sampled },
        &.{ .{ .case_name = "measured", .observations = &.{second}, .failure = failure }, sampled },
    })).ok;
    try std.testing.expectEqualStrings("fixture unavailable", result.cases[0].failure.?.message);
    try std.testing.expectEqualStrings("a", result.observations[0].step_key);
    try std.testing.expectEqualStrings("b", result.observations[1].step_key);
    try std.testing.expectEqual(@as(usize, 1), result.trials_summary.?.cases);
    try std.testing.expectEqual(@as(f64, 0.5), result.trials_summary.?.pass_at_1);
    try std.testing.expectEqual(@as(f64, 1), result.trials_summary.?.pass_at_k);
    try std.testing.expectEqual(@as(?Ungraded, .sampled_out), result.cases[1].ungraded);
}
