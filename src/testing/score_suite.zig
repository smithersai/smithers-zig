//! Sequential fixed-suite evaluation using the shared scorer gate contract.
const std = @import("std");
const order = @import("../bounded_json/object_order.zig");
pub const gate = @import("../scorers/gate.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || Io.Cancelable;

pub fn SuiteCase(comptime Input: type) type {
    return struct {
        name: []const u8,
        input: Input,
        min_score: ?f64 = null,
    };
}

pub fn CaseRunner(comptime Input: type) type {
    return struct {
        context: ?*anyopaque = null,
        /// Samples may use the supplied arena. The suite copies their evidence.
        run: *const fn (?*anyopaque, Allocator, Io, SuiteCase(Input)) anyerror![]const gate.Sample,
    };
}

pub const SuiteGates = struct { mean: ?f64 = null, min: ?f64 = null };
pub const CaseVerdict = union(enum) { scored, inconclusive: []const []const u8 };
pub const CaseReport = struct {
    name: []const u8,
    verdict: CaseVerdict,
    samples: []const gate.Sample = &.{},
};
pub const SuiteReport = struct {
    cases: []const CaseReport,
    samples: []const gate.Sample,
    verdict: gate.Verdict,

    pub fn ciGrade(report: SuiteReport, arena: Allocator) Allocator.Error!gate.Grade {
        const result = try gate.grade(arena, report.verdict);
        if (result.exit_code != 0) return result;
        var count: usize = 0;
        for (report.samples) |sample| count += @intFromBool(sample.observation == .score);
        return .{
            .exit_code = 0,
            .summary = try std.fmt.allocPrint(arena, "passed: {d} case(s), {d} sample(s)", .{ report.cases.len, count }),
        };
    }
};

pub const Result = struct {
    arena: std.heap.ArenaAllocator,
    outcome: union(enum) { report: SuiteReport, refused: gate.ScoreGateError },

    pub fn deinit(result: *Result) void {
        result.arena.deinit();
        result.* = undefined;
    }
};

/// Owns evidence independently of the runner. Caller cancellation and
/// allocator failure propagate through the Zig error channel.
pub fn suite(
    comptime Input: type,
    allocator: Allocator,
    io: Io,
    declarations: []const SuiteCase(Input),
    runner: CaseRunner(Input),
    gates: SuiteGates,
) Error!Result {
    var owned: std.heap.ArenaAllocator = .init(allocator);
    errdefer owned.deinit();
    const arena = owned.allocator();
    const cases = try arena.alloc(CaseReport, declarations.len);
    var samples: std.ArrayList(gate.Sample) = .empty;
    var faults: std.ArrayList([]const u8) = .empty;
    var thresholds: std.StringArrayHashMapUnmanaged(f64) = .empty;
    defer thresholds.deinit(allocator);
    for (declarations, cases) |item, *report| {
        try io.checkCancel();
        const name = try arena.dupe(u8, item.name);
        if (item.min_score) |minimum| try thresholds.put(allocator, name, minimum);
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const evidence = runner.run(runner.context, scratch.allocator(), io, item) catch |err| {
            switch (err) {
                error.OutOfMemory, error.Canceled => |cause| return cause,
                else => {},
            }
            const reason = try std.fmt.allocPrint(arena, "Case '{s}' hit an environment fault: {t}", .{ name, err });
            const reasons = try arena.dupe([]const u8, &.{reason});
            try faults.append(arena, reason);
            report.* = .{ .name = name, .verdict = .{ .inconclusive = reasons } };
            continue;
        };
        const result = try arena.alloc(gate.Sample, evidence.len);
        for (evidence, result) |source, *sample| {
            sample.* = .{
                .case_name = name,
                .step_key = try arena.dupe(u8, source.step_key),
                .scorer = try arena.dupe(u8, source.scorer),
                .observation = switch (source.observation) {
                    .inconclusive => |reason| .{ .inconclusive = try arena.dupe(u8, reason) },
                    .score => |score| .{ .score = .{ .value = score.value, .reason = if (score.reason) |reason| try arena.dupe(u8, reason) else null } },
                },
            };
        }
        try samples.appendSlice(arena, result);
        report.* = .{ .name = name, .samples = result, .verdict = .scored };
    }
    if (try gate.validateSamples(arena, samples.items)) |failure| return .{ .arena = owned, .outcome = .{ .refused = failure } };
    const expectation = gate.expectScores(samples.items);
    var verdicts: [3]gate.Verdict = undefined;
    var count: usize = 0;
    if (gates.mean) |minimum| switch (try expectation.mean(arena, minimum)) {
        .refused => |failure| return .{ .arena = owned, .outcome = .{ .refused = failure } },
        .verdict => |verdict| {
            verdicts[count] = verdict;
            count += 1;
        },
    };
    if (gates.min) |minimum| switch (try expectation.min(arena, minimum)) {
        .refused => |failure| return .{ .arena = owned, .outcome = .{ .refused = failure } },
        .verdict => |verdict| {
            verdicts[count] = verdict;
            count += 1;
        },
    };
    if (thresholds.count() != 0) {
        const per_case = try allocator.alloc(gate.Threshold, thresholds.count());
        defer allocator.free(per_case);
        const positions = try order.indices(allocator, thresholds.keys());
        defer if (positions) |indices| allocator.free(indices);
        for (per_case, 0..) |*threshold, position| {
            const index = if (positions) |indices| indices[position] else position;
            threshold.* = .{ .case_name = thresholds.keys()[index], .minimum = thresholds.values()[index] };
        }
        switch (try expectation.perCase(arena, per_case)) {
            .refused => |failure| return .{ .arena = owned, .outcome = .{ .refused = failure } },
            .verdict => |verdict| {
                verdicts[count] = verdict;
                count += 1;
            },
        }
    }
    const verdict = try gradeSuite(arena, cases.len, samples.items, verdicts[0..count], faults.items);
    return .{ .arena = owned, .outcome = .{ .report = .{ .cases = cases, .samples = samples.items, .verdict = verdict } } };
}

fn gradeSuite(arena: Allocator, case_count: usize, samples: []const gate.Sample, verdicts: []const gate.Verdict, faults: []const []const u8) Allocator.Error!gate.Verdict {
    if (case_count == 0) return .{ .inconclusive = .{ .reasons = &.{"The suite declared no cases"} } };
    var observations: std.ArrayList([]const u8) = .empty;
    for (samples) |sample| {
        if (sample.observation == .inconclusive) try observations.append(arena, sample.observation.inconclusive);
    }
    if (verdicts.len == 0 and observations.items.len == samples.len) {
        try observations.appendSlice(arena, faults);
        try observations.append(arena, "The suite produced no score observations");
        return gate.combine(arena, &.{}, observations.items);
    }
    const reasons = try std.mem.concat(arena, []const u8, &.{ faults, observations.items });
    return gate.combine(arena, verdicts, reasons);
}

test "fixed score suite keeps every finding alongside runner faults and binds sample identity" {
    const testing = std.testing;
    const Fixture = struct {
        fn measure(pointer: ?*anyopaque, arena: Allocator, _: Io, item: SuiteCase(?f64)) anyerror![]const gate.Sample {
            const calls: *usize = @ptrCast(@alignCast(pointer.?));
            calls.* += 1;
            const score = item.input orelse return error.JudgeUnavailable;
            return arena.dupe(gate.Sample, &.{.{
                .case_name = "wrong case",
                .step_key = try std.fmt.allocPrint(arena, "{s}-step", .{item.name}),
                .scorer = "quality",
                .observation = .{ .score = .{ .value = score, .reason = try arena.dupe(u8, "observed") } },
            }});
        }
    };
    var calls: usize = 0;
    var result = try suite(?f64, testing.allocator, testing.io, &.{
        .{ .name = "second", .input = 0.7 },
        .{ .name = "unavailable", .input = null },
        .{ .name = "first", .input = 0.1, .min_score = 0.8 },
    }, .{ .context = &calls, .run = Fixture.measure }, .{ .mean = 0.9, .min = 0.8 });
    defer result.deinit();
    try testing.expectEqual(3, calls);
    const report = result.outcome.report;
    try testing.expectEqual(3, report.cases.len);
    try testing.expectEqual(2, report.samples.len);
    try testing.expectEqualStrings("second", report.samples[0].case_name);
    try testing.expectEqualStrings("first", report.samples[1].case_name);
    try testing.expectEqualStrings("first-step", report.samples[1].step_key);
    try testing.expectEqualStrings("observed", report.samples[1].observation.score.reason.?);
    const error_text = "Case 'unavailable' hit an environment fault: JudgeUnavailable";
    try testing.expectEqualStrings(error_text, report.cases[1].verdict.inconclusive[0]);
    try testing.expectEqual(3, report.verdict.failed.reasons.len);
    try testing.expectEqualStrings("mean_below_threshold: threshold 0.9, actual 0.4", report.verdict.failed.reasons[0]);
    try testing.expectEqualStrings("min_below_threshold: threshold 0.8, actual 0.1", report.verdict.failed.reasons[1]);
    try testing.expectEqualStrings("case_below_threshold: case 'first', threshold 0.8, actual 0.1", report.verdict.failed.reasons[2]);
    try testing.expectEqualStrings(error_text, report.verdict.failed.inconclusive[0]);
    var output: std.heap.ArenaAllocator = .init(testing.allocator);
    defer output.deinit();
    try testing.expectEqual(1, (try report.ciGrade(output.allocator())).exit_code);
}

test "fixed score suite distinguishes invalid scores, unavailable evidence and clean passes" {
    const testing = std.testing;
    const Fixture = struct {
        const Observation = union(enum) { unavailable, score: f64, canceled };

        fn measure(_: ?*anyopaque, arena: Allocator, _: Io, item: SuiteCase(Observation)) anyerror![]const gate.Sample {
            if (item.input == .canceled) return error.Canceled;
            return arena.dupe(gate.Sample, &.{.{
                .case_name = "",
                .step_key = "step",
                .scorer = "quality",
                .observation = if (item.input == .unavailable) .{ .inconclusive = "no judge" } else .{ .score = .{ .value = item.input.score } },
            }});
        }
    };
    const allocator = testing.allocator;
    const io = testing.io;
    const runner: CaseRunner(Fixture.Observation) = .{ .run = Fixture.measure };
    var invalid = try suite(Fixture.Observation, allocator, io, &.{.{ .name = "bad", .input = .{ .score = std.math.nan(f64) } }}, runner, .{});
    defer invalid.deinit();
    try testing.expectEqual(.invalid_score, invalid.outcome.refused.code);
    try testing.expectEqualStrings("bad", invalid.outcome.refused.samples.?[0].case_name);
    var no_cases = try suite(Fixture.Observation, allocator, io, &.{}, runner, .{});
    defer no_cases.deinit();
    try testing.expectEqualStrings("The suite declared no cases", no_cases.outcome.report.verdict.inconclusive.reasons[0]);
    var unseen = try suite(Fixture.Observation, allocator, io, &.{.{ .name = "unavailable", .input = .unavailable }}, runner, .{});
    defer unseen.deinit();
    var output: std.heap.ArenaAllocator = .init(allocator);
    defer output.deinit();
    try testing.expectEqual(5, (try unseen.outcome.report.ciGrade(output.allocator())).exit_code);
    try testing.expectEqualStrings("The suite produced no score observations", unseen.outcome.report.verdict.inconclusive.reasons[1]);
    var clean = try suite(Fixture.Observation, allocator, io, &.{
        .{ .name = "one", .input = .{ .score = 0.9 }, .min_score = 0.8 },
        .{ .name = "two", .input = .{ .score = 0.7 }, .min_score = 0.6 },
    }, runner, .{ .mean = 0.8, .min = 0.7 });
    defer clean.deinit();
    const grad = try clean.outcome.report.ciGrade(output.allocator());
    try testing.expectEqual(0, grad.exit_code);
    try testing.expectEqualStrings("passed: 2 case(s), 2 sample(s)", grad.summary);
    try testing.expectError(error.Canceled, suite(Fixture.Observation, allocator, io, &.{.{ .name = "canceled", .input = .canceled }}, runner, .{}));
}
