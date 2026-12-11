//! CI gating over a deterministic regression report.
const std = @import("std");
const common = @import("common.zig");
const regression = @import("regression.zig");
const Allocator = common.Allocator;

pub fn Module(comptime score_gate: type) type {
    return struct {
        pub const Options = struct {
            mean: ?f64 = null,
            min: ?f64 = null,
            per_case: ?[]const score_gate.Threshold = null,
        };

        pub fn check(
            arena: Allocator,
            report: regression.Report,
            options: Options,
        ) Allocator.Error!score_gate.Assessment {
            const samples = try arena.alloc(score_gate.Sample, report.run.observations.len);
            for (report.run.observations, samples) |entry, *out| {
                out.* = .{
                    .case_name = entry.case_name,
                    .scorer = entry.scorer,
                    .step_key = entry.step_key,
                    .observation = switch (entry.outcome) {
                        .score => |value| .{ .score = .{ .value = value.value, .reason = value.reason } },
                        .inconclusive => |value| .{ .inconclusive = value.reason },
                    },
                };
            }
            const expectation = score_gate.expectScores(samples);
            var verdicts: [4]score_gate.Verdict = undefined;
            var count: usize = 0;
            if (options.mean) |threshold| {
                const assessed = try expectation.mean(arena, threshold);
                if (assessed == .refused) return assessed;
                verdicts[count] = assessed.verdict;
                count += 1;
            }
            if (options.min) |threshold| {
                const assessed = try expectation.min(arena, threshold);
                if (assessed == .refused) return assessed;
                verdicts[count] = assessed.verdict;
                count += 1;
            }
            if (options.per_case) |thresholds| {
                const assessed = try expectation.perCase(arena, thresholds);
                if (assessed == .refused) return assessed;
                verdicts[count] = assessed.verdict;
                count += 1;
            }
            if (count == 0) {
                const assessed = try expectation.mean(arena, 0);
                if (assessed == .refused) return assessed;
                verdicts[count] = assessed.verdict;
                count += 1;
            }
            const reasons = try findings(arena, report);
            if (reasons.len > 0) {
                verdicts[count] = .{ .failed = .{ .reasons = reasons, .inconclusive = &.{} } };
                count += 1;
            }
            const faults = try environmentalFaults(arena, report);
            return .{ .verdict = try score_gate.combine(arena, verdicts[0..count], faults) };
        }

        pub fn ciGrade(arena: Allocator, verdict: score_gate.Verdict) Allocator.Error!score_gate.Grade {
            const graded = try score_gate.grade(arena, verdict);
            return .{ .exit_code = graded.exit_code, .summary = try common.flatten(arena, graded.summary) };
        }
    };
}

fn environmentalFaults(arena: Allocator, report: regression.Report) Allocator.Error![]const []const u8 {
    var faults: std.ArrayList([]const u8) = .empty;
    for (report.run.cases) |case| {
        const err = case.failure orelse continue;
        const text = try std.fmt.allocPrint(
            arena,
            "case '{s}' failed: {s}: {s}",
            .{ case.case_name, @tagName(err.code), err.message },
        );
        try faults.append(arena, text);
    }
    for (report.run.cases) |case| {
        if (case.ungraded != .unbound) continue;
        const text = try std.fmt.allocPrint(
            arena,
            "case '{s}' executed but no scorer binding applies to its target",
            .{case.case_name},
        );
        try faults.append(arena, text);
    }
    for (report.missing) |missing| {
        const scorer = try common.label(arena, missing.scorer, missing.scorer_name);
        const text = try std.fmt.allocPrint(
            arena,
            "missing {s} observation for {s}/{s}/{s}",
            .{ @tagName(missing.side), missing.case_name, scorer, missing.step_key },
        );
        try faults.append(arena, text);
    }
    return faults.toOwnedSlice(arena);
}

fn findings(arena: Allocator, report: regression.Report) Allocator.Error![]const []const u8 {
    var found: std.ArrayList([]const u8) = .empty;
    for (report.regressions) |item| {
        const scorer = try common.label(arena, item.scorer, item.actual.scorer_name);
        try found.append(arena, try std.fmt.allocPrint(arena, "regression for {s}/{s}", .{ item.case_name, scorer }));
    }
    for (report.nondeterminism) |item| {
        const scorer = try common.label(arena, item.scorer, item.actual.scorer_name);
        const message = try std.fmt.allocPrint(arena, "nondeterminism for {s}/{s}", .{ item.case_name, scorer });
        try found.append(arena, message);
    }
    return found.toOwnedSlice(arena);
}
