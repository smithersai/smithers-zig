//! Synthetic scoring fixtures and baseline drift regressions.
const std = @import("std");
const fixture = @import("../eval_review_seeded.zig");
const model = @import("model.zig");
const scores = @import("score.zig");
const baseline = @import("baseline.zig");

test "matching uses closest anchor, input order ties and separate one-use labels" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const labels = [_]model.Label{
        .{ .planted = .{ .fixture = "layout", .file = "./layout/main.zig", .line = 10, .severity = .major } },
        .{ .clean = .{ .fixture = "layout" } },
        .{ .planted = .{ .fixture = "layout", .file = "layout/main.zig", .line = 12, .severity = .minor } },
    };
    const findings = [_]model.Finding{
        .{ .path = ".\\layout\\main.zig", .startLine = 11, .endLine = 10, .severity = .major },
        .{ .path = "././layout/main.zig", .startLine = 0, .endLine = 9, .severity = .minor },
        .{ .path = "Layout/main.zig", .startLine = 12, .severity = .minor },
        .{ .path = "layout/main.zig", .startLine = 0, .severity = .minor },
    };
    const matched = try scores.matchFindings(memory.allocator(), std.testing.io, &labels, &findings, .{ .matchTolerance = 1 });
    try std.testing.expectEqual(@as(usize, 1), matched.matches.len);
    try std.testing.expectEqual(@as(usize, 0), matched.matches[0].labelIndex);
    try std.testing.expectEqual(@as(usize, 0), matched.matches[0].findingIndex);
    try std.testing.expectEqual(@as(f64, 11), matched.matches[0].findingLine);
    try std.testing.expectEqual(@as(f64, 1), matched.matches[0].lineOffset);
    try std.testing.expectEqualSlices(usize, &.{2}, matched.unmatchedLabelIndexes);
    try std.testing.expectEqualSlices(usize, &.{ 1, 2, 3 }, matched.unmatchedFindingIndexes);

    const widened = try scores.matchFindings(memory.allocator(), std.testing.io, &labels, &findings, .{});
    try std.testing.expectEqual(@as(usize, 2), widened.matches.len);
    try std.testing.expectEqual(@as(usize, 2), widened.matches[1].labelIndex);
    try std.testing.expectEqual(@as(usize, 1), widened.matches[1].findingIndex);
    try std.testing.expectEqual(@as(f64, 9), widened.matches[1].findingLine);
    try std.testing.expectEqual(@as(f64, -3), widened.matches[1].lineOffset);
}

test "corpus scores count clean controls, misses, unknown fixtures and anchor calibration" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const labels = [_]model.Label{
        .{ .planted = .{ .fixture = "beta", .file = "picker.zig", .line = 30, .severity = .critical } },
        .{ .planted = .{ .fixture = "alpha", .file = "sort.zig", .line = 10, .severity = .major } },
        .{ .clean = .{ .fixture = "control" } },
        .{ .planted = .{ .fixture = "alpha", .file = "sort.zig", .line = 40, .severity = .minor } },
    };
    const outcomes = [_]model.FixtureFindings{
        .{ .fixture = "outside", .findings = &.{.{ .path = "extra.zig", .startLine = 30, .severity = .major }} },
        .{ .fixture = "beta", .findings = &.{.{ .path = "picker.zig", .startLine = 28, .severity = .critical }} },
        .{ .fixture = "control", .findings = &.{.{ .path = "control.zig", .startLine = 1, .severity = .info }} },
        .{ .fixture = "alpha", .findings = &.{
            .{ .path = "sort.zig", .startLine = 11, .severity = .minor },
            .{ .path = "sort.zig", .severity = .info },
        } },
    };
    const report = try scores.scoreCorpus(memory.allocator(), std.testing.io, &labels, &outcomes, .{});
    try std.testing.expectEqual(@as(usize, 3), report.counts.fixtures);
    try std.testing.expectEqual(@as(usize, 4), report.fixtures.len);
    try std.testing.expectEqual(@as(usize, 3), report.counts.plantedBugs);
    try std.testing.expectEqual(@as(usize, 1), report.counts.cleanControls);
    try std.testing.expectEqual(@as(usize, 5), report.counts.findings);
    try std.testing.expectEqual(@as(usize, 2), report.counts.truePositives);
    try std.testing.expectEqual(@as(usize, 3), report.counts.falsePositives);
    try std.testing.expectEqual(@as(usize, 1), report.counts.falseNegatives);
    try std.testing.expectEqual(@as(usize, 1), report.counts.unknownFixtureFindings);
    try std.testing.expectEqual(@as(f64, 2.0 / 3.0), report.recall);
    try std.testing.expectEqual(@as(f64, 2.0 / 5.0), report.precision);
    try std.testing.expectApproxEqAbs(@as(f64, 0.5), report.f1, 1e-12);
    try std.testing.expectEqual(@as(?f64, -0.5), report.anchorAccuracy.meanLineOffset);
    try std.testing.expectEqual(@as(?f64, 1.5), report.anchorAccuracy.meanAbsoluteLineOffset);
    try std.testing.expectEqual(@as(?f64, 0.5), report.anchorAccuracy.fractionWithinTightTolerance);
    try std.testing.expectEqual(@as(?f64, 0.5), report.severityCalibration.meanAbsoluteOrdinalError);
    try std.testing.expectEqual(@as(?f64, 0.5), report.severityCalibration.exactSeverityMatchRate);
    for (report.fixtures, [_][]const u8{ "alpha", "beta", "control", "outside" }) |item, name| {
        try std.testing.expectEqualStrings(name, item.fixture);
    }
    try std.testing.expect(report.fixtures[2].clean);
    try std.testing.expect(!report.fixtures[3].clean);
    try std.testing.expectEqualStrings("alpha", report.matches[0].label.fixture);
    try std.testing.expectEqualStrings("beta", report.matches[1].label.fixture);
}

test "an unexecuted review cannot earn a clean-control score" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const empty = try scores.scoreCorpus(arena, std.testing.io, &.{}, &.{}, .{});
    try std.testing.expectEqual(@as(f64, 1), empty.f1);
    try std.testing.expect(empty.anchorAccuracy.meanLineOffset == null);
    try std.testing.expect(empty.severityCalibration.exactSeverityMatchRate == null);

    const label: model.Label = .{ .clean = .{ .fixture = "control" } };
    for ([_]model.ReviewStatus{ .skipped, .failed }) |status| {
        const grade = try scores.scoreCase(arena, std.testing.io, label, .{
            .fixture = "control",
            .status = status,
            .findings = &.{},
        }, .{});
        try std.testing.expectEqual(.executor, grade.refused.code);
    }
    const completed = try scores.scoreCase(arena, std.testing.io, label, .{
        .fixture = "control",
        .status = .completed_with_warnings,
        .findings = &.{},
    }, .{});
    try std.testing.expectEqual(@as(f64, 1), completed.ok.score);
    try std.testing.expectEqualStrings("review-seeded-bugs/control", completed.ok.stepKey);
    try std.testing.expectEqualStrings(fixture.target, completed.ok.target);
    try std.testing.expectEqual(@as(f64, 0), completed.ok.latencyMs);
}

test "baseline v2 exposes anchor and severity drift when the aggregate score is unchanged" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const labels = [_]model.Label{
        .{ .planted = .{ .fixture = "picker", .file = "menu.zig", .line = 10, .severity = .major } },
        .{ .clean = .{ .fixture = "control" } },
        .{ .planted = .{ .fixture = "picker", .file = "menu.zig", .line = 24, .severity = .minor } },
    };
    const runs = [_]model.FixtureOutcome{
        .{ .fixture = "picker", .status = "success" },
        .{ .fixture = "control", .status = "success" },
    };
    const original = try scores.scoreCorpus(arena, io, &labels, &.{
        .{ .fixture = "picker", .findings = &.{.{ .path = "menu.zig", .startLine = 10, .severity = .major }} },
    }, .{});
    const shifted = try scores.scoreCorpus(arena, io, &labels, &.{
        .{ .fixture = "picker", .findings = &.{.{ .path = "menu.zig", .startLine = 11, .severity = .minor }} },
    }, .{});
    try std.testing.expectEqual(original.counts, shifted.counts);
    try std.testing.expectEqual(original.f1, shifted.f1);
    const previous = try baseline.baselineFrom(arena, io, &labels, &runs, original, .{});
    const current = try baseline.baselineFrom(arena, io, &labels, &runs, shifted, .{});
    try std.testing.expectEqual(@as(u32, 2), previous.version);
    try std.testing.expectEqualStrings("control", previous.records[0].fixture);
    try std.testing.expectEqualStrings("picker", previous.records[1].fixture);
    try std.testing.expectEqual(@as(usize, 2), previous.records[1].anchors.len);
    try std.testing.expect(previous.records[1].anchors[1].anchoredLine == null);
    try std.testing.expect(previous.records[1].anchors[1].severity == null);
    const differences = try baseline.gate(arena, io, previous, current, .{});
    try std.testing.expectEqual(@as(u8, 1), differences.exitCode());
    try std.testing.expectEqual(@as(usize, 2), differences.disagreements.len);
    try std.testing.expectEqualStrings("picker: menu.zig:10 anchored at 10 -> 11", differences.disagreements[0]);
    try std.testing.expectEqualStrings("picker: menu.zig:10 severity major -> minor", differences.disagreements[1]);
    try std.testing.expectEqual(@as(u8, 0), (try baseline.gate(arena, io, previous, previous, .{})).exitCode());

    const exported = try std.json.Stringify.valueAlloc(arena, previous, .{});
    try std.testing.expect(std.mem.find(u8, exported, "\"reviewer\":\"deterministic\"") != null);
    try std.testing.expect(std.mem.find(u8, exported, "\"anchoredLine\":null,\"severity\":null") != null);
}

test "baseline gates preserve record order and distinguish missing data from drift" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const previous: baseline.Baseline = .{ .records = &.{
        .{ .fixture = "visible", .status = "success", .matches = 1, .falsePositives = 0, .falseNegatives = 0, .anchors = &.{} },
        .{ .fixture = "missing", .status = "success", .matches = 0, .falsePositives = 0, .falseNegatives = 0, .anchors = &.{} },
    } };
    const current: baseline.Baseline = .{ .records = &.{
        .{ .fixture = "visible", .status = "failed", .matches = 0, .falsePositives = 1, .falseNegatives = 1, .anchors = &.{} },
        .{ .fixture = "added", .status = "success", .matches = 0, .falsePositives = 0, .falseNegatives = 0, .anchors = &.{} },
    } };
    const differences = try baseline.gate(arena, io, previous, current, .{});
    try std.testing.expectEqual(@as(usize, 6), differences.disagreements.len);
    for (differences.disagreements, [_][]const u8{
        "visible: status success -> failed",
        "visible: matched bugs 1 -> 0",
        "visible: false positives 0 -> 1",
        "visible: missed bugs 0 -> 1",
        "added: not in the baseline",
        "missing: in the baseline but not in this run",
    }) |actual, expected| try std.testing.expectEqualStrings(expected, actual);
    const version_change = try baseline.gate(arena, io, .{ .version = 1, .records = &.{} }, current, .{});
    try std.testing.expectEqualStrings("baseline version 1 -> 2: re-record with --update", version_change.disagreements[0]);
    const unavailable = try baseline.gate(arena, io, null, current, .{});
    try std.testing.expectEqual(@as(u8, 2), unavailable.exitCode());
}

test "invalid and over-budget pairing never yields partial scores" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const labels = [_]model.Label{.{ .planted = .{ .fixture = "fixture", .file = "reference.zig", .line = 2, .severity = .info } }};
    const findings = [_]model.Finding{.{ .path = "reference.zig", .startLine = 2, .severity = .info }};
    try std.testing.expectError(error.InvalidTolerance, scores.matchFindings(arena, io, &labels, &findings, .{ .matchTolerance = -1 }));
    try std.testing.expectError(error.EvaluationLimit, scores.matchFindings(arena, io, &labels, &findings, .{ .max_candidates = 0 }));
    try std.testing.expectError(error.EvaluationLimit, scores.matchFindings(arena, io, &labels, &findings, .{ .max_comparisons = 0 }));
    try std.testing.expectError(error.DuplicateFixture, scores.scoreCorpus(arena, io, &labels, &.{
        .{ .fixture = "fixture", .findings = &findings },
        .{ .fixture = "fixture", .findings = &findings },
    }, .{}));
}
