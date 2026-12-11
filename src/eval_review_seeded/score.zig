//! Pair anchored observations with one planted label and score the fixed corpus.
const std = @import("std");
const model = @import("model.zig");
const evals = @import("../evals/common.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;

pub const ScorerId = "evals/review-seeded-bugs/f1";
pub const ScorerVersion = "1";
pub const Target = "evals/review-seeded-bugs/fixture";
pub const suite_name = "review-seeded-bugs";

pub const MatchedFinding = struct {
    label: model.Label.Planted,
    labelIndex: usize,
    finding: model.Finding,
    findingIndex: usize,
    findingLine: f64,
    lineOffset: f64,
    absoluteLineOffset: f64,
};

pub const Matching = struct {
    matches: []const MatchedFinding,
    unmatchedLabelIndexes: []const usize,
    unmatchedFindingIndexes: []const usize,
};

pub const FixtureScore = struct {
    fixture: []const u8,
    clean: bool,
    plantedBugs: usize,
    findings: usize,
    matches: usize = 0,
    falsePositives: usize = 0,
    falseNegatives: usize = 0,
};

pub const Counts = struct {
    fixtures: usize = 0,
    plantedBugs: usize = 0,
    cleanControls: usize = 0,
    findings: usize = 0,
    truePositives: usize = 0,
    falsePositives: usize = 0,
    falseNegatives: usize = 0,
    unknownFixtureFindings: usize = 0,
};

pub const CorpusScore = struct {
    counts: Counts,
    recall: f64,
    precision: f64,
    f1: f64,
    anchorAccuracy: struct {
        matchedFindings: usize,
        tightTolerance: f64,
        meanLineOffset: ?f64,
        meanAbsoluteLineOffset: ?f64,
        fractionWithinTightTolerance: ?f64,
    },
    severityCalibration: struct {
        matchedFindings: usize,
        exactSeverityMatchRate: ?f64,
        meanAbsoluteOrdinalError: ?f64,
    },
    fixtures: []const FixtureScore,
    matches: []const MatchedFinding,
};

const Candidate = struct {
    label: usize,
    finding: usize,
    line: f64,
    offset: f64,
    absolute: f64,
};

const Budget = struct {
    candidates: usize,
    comparisons: usize,
};

/// The returned text and arrays live in the supplied arena.
pub fn matchFindings(
    arena: Allocator,
    io: std.Io,
    labels: []const model.Label,
    findings: []const model.Finding,
    options: model.Options,
) Error!Matching {
    try options.validate();
    if (labels.len > options.max_labels or findings.len > options.max_findings) return error.EvaluationLimit;
    var budget: Budget = .{ .candidates = options.max_candidates, .comparisons = options.max_comparisons };
    return match(arena, io, labels, findings, options, &budget);
}

fn match(
    arena: Allocator,
    io: std.Io,
    labels: []const model.Label,
    findings: []const model.Finding,
    options: model.Options,
    budget: *Budget,
) Error!Matching {
    var temporary: std.heap.ArenaAllocator = .init(arena);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    var by_path: std.StringHashMapUnmanaged(std.ArrayList(usize)) = .empty;
    for (findings, 0..) |finding, index| {
        try io.checkCancel();
        try model.validateFinding(finding, options);
        if (finding.line() == null) continue;
        const path = try normalizedPath(scratch, finding.path);
        const slot = try by_path.getOrPut(scratch, path);
        if (!slot.found_existing) slot.value_ptr.* = .empty;
        try slot.value_ptr.append(scratch, index);
    }
    var candidates: std.ArrayList(Candidate) = .empty;
    for (labels, 0..) |label, index| {
        try io.checkCancel();
        try model.validateLabel(label, options);
        if (label != .planted) continue;
        const expected = label.planted;
        const path = try normalizedPath(scratch, expected.file);
        const same_path = by_path.get(path) orelse continue;
        if (same_path.items.len > budget.comparisons) return error.EvaluationLimit;
        budget.comparisons -= same_path.items.len;
        for (same_path.items) |finding_index| {
            const line = findings[finding_index].line() orelse continue;
            const offset = line - expected.line;
            const distance = @abs(offset);
            if (distance > options.matchTolerance) continue;
            if (budget.candidates == 0) return error.EvaluationLimit;
            budget.candidates -= 1;
            try candidates.append(scratch, .{
                .label = index,
                .finding = finding_index,
                .line = line,
                .offset = offset,
                .absolute = distance,
            });
        }
    }
    std.mem.sortUnstable(Candidate, candidates.items, {}, closer);
    const used_labels = try scratch.alloc(bool, labels.len);
    const used_findings = try scratch.alloc(bool, findings.len);
    @memset(used_labels, false);
    @memset(used_findings, false);
    var matches: std.ArrayList(MatchedFinding) = .empty;
    for (candidates.items) |candidate| {
        if (used_labels[candidate.label] or used_findings[candidate.finding]) continue;
        used_labels[candidate.label] = true;
        used_findings[candidate.finding] = true;
        try matches.append(arena, .{
            .label = try copyLabel(arena, labels[candidate.label].planted),
            .labelIndex = candidate.label,
            .finding = try copyFinding(arena, findings[candidate.finding]),
            .findingIndex = candidate.finding,
            .findingLine = candidate.line,
            .lineOffset = candidate.offset,
            .absoluteLineOffset = candidate.absolute,
        });
    }
    std.mem.sortUnstable(MatchedFinding, matches.items, {}, labelOrder);
    var unmatched_labels: std.ArrayList(usize) = .empty;
    var unmatched_findings: std.ArrayList(usize) = .empty;
    for (labels, used_labels, 0..) |label, used, index| {
        if (label == .planted and !used) try unmatched_labels.append(arena, index);
    }
    for (used_findings, 0..) |used, index| {
        if (!used) try unmatched_findings.append(arena, index);
    }
    return .{
        .matches = matches.items,
        .unmatchedLabelIndexes = unmatched_labels.items,
        .unmatchedFindingIndexes = unmatched_findings.items,
    };
}

fn normalizedPath(arena: Allocator, path: []const u8) Allocator.Error![]const u8 {
    const normalized = try arena.dupe(u8, path);
    std.mem.replaceScalar(u8, normalized, '\\', '/');
    var cursor: usize = 0;
    while (std.mem.startsWith(u8, normalized[cursor..], "./")) cursor += 2;
    return normalized[cursor..];
}

fn closer(_: void, left: Candidate, right: Candidate) bool {
    if (left.absolute != right.absolute) return left.absolute < right.absolute;
    if (left.finding != right.finding) return left.finding < right.finding;
    return left.label < right.label;
}

fn labelOrder(_: void, left: MatchedFinding, right: MatchedFinding) bool {
    return left.labelIndex < right.labelIndex;
}

fn copyLabel(arena: Allocator, input: model.Label.Planted) Allocator.Error!model.Label.Planted {
    var label = input;
    label.fixture = try arena.dupe(u8, input.fixture);
    label.file = try arena.dupe(u8, input.file);
    label.description = try arena.dupe(u8, input.description);
    return label;
}

fn copyFinding(arena: Allocator, input: model.Finding) Allocator.Error!model.Finding {
    var finding = input;
    finding.path = try arena.dupe(u8, input.path);
    if (input.content) |value| finding.content = try arena.dupe(u8, value);
    if (input.category) |value| finding.category = try arena.dupe(u8, value);
    if (input.confidence) |value| finding.confidence = try arena.dupe(u8, value);
    return finding;
}

const Fixture = struct {
    labels: std.ArrayList(model.Label) = .empty,
    findings: ?[]const model.Finding = null,
    planted: usize = 0,
};

pub fn scoreCorpus(
    arena: Allocator,
    io: std.Io,
    labels: []const model.Label,
    outcomes: []const model.FixtureFindings,
    options: model.Options,
) Error!CorpusScore {
    try options.validate();
    if (labels.len > options.max_labels or outcomes.len > options.max_fixtures) return error.EvaluationLimit;
    var temporary: std.heap.ArenaAllocator = .init(arena);
    defer temporary.deinit();
    const scratch = temporary.allocator();
    var by_fixture: std.StringHashMapUnmanaged(Fixture) = .empty;
    var counts: Counts = .{};
    for (labels) |label| {
        try io.checkCancel();
        try model.validateLabel(label, options);
        const slot = try by_fixture.getOrPut(scratch, label.fixture());
        if (!slot.found_existing) {
            if (by_fixture.count() > options.max_fixtures) return error.EvaluationLimit;
            slot.value_ptr.* = .{};
            counts.fixtures += 1;
        }
        try slot.value_ptr.labels.append(scratch, label);
        switch (label) {
            .clean => counts.cleanControls += 1,
            .planted => {
                slot.value_ptr.planted += 1;
                counts.plantedBugs += 1;
            },
        }
    }
    for (outcomes) |outcome| {
        try io.checkCancel();
        try model.validateFixture(outcome.fixture, options);
        const slot = try by_fixture.getOrPut(scratch, outcome.fixture);
        if (!slot.found_existing) {
            if (by_fixture.count() > options.max_fixtures) return error.EvaluationLimit;
            slot.value_ptr.* = .{};
        }
        if (slot.value_ptr.findings != null) return error.DuplicateFixture;
        if (outcome.findings.len > options.max_findings - counts.findings) return error.EvaluationLimit;
        slot.value_ptr.findings = outcome.findings;
        counts.findings += outcome.findings.len;
    }
    const names = try scratch.alloc([]const u8, by_fixture.count());
    var keys = by_fixture.keyIterator();
    for (names) |*key| key.* = keys.next().?.*;
    std.mem.sortUnstable([]const u8, names, {}, model.fixtureLess);

    const fixtures = try arena.alloc(FixtureScore, names.len);
    var all_matches: std.ArrayList(MatchedFinding) = .empty;
    var budget: Budget = .{ .candidates = options.max_candidates, .comparisons = options.max_comparisons };
    for (names, fixtures) |name, *score| {
        try io.checkCancel();
        const group = by_fixture.get(name).?;
        const findings = group.findings orelse &.{};
        const unknown = group.labels.items.len == 0;
        score.* = .{
            .fixture = try arena.dupe(u8, name),
            .clean = !unknown and group.planted == 0,
            .plantedBugs = group.planted,
            .findings = findings.len,
        };
        if (group.planted == 0) {
            for (findings) |finding| try model.validateFinding(finding, options);
            score.falsePositives = findings.len;
            if (unknown) counts.unknownFixtureFindings += findings.len;
        } else {
            const paired = try match(arena, io, group.labels.items, findings, options, &budget);
            score.matches = paired.matches.len;
            score.falsePositives = paired.unmatchedFindingIndexes.len;
            score.falseNegatives = paired.unmatchedLabelIndexes.len;
            try all_matches.appendSlice(arena, paired.matches);
        }
        counts.truePositives += score.matches;
        counts.falsePositives += score.falsePositives;
        counts.falseNegatives += score.falseNegatives;
    }
    return statistics(counts, fixtures, all_matches.items, options);
}

fn statistics(counts: Counts, fixtures: []const FixtureScore, matches: []const MatchedFinding, options: model.Options) CorpusScore {
    const recall = ratio(counts.truePositives, counts.plantedBugs);
    const precision = ratio(counts.truePositives, counts.truePositives + counts.falsePositives);
    var offset: f64 = 0;
    var absolute: f64 = 0;
    var within: usize = 0;
    var ordinal_error: f64 = 0;
    var equal: usize = 0;
    for (matches) |item| {
        offset += item.lineOffset;
        absolute += item.absoluteLineOffset;
        within += @intFromBool(item.absoluteLineOffset <= options.tightTolerance);
        const expected: i32 = @backingInt(item.label.severity);
        const observed: i32 = @backingInt(item.finding.severity);
        ordinal_error += @floatFromInt(@abs(expected - observed));
        equal += @intFromBool(expected == observed);
    }
    const count: f64 = @floatFromInt(matches.len);
    return .{
        .counts = counts,
        .recall = recall,
        .precision = precision,
        .f1 = if (precision + recall == 0) 0 else (2 * precision * recall) / (precision + recall),
        .anchorAccuracy = .{
            .matchedFindings = matches.len,
            .tightTolerance = options.tightTolerance,
            .meanLineOffset = if (count == 0) null else offset / count,
            .meanAbsoluteLineOffset = if (count == 0) null else absolute / count,
            .fractionWithinTightTolerance = if (count == 0) null else ratio(within, matches.len),
        },
        .severityCalibration = .{
            .matchedFindings = matches.len,
            .exactSeverityMatchRate = if (count == 0) null else ratio(equal, matches.len),
            .meanAbsoluteOrdinalError = if (count == 0) null else ordinal_error / count,
        },
        .fixtures = fixtures,
        .matches = matches,
    };
}

fn ratio(numerator: usize, denominator: usize) f64 {
    if (denominator == 0) return 1;
    return @as(f64, @floatFromInt(numerator)) / @as(f64, @floatFromInt(denominator));
}

pub const Grade = struct {
    score: f64,
    stepKey: []const u8,
    latencyMs: f64 = 0,
    target: []const u8 = Target,
};

/// Failed and skipped cases have no score, even when their empty findings match a clean control.
pub fn scoreCase(
    arena: Allocator,
    io: std.Io,
    label: model.Label,
    observation: model.RecordedReview,
    options: model.Options,
) Error!evals.Result(Grade) {
    try io.checkCancel();
    try options.validate();
    try model.validateLabel(label, options);
    try model.validateFixture(observation.fixture, options);
    if (!std.mem.eql(u8, label.fixture(), observation.fixture)) return error.InvalidFixture;
    if (observation.status == .failed or observation.status == .skipped) return .{ .refused = .{
        .code = .executor,
        .message = try std.fmt.allocPrint(arena, "Review of fixture '{s}' ended {s}: nothing was reviewed, so there are no findings to score", .{ observation.fixture, @tagName(observation.status) }),
    } };
    var temporary: std.heap.ArenaAllocator = .init(arena);
    defer temporary.deinit();
    const score = try scoreCorpus(temporary.allocator(), io, &.{label}, &.{
        .{ .fixture = observation.fixture, .findings = observation.findings },
    }, options);
    return .{ .ok = .{
        .score = score.f1,
        .stepKey = try std.fmt.allocPrint(arena, "{s}/{s}", .{ suite_name, observation.fixture }),
    } };
}
