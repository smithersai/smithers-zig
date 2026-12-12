//! Pairwise comparison of fixed-suite runs with their committed baseline.
const std = @import("std");
const common = @import("common.zig");
const model = @import("model.zig");
const committed = @import("baseline.zig");
const Allocator = common.Allocator;

pub const Tolerances = struct { absolute: f64 = 0, relative: f64 = 0 };

pub const Regression = struct {
    case_name: []const u8,
    scorer: []const u8,
    baseline: committed.Record,
    actual: model.Observation,
    drop: f64,
};

pub const Nondeterminism = struct {
    case_name: []const u8,
    scorer: []const u8,
    baseline: committed.Record,
    actual: model.Observation,
    delta: f64,
};

pub const Missing = struct {
    side: enum { baseline, run },
    case_name: []const u8,
    scorer: []const u8,
    scorer_name: ?[]const u8,
    step_key: []const u8,
};

pub const Report = struct {
    suite: []const u8,
    baseline: committed.Baseline,
    run: model.RunResult,
    regressions: []const Regression,
    nondeterminism: []const Nondeterminism,
    missing: []const Missing,
    samples: []const model.Observation,
    inconclusive: []const model.Observation,
};

/// The report borrows immutable baseline and run data. Matching storage belongs to arena.
pub fn compare(
    arena: Allocator,
    baseline: committed.Baseline,
    run: model.RunResult,
    tolerances: Tolerances,
) Allocator.Error!common.Result(Report) {
    if (try validate(arena, baseline, run, tolerances)) |problem| return .{ .refused = problem };
    var groups: std.StringArrayHashMapUnmanaged(Group) = .empty;
    defer groups.deinit(arena);
    for (baseline.records) |record| {
        const key = try common.tupleKey(arena, &.{ record.case_name, record.scorer });
        const entry = try groups.getOrPut(arena, key);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        try entry.value_ptr.expected.append(arena, record);
    }
    var samples: std.ArrayList(model.Observation) = .empty;
    var inconclusive: std.ArrayList(model.Observation) = .empty;
    for (run.observations) |*observation| {
        var observed = observation.*;
        observed.origin = observation.reference();
        if (observed.outcome == .inconclusive) {
            try inconclusive.append(arena, observed);
            continue;
        }
        try samples.append(arena, observed);
        const key = try common.tupleKey(arena, &.{ observed.case_name, observed.scorer });
        const entry = try groups.getOrPut(arena, key);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        try entry.value_ptr.observed.append(arena, observed);
    }
    var comparisons: Findings = .{ .tolerances = tolerances };
    for (groups.values()) |*group| {
        try comparisons.match(arena, group);
        group.expected.deinit(arena);
        group.observed.deinit(arena);
    }
    return .{ .ok = .{
        .suite = run.suite,
        .baseline = baseline,
        .run = run,
        .regressions = try comparisons.regressions.toOwnedSlice(arena),
        .nondeterminism = try comparisons.nondeterminism.toOwnedSlice(arena),
        .missing = try comparisons.missing.toOwnedSlice(arena),
        .samples = try samples.toOwnedSlice(arena),
        .inconclusive = try inconclusive.toOwnedSlice(arena),
    } };
}

fn validate(
    arena: Allocator,
    baseline: committed.Baseline,
    run: model.RunResult,
    tolerances: Tolerances,
) Allocator.Error!?common.EvalError {
    if (!validTolerance(tolerances.absolute)) {
        const message = "Absolute tolerance must be finite and non-negative";
        return common.errorAt(.invalid_tolerance, message, "tolerances.absolute");
    }
    if (!validTolerance(tolerances.relative)) {
        const message = "Relative tolerance must be finite and non-negative";
        return common.errorAt(.invalid_tolerance, message, "tolerances.relative");
    }
    if (!std.mem.eql(u8, baseline.suite, run.suite)) {
        const message = try std.fmt.allocPrint(
            arena,
            "Baseline belongs to suite '{s}', but the run is suite '{s}'",
            .{ baseline.suite, run.suite },
        );
        return common.errorAt(.invalid_baseline, try common.flatten(arena, message), "baseline.suite");
    }
    var foreign_suites: std.StringArrayHashMapUnmanaged(void) = .empty;
    defer foreign_suites.deinit(arena);
    for (baseline.records) |record| {
        if (!std.mem.eql(u8, record.suite, run.suite)) try foreign_suites.put(arena, record.suite, {});
    }
    if (foreign_suites.count() > 0) {
        const names = try std.mem.join(arena, "', '", foreign_suites.keys());
        const message = try std.fmt.allocPrint(
            arena,
            "Baseline holds records for suite '{s}', but the run is suite '{s}'",
            .{ names, run.suite },
        );
        return common.errorAt(.invalid_baseline, try common.flatten(arena, message), "baseline.records");
    }
    for (baseline.records, 0..) |record, index| {
        if (common.validScore(record.score)) continue;
        const at = try std.fmt.allocPrint(arena, "baseline.records[{d}].score", .{index});
        return common.errorAt(.invalid_baseline, "Baseline score must be a finite number in [0, 1]", at);
    }
    return null;
}

fn validTolerance(value: f64) bool {
    return std.math.isFinite(value) and value >= 0;
}

fn exceeds(move: f64, tolerance: f64) bool {
    if (tolerance == 0) return move > 0;
    return move - tolerance > 8 * std.math.floatEps(f64) * @max(1, tolerance);
}

const Group = struct {
    expected: std.ArrayList(committed.Record) = .empty,
    observed: std.ArrayList(model.Observation) = .empty,
};

const Findings = struct {
    tolerances: Tolerances,
    regressions: std.ArrayList(Regression) = .empty,
    nondeterminism: std.ArrayList(Nondeterminism) = .empty,
    missing: std.ArrayList(Missing) = .empty,

    fn match(findings: *Findings, arena: Allocator, group: *Group) Allocator.Error!void {
        const expected = group.expected.items;
        const observed = group.observed.items;
        // Stable step-and-score ordering pairs equal keys before any leftovers.
        std.mem.sort(committed.Record, expected, {}, expectedLess);
        std.mem.sort(model.Observation, observed, {}, observedLess);
        var left: usize = 0;
        var right: usize = 0;
        var left_kept: usize = 0;
        var right_kept: usize = 0;
        while (left < expected.len and right < observed.len) {
            switch (common.compareText(expected[left].step_key, observed[right].step_key)) {
                .eq => {
                    try findings.pair(arena, expected[left], observed[right]);
                    left += 1;
                    right += 1;
                },
                .lt => {
                    expected[left_kept] = expected[left];
                    left_kept += 1;
                    left += 1;
                },
                .gt => {
                    observed[right_kept] = observed[right];
                    right_kept += 1;
                    right += 1;
                },
            }
        }
        const left_tail = expected.len - left;
        const right_tail = observed.len - right;
        std.mem.copyForwards(committed.Record, expected[left_kept..][0..left_tail], expected[left..]);
        std.mem.copyForwards(model.Observation, observed[right_kept..][0..right_tail], observed[right..]);
        const remaining_expected = expected[0 .. left_kept + left_tail];
        const remaining_observed = observed[0 .. right_kept + right_tail];
        const paired = @min(remaining_expected.len, remaining_observed.len);
        for (remaining_expected[0..paired], remaining_observed[0..paired]) |prior, current| {
            try findings.pair(arena, prior, current);
        }
        for (remaining_expected[paired..]) |entry| try findings.missing.append(arena, .{
            .side = .run,
            .case_name = entry.case_name,
            .scorer = entry.scorer,
            .scorer_name = entry.scorer_name,
            .step_key = entry.step_key,
        });
        for (remaining_observed[paired..]) |entry| try findings.missing.append(arena, .{
            .side = .baseline,
            .case_name = entry.case_name,
            .scorer = entry.scorer,
            .scorer_name = entry.scorer_name,
            .step_key = entry.step_key,
        });
    }

    fn pair(
        findings: *Findings,
        arena: Allocator,
        expected: committed.Record,
        observed: model.Observation,
    ) Allocator.Error!void {
        const score = observed.value() orelse return;
        const delta = score - expected.score;
        const magnitude = @abs(delta);
        const fraction = magnitude / @max(@abs(expected.score), 1e-12);
        const tolerances = findings.tolerances;
        if (!exceeds(magnitude, tolerances.absolute) or !exceeds(fraction, tolerances.relative)) return;
        if (std.mem.eql(u8, expected.step_key, observed.step_key)) {
            try findings.nondeterminism.append(arena, .{
                .case_name = observed.case_name,
                .scorer = observed.scorer,
                .baseline = expected,
                .actual = observed,
                .delta = delta,
            });
        } else if (delta < 0) try findings.regressions.append(arena, .{
            .case_name = observed.case_name,
            .scorer = observed.scorer,
            .baseline = expected,
            .actual = observed,
            .drop = -delta,
        });
    }
};

fn expectedLess(_: void, first: committed.Record, second: committed.Record) bool {
    return switch (common.compareText(first.step_key, second.step_key)) {
        .lt => true,
        .gt => false,
        .eq => first.score < second.score,
    };
}

fn observedLess(_: void, first: model.Observation, second: model.Observation) bool {
    return switch (common.compareText(first.step_key, second.step_key)) {
        .lt => true,
        .gt => false,
        .eq => scoreLess(first.value().?, second.value().?),
    };
}

fn scoreLess(first: f64, second: f64) bool {
    if (std.math.isNan(first)) return false;
    return first < second or std.math.isNan(second);
}
