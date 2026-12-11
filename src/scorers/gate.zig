//! Fixed-suite grading, with findings and unavailable observations kept distinct.
const std = @import("std");
const common = @import("common.zig");
const Allocator = common.Allocator;
const Strings = []const []const u8;

pub const Code = enum {
    invalid_threshold,
    invalid_score,
    mean_below_threshold,
    min_below_threshold,
    case_below_threshold,
};

pub const Sample = struct {
    case_name: []const u8,
    step_key: []const u8,
    scorer: []const u8,
    observation: Observation,

    pub const Observation = union(enum) {
        score: struct { value: f64, reason: ?[]const u8 = null },
        inconclusive: []const u8,
    };
};

pub const InvalidScoreSample = struct { case_name: []const u8, step_key: []const u8, scorer: []const u8, value: f64 };
pub const ScoreGateError = struct {
    code: Code,
    threshold: ?f64 = null,
    actual: ?f64 = null,
    samples: ?[]const InvalidScoreSample = null,

    pub const tag = "ScoreGateError";
};

pub const Verdict = union(enum) {
    passed: struct { inconclusive: Strings },
    failed: struct { reasons: Strings, inconclusive: Strings },
    inconclusive: struct { reasons: Strings },

    pub fn jsonStringify(verdict: Verdict, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (verdict) {
            .passed => |item| try writer.write(.{ ._tag = "Passed", .inconclusive = item.inconclusive }),
            .failed => |item| try writer.write(.{
                ._tag = "Failed",
                .reasons = item.reasons,
                .inconclusive = item.inconclusive,
            }),
            .inconclusive => |item| try writer.write(.{ ._tag = "Inconclusive", .reasons = item.reasons }),
        }
    }
};

pub const Assessment = union(enum) { verdict: Verdict, refused: ScoreGateError };
pub const Threshold = struct { case_name: []const u8, minimum: f64 };
pub const Grade = struct { exit_code: u8, summary: []const u8 };

pub const Expectation = struct {
    samples: []const Sample,

    pub fn mean(expectation: Expectation, arena: Allocator, threshold: f64) Allocator.Error!Assessment {
        return expectation.global(arena, threshold, .mean_below_threshold);
    }

    pub fn min(expectation: Expectation, arena: Allocator, threshold: f64) Allocator.Error!Assessment {
        return expectation.global(arena, threshold, .min_below_threshold);
    }

    fn global(expectation: Expectation, arena: Allocator, threshold: f64, code: Code) Allocator.Error!Assessment {
        if (!common.validScore(threshold)) return thresholdError(threshold);
        if (try validateSamples(arena, expectation.samples)) |failure| return .{ .refused = failure };
        var observed: Unique = .{};
        defer observed.deinit(arena);
        var count: usize = 0;
        var sum: f64 = 0;
        var lowest: f64 = 1;
        for (expectation.samples) |sample| switch (sample.observation) {
            .score => |entry| {
                count += 1;
                sum += entry.value;
                lowest = @min(lowest, entry.value);
            },
            .inconclusive => |reason| try observed.add(arena, reason),
        };
        if (count == 0) {
            const note = if (code == .mean_below_threshold)
                "No score samples for mean gate"
            else
                "No score samples for min gate";
            try observed.add(arena, note);
            return .{ .verdict = .{ .inconclusive = .{ .reasons = try observed.finish(arena) } } };
        }
        const arithmetic = code == .mean_below_threshold;
        const actual = if (arithmetic) sum / @as(f64, @floatFromInt(count)) else lowest;
        const tolerance: f64 = if (arithmetic) 1e-9 else 0;
        const faults = try observed.finish(arena);
        if (actual < threshold - tolerance) {
            const note = try breach(arena, code, null, threshold, actual);
            const reasons = try arena.dupe([]const u8, &.{note});
            return .{ .verdict = .{ .failed = .{ .inconclusive = faults, .reasons = reasons } } };
        }
        return .{ .verdict = .{ .passed = .{ .inconclusive = faults } } };
    }

    pub fn perCase(
        expectation: Expectation,
        arena: Allocator,
        thresholds: []const Threshold,
    ) Allocator.Error!Assessment {
        for (thresholds) |threshold| {
            if (!common.validScore(threshold.minimum)) return thresholdError(threshold.minimum);
        }
        if (try validateSamples(arena, expectation.samples)) |failure| return .{ .refused = failure };
        var measures: std.StringHashMapUnmanaged(f64) = .empty;
        defer measures.deinit(arena);
        var observed: Unique = .{};
        defer observed.deinit(arena);
        for (expectation.samples) |sample| switch (sample.observation) {
            .score => |entry| {
                const slot = try measures.getOrPut(arena, sample.case_name);
                const actual = if (slot.found_existing) @min(slot.value_ptr.*, entry.value) else entry.value;
                slot.value_ptr.* = actual;
            },
            .inconclusive => |reason| try observed.add(arena, reason),
        };
        var reasons: std.ArrayList([]const u8) = .empty;
        defer reasons.deinit(arena);
        var measured: usize = 0;
        for (thresholds) |threshold| {
            const value = measures.get(threshold.case_name) orelse {
                const note = try std.fmt.allocPrint(arena, "No score samples for case {s}", .{threshold.case_name});
                try observed.add(arena, note);
                continue;
            };
            measured += 1;
            if (value < threshold.minimum) try reasons.append(
                arena,
                try breach(arena, .case_below_threshold, threshold.case_name, threshold.minimum, value),
            );
        }
        const faults = try observed.finish(arena);
        if (measured == 0 and thresholds.len > 0) return .{ .verdict = .{ .inconclusive = .{ .reasons = faults } } };
        if (reasons.items.len == 0) return .{ .verdict = .{ .passed = .{ .inconclusive = faults } } };
        return .{ .verdict = .{ .failed = .{ .inconclusive = faults, .reasons = try reasons.toOwnedSlice(arena) } } };
    }
};

pub fn expectScores(samples: []const Sample) Expectation {
    return .{ .samples = samples };
}

pub fn validateSamples(arena: Allocator, samples: []const Sample) Allocator.Error!?ScoreGateError {
    var invalid: std.ArrayList(InvalidScoreSample) = .empty;
    defer invalid.deinit(arena);
    for (samples) |sample| {
        if (sample.observation != .score or common.validScore(sample.observation.score.value)) continue;
        try invalid.append(arena, .{
            .case_name = sample.case_name,
            .step_key = sample.step_key,
            .scorer = sample.scorer,
            .value = sample.observation.score.value,
        });
    }
    if (invalid.items.len == 0) return null;
    const actual = invalid.items[0].value;
    return .{ .code = .invalid_score, .actual = actual, .samples = try invalid.toOwnedSlice(arena) };
}

fn thresholdError(threshold: f64) Assessment {
    return .{ .refused = .{ .code = .invalid_threshold, .threshold = threshold } };
}

fn rounded(value: f64) f64 {
    var scientific: [32]u8 = undefined;
    const printed = std.fmt.bufPrint(&scientific, "{e:.5}", .{value}) catch return value;
    return std.fmt.parseFloat(f64, printed) catch value;
}

fn breach(arena: Allocator, code: Code, case_name: ?[]const u8, threshold: f64, actual: f64) Allocator.Error![]u8 {
    const limit = rounded(threshold);
    const display = if (rounded(actual) == limit) actual else rounded(actual);
    if (case_name) |name| return std.fmt.allocPrint(
        arena,
        "{s}: case '{s}', threshold {d}, actual {d}",
        .{ @tagName(code), name, limit, display },
    );
    return std.fmt.allocPrint(arena, "{s}: threshold {d}, actual {d}", .{ @tagName(code), limit, display });
}

const Unique = struct {
    seen: std.StringHashMapUnmanaged(void) = .empty,
    values: std.ArrayList([]const u8) = .empty,

    fn add(list: *Unique, arena: Allocator, value: []const u8) Allocator.Error!void {
        const entry = try list.seen.getOrPut(arena, value);
        if (!entry.found_existing) try list.values.append(arena, value);
    }

    fn addAll(list: *Unique, arena: Allocator, values: Strings) Allocator.Error!void {
        for (values) |value| try list.add(arena, value);
    }

    fn finish(list: *Unique, arena: Allocator) Allocator.Error!Strings {
        return list.values.toOwnedSlice(arena);
    }

    fn deinit(list: *Unique, arena: Allocator) void {
        list.values.deinit(arena);
        list.seen.deinit(arena);
    }
};

pub fn combine(arena: Allocator, verdicts: []const Verdict, environmental_faults: Strings) Allocator.Error!Verdict {
    var failed: Unique = .{};
    defer failed.deinit(arena);
    var undecided: Unique = .{};
    defer undecided.deinit(arena);
    var observed: Unique = .{};
    defer observed.deinit(arena);
    try observed.addAll(arena, environmental_faults);
    var has_failure = false;
    var has_undecided = false;
    for (verdicts) |verdict| switch (verdict) {
        .passed => |item| try observed.addAll(arena, item.inconclusive),
        .failed => |item| {
            has_failure = true;
            try failed.addAll(arena, item.reasons);
            try observed.addAll(arena, item.inconclusive);
        },
        .inconclusive => |item| {
            has_undecided = true;
            try undecided.addAll(arena, item.reasons);
        },
    };
    if (has_failure) {
        if (failed.values.items.len == 0) try failed.add(arena, "A gate failed without a stated reason");
        try observed.addAll(arena, undecided.values.items);
        return .{ .failed = .{ .reasons = try failed.finish(arena), .inconclusive = try observed.finish(arena) } };
    }
    if (has_undecided) {
        try undecided.addAll(arena, observed.values.items);
        if (undecided.values.items.len == 0) try undecided.add(arena, "A gate was undecidable without a stated reason");
        return .{ .inconclusive = .{ .reasons = try undecided.finish(arena) } };
    }
    const faults = try observed.finish(arena);
    if (verdicts.len == 0 and faults.len > 0) return .{ .inconclusive = .{ .reasons = faults } };
    return .{ .passed = .{ .inconclusive = faults } };
}

pub fn grade(arena: Allocator, verdict: Verdict) Allocator.Error!Grade {
    return switch (verdict) {
        .inconclusive => |item| blk: {
            const reasons = try std.mem.join(arena, "; ", item.reasons);
            break :blk .{ .exit_code = 5, .summary = try std.mem.concat(arena, u8, &.{ "inconclusive: ", reasons }) };
        },
        .passed => |item| if (item.inconclusive.len == 0) .{ .exit_code = 0, .summary = "passed" } else .{
            .exit_code = 5,
            .summary = try std.mem.concat(arena, u8, &.{
                "passed every gate with unresolved: ",
                try std.mem.join(arena, "; ", item.inconclusive),
            }),
        },
        .failed => |item| blk: {
            const failed = try std.mem.join(arena, "; ", item.reasons);
            if (item.inconclusive.len == 0) {
                break :blk .{ .exit_code = 1, .summary = try std.mem.concat(arena, u8, &.{ "failed: ", failed }) };
            }
            const faults = try std.mem.join(arena, "; ", item.inconclusive);
            const delimiter = if (item.reasons.len == 0) "unresolved: " else "; unresolved: ";
            const summary = try std.mem.concat(arena, u8, &.{ "failed: ", failed, delimiter, faults });
            break :blk .{ .exit_code = 1, .summary = summary };
        },
    };
}

test "a drifting mean meets its threshold and missing observations affect the exit convention" {
    var state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer state.deinit();
    const arena = state.allocator();
    const scores = expectScores(&.{
        .{ .case_name = "a", .step_key = "1", .scorer = "runner", .observation = .{ .score = .{ .value = 0.6 } } },
        .{ .case_name = "a", .step_key = "2", .scorer = "runner", .observation = .{ .score = .{ .value = 0.7 } } },
        .{ .case_name = "b", .step_key = "3", .scorer = "runner", .observation = .{ .score = .{ .value = 0.8 } } },
        .{ .case_name = "c", .step_key = "4", .scorer = "runner", .observation = .{ .inconclusive = "unavailable" } },
    });
    const passed = (try scores.mean(arena, 0.7)).verdict;
    try std.testing.expect(passed == .passed);
    try std.testing.expectEqual(@as(u8, 5), (try grade(arena, passed)).exit_code);
    const failed = (try scores.perCase(arena, &.{
        .{ .case_name = "a", .minimum = 0.7 },
        .{ .case_name = "c", .minimum = 0.7 },
    })).verdict;
    try std.testing.expectEqualStrings(
        "case_below_threshold: case 'a', threshold 0.7, actual 0.6",
        failed.failed.reasons[0],
    );
    try std.testing.expectEqualStrings("No score samples for case c", failed.failed.inconclusive[1]);
    try std.testing.expectEqual(@as(u8, 1), (try grade(arena, failed)).exit_code);
    const unresolved = (try scores.perCase(arena, &.{.{ .case_name = "c", .minimum = 0.7 }})).verdict;
    try std.testing.expectEqual(@as(u8, 5), (try grade(arena, unresolved)).exit_code);
}

test "gate validation reports all malformed samples and combine honors verdict tags" {
    var state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer state.deinit();
    const arena = state.allocator();
    const scores = expectScores(&.{
        .{ .case_name = "a", .step_key = "1", .scorer = "runner", .observation = .{ .score = .{ .value = -1 } } },
        .{ .case_name = "b", .step_key = "2", .scorer = "runner", .observation = .{ .score = .{ .value = 2 } } },
    });
    const threshold = (try scores.min(arena, 2)).refused;
    try std.testing.expectEqual(Code.invalid_threshold, threshold.code);
    const invalid = (try scores.perCase(arena, &.{})).refused;
    try std.testing.expectEqual(Code.invalid_score, invalid.code);
    try std.testing.expectEqual(@as(f64, -1), invalid.actual.?);
    try std.testing.expectEqual(@as(usize, 2), invalid.samples.?.len);
    try std.testing.expectEqualStrings("2", invalid.samples.?[1].step_key);
    const merged = try combine(arena, &.{
        .{ .inconclusive = .{ .reasons = &.{"judge failed"} } },
        .{ .failed = .{ .reasons = &.{}, .inconclusive = &.{"judge failed"} } },
    }, &.{"environment"});
    try std.testing.expectEqualStrings("A gate failed without a stated reason", merged.failed.reasons[0]);
    try std.testing.expectEqualStrings("environment", merged.failed.inconclusive[0]);
    try std.testing.expectEqualStrings("judge failed", merged.failed.inconclusive[1]);
    try std.testing.expectEqual(@as(usize, 2), merged.failed.inconclusive.len);
    const wire = try std.json.Stringify.valueAlloc(arena, merged, .{});
    try std.testing.expect(std.mem.indexOf(u8, wire, "\"_tag\":\"Failed\"") != null);
}
