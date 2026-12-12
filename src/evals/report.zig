//! Deterministic, escaped Markdown for eval regression reports.
const std = @import("std");
const common = @import("common.zig");
const regression = @import("regression.zig");
const wire = @import("report_json.zig");

pub const version = wire.version;
pub const data = wire.data;
pub const writeJson = wire.writeJson;
pub const json = wire.json;
pub const CanonicalJson = wire.CanonicalJson;

const Allocator = common.Allocator;
const Writer = std.Io.Writer;
pub const max_cell_length = 240;

/// Writes a report without embedding arbitrary target execution output.
pub fn writeMarkdown(allocator: Allocator, writer: *Writer, report: regression.Report) (Allocator.Error || Writer.Error)!void {
    try writer.writeAll("# Evaluation report: ");
    try cell(writer, report.suite);
    try writer.print("\n\n- Regressions: {d}\n- Nondeterminism: {d}\n- Missing observations: {d}\n- Inconclusive observations: {d}\n", .{
        report.regressions.len, report.nondeterminism.len, report.missing.len, report.inconclusive.len,
    });
    var failures: usize = 0;
    for (report.run.cases) |item| failures += @intFromBool(item.failure != null);
    try writer.print("- Failed cases: {d}\n", .{failures});
    if (report.run.trials_summary) |trials| {
        var repeated = false;
        var stderr: f64 = 0;
        for (trials.per_case) |item| {
            repeated = repeated or item.summary.n > 1;
            stderr += item.summary.stderr;
        }
        if (repeated) {
            try writer.writeAll("- pass@1: ");
            try fixed(allocator, writer, trials.pass_at_1);
            try writer.writeByte('\n');
            const k = report.run.k orelse 1;
            if (k > 1) {
                try writer.print("- pass@{d}: ", .{k});
                try fixed(allocator, writer, trials.pass_at_k);
                try writer.print("\n- pass^{d}: ", .{k});
                try fixed(allocator, writer, trials.pass_hat_k);
                try writer.writeByte('\n');
            }
            try writer.writeAll("- stderr: ");
            try fixed(allocator, writer, stderr / @as(f64, @floatFromInt(trials.cases)));
            try writer.writeByte('\n');
        }
    }

    if (report.regressions.len != 0) {
        try section(writer, "Regressions", "Case | Scorer | Baseline | Actual | Drop", "--- | --- | ---: | ---: | ---:");
        for (report.regressions) |item| {
            try startScoredRow(allocator, writer, item.case_name, item.scorer, item.actual.scorer_name);
            try rowScores(allocator, writer, item.baseline.score, item.actual.value(), item.drop);
        }
    }
    if (report.nondeterminism.len != 0) {
        try section(writer, "Nondeterminism", "Case | Scorer | Step key | Baseline | Actual | Delta", "--- | --- | --- | ---: | ---: | ---:");
        for (report.nondeterminism) |item| {
            try startScoredRow(allocator, writer, item.case_name, item.scorer, item.actual.scorer_name);
            try cell(writer, item.actual.step_key);
            try writer.writeAll(" | ");
            try rowScores(allocator, writer, item.baseline.score, item.actual.value(), item.delta);
        }
    }
    if (failures != 0) {
        try section(writer, "Case failures", "Case | Code | Message", "--- | --- | ---");
        for (report.run.cases) |item| {
            const failure = item.failure orelse continue;
            try rowText(writer, &.{ item.case_name, @tagName(failure.code), failure.message });
        }
    }
    if (report.missing.len != 0) {
        try section(writer, "Missing observations", "Side | Case | Scorer | Step key", "--- | --- | --- | ---");
        for (report.missing) |item| {
            const label = try common.label(allocator, item.scorer, item.scorer_name);
            defer if (label.ptr != item.scorer.ptr) allocator.free(label);
            try rowText(writer, &.{ @tagName(item.side), item.case_name, label, item.step_key });
        }
    }
    if (report.inconclusive.len != 0) {
        try section(writer, "Inconclusive", "Case | Scorer | Step key | Reason", "--- | --- | --- | ---");
        for (report.inconclusive) |item| {
            const label = try common.label(allocator, item.scorer, item.scorer_name);
            defer if (label.ptr != item.scorer.ptr) allocator.free(label);
            const reason = if (item.outcome == .inconclusive) item.outcome.inconclusive.reason else "";
            try rowText(writer, &.{ item.case_name, label, item.step_key, reason });
        }
    }
}

/// The caller owns the returned bytes.
pub fn markdown(allocator: Allocator, report: regression.Report) Allocator.Error![]u8 {
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    writeMarkdown(allocator, &output.writer, report) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

fn section(writer: *Writer, heading: []const u8, columns: []const u8, alignment: []const u8) Writer.Error!void {
    try writer.print("\n## {s}\n\n| {s} |\n| {s} |\n", .{ heading, columns, alignment });
}

fn rowText(writer: *Writer, columns: []const []const u8) Writer.Error!void {
    try writer.writeAll("| ");
    for (columns, 0..) |value, index| {
        if (index != 0) try writer.writeAll(" | ");
        try cell(writer, value);
    }
    try writer.writeAll(" |\n");
}

fn startScoredRow(allocator: Allocator, writer: *Writer, name: []const u8, scorer: []const u8, scorer_name: ?[]const u8) (Allocator.Error || Writer.Error)!void {
    const label = try common.label(allocator, scorer, scorer_name);
    defer if (label.ptr != scorer.ptr) allocator.free(label);
    try writer.writeAll("| ");
    try cell(writer, name);
    try writer.writeAll(" | ");
    try cell(writer, label);
    try writer.writeAll(" | ");
}

fn rowScores(allocator: Allocator, writer: *Writer, baseline: f64, actual: ?f64, difference: f64) (Allocator.Error || Writer.Error)!void {
    try fixed(allocator, writer, baseline);
    try writer.writeAll(" | ");
    try fixed(allocator, writer, actual orelse std.math.nan(f64));
    try writer.writeAll(" | ");
    try fixed(allocator, writer, difference);
    try writer.writeAll(" |\n");
}

fn cell(writer: *Writer, input: []const u8) Writer.Error!void {
    var tokens = (std.unicode.Wtf8View.init(input) catch return writer.writeAll("[unreadable]")).iterator();
    var units: usize = 0;
    while (tokens.nextCodepointSlice()) |part| {
        const point = std.unicode.wtf8Decode(part) catch return writer.writeAll("[unreadable]");
        const escape = point < 0x80 and std.mem.findScalar(u8, "\\|`*_[]<>!#~&.:@", @intCast(point)) != null;
        const width = if (point > 0xffff or escape) @as(usize, 2) else 1;
        if (units + width > max_cell_length) return writer.writeAll("…");
        units += width;
        if (common.isControl(point)) {
            try writer.writeByte(' ');
            continue;
        }
        if (escape) try writer.writeByte('\\');
        try writer.writeAll(if (std.unicode.isSurrogateCodepoint(point)) "\u{fffd}" else part);
    }
}

fn fixed(allocator: Allocator, writer: *Writer, value: f64) (Allocator.Error || Writer.Error)!void {
    const magnitude = @abs(value);
    if (!std.math.isFinite(value)) return writer.writeAll(try common.numberText(allocator, value));
    if (magnitude >= 1e21) {
        const rendered = try common.numberText(allocator, value);
        defer allocator.free(rendered);
        return writer.writeAll(rendered);
    }
    // Round the exact binary64 rational, avoiding an intermediate floating-point
    // multiplication that can round a value onto a decimal half-way point.
    const raw: u64 = @bitCast(magnitude);
    const encoded_exponent: u11 = @truncate(raw >> 52);
    const fraction = raw & ((1 << 52) - 1);
    const significand = if (encoded_exponent == 0) fraction else fraction | (1 << 52);
    const exponent: i32 = if (encoded_exponent == 0) -1074 else @as(i32, encoded_exponent) - 1075;
    const scaled = @as(u128, significand) * 1_000_000;
    const rounded = if (exponent >= 0) scaled << @as(u7, @intCast(exponent)) else roundedBelow(scaled, -exponent);
    if (value < 0) try writer.writeByte('-');
    try writer.print("{d}.{d:0>6}", .{ rounded / 1_000_000, rounded % 1_000_000 });
}

fn roundedBelow(scaled: u128, exponent: i32) u128 {
    if (exponent > 127) return 0;
    const shift: u7 = @intCast(exponent);
    const halfway = @as(u128, 1) << (shift - 1);
    return (scaled >> shift) + @intFromBool(scaled & halfway != 0);
}

test "eval Markdown report escapes hostile values and lists actionable rows" {
    const model = @import("model.zig");
    const AllocatorFixture = struct {
        const name = "a|b";
        const score: model.Observation = .{
            .case_name = name,
            .scorer = "scorer-long-key",
            .scorer_name = "Judge@example.test",
            .step_key = "step:2",
            .at = "2026-01-01T00:00:00.000Z",
            .outcome = .{ .score = .{ .value = 0.25 } },
        };
    };
    const allocator = std.testing.allocator;
    const baseline: @import("baseline.zig").Record = .{ .suite = "suite", .case_name = AllocatorFixture.name, .scorer = AllocatorFixture.score.scorer, .step_key = "step:1", .score = 0.8 };
    const value: regression.Report = .{
        .suite = "# <suite>\nnext",
        .baseline = .{ .suite = "suite", .records = &.{} },
        .run = .{ .run_id = "run", .suite = "suite", .cases = &.{.{
            .case_name = "`case`",
            .failure = .{ .code = .executor, .message = "oops\u{009b}\n@notify" },
        }} },
        .regressions = &.{.{
            .case_name = AllocatorFixture.name,
            .scorer = AllocatorFixture.score.scorer,
            .baseline = baseline,
            .actual = AllocatorFixture.score,
            .drop = 0.55,
        }},
        .nondeterminism = &.{.{
            .case_name = AllocatorFixture.name,
            .scorer = AllocatorFixture.score.scorer,
            .baseline = baseline,
            .actual = AllocatorFixture.score,
            .delta = -0.55,
        }},
        .missing = &.{.{
            .side = .run,
            .case_name = "ungraded",
            .scorer = "scorer-key",
            .scorer_name = null,
            .step_key = "step~3",
        }},
        .samples = &.{},
        .inconclusive = &.{.{
            .case_name = "indecisive",
            .scorer = "scorer-key",
            .step_key = "step-4",
            .at = "2026-01-01T00:00:00.000Z",
            .outcome = .{ .inconclusive = .{ .reason = "see https://example.test and &lt;br&gt;" } },
        }},
    };
    const output = try markdown(allocator, value);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(
        \\# Evaluation report: \# \<suite\> next
        \\
        \\- Regressions: 1
        \\- Nondeterminism: 1
        \\- Missing observations: 1
        \\- Inconclusive observations: 1
        \\- Failed cases: 1
        \\
        \\## Regressions
        \\
        \\| Case | Scorer | Baseline | Actual | Drop |
        \\| --- | --- | ---: | ---: | ---: |
        \\| a\|b | Judge\@example\.test (scorer-l) | 0.800000 | 0.250000 | 0.550000 |
        \\
        \\## Nondeterminism
        \\
        \\| Case | Scorer | Step key | Baseline | Actual | Delta |
        \\| --- | --- | --- | ---: | ---: | ---: |
        \\| a\|b | Judge\@example\.test (scorer-l) | step\:2 | 0.800000 | 0.250000 | -0.550000 |
        \\
        \\## Case failures
        \\
        \\| Case | Code | Message |
        \\| --- | --- | --- |
        \\| \`case\` | executor | oops  \@notify |
        \\
        \\## Missing observations
        \\
        \\| Side | Case | Scorer | Step key |
        \\| --- | --- | --- | --- |
        \\| run | ungraded | scorer-key | step\~3 |
        \\
        \\## Inconclusive
        \\
        \\| Case | Scorer | Step key | Reason |
        \\| --- | --- | --- | --- |
        \\| indecisive | scorer-key | step-4 | see https\://example\.test and \&lt;br\&gt; |
        \\
    , output);
}

test "eval Markdown caps escaped cells between code points and rounds exact binary score values" {
    const allocator = std.testing.allocator;
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    const prefix: [239]u8 = @splat('x');
    const wide = try std.mem.concat(allocator, u8, &.{ &prefix, "😀" });
    defer allocator.free(wide);
    try cell(&output.writer, wide);
    try std.testing.expectEqualStrings(prefix ++ "…", output.written());
    output.clearRetainingCapacity();
    try fixed(allocator, &output.writer, 0.0000005);
    try std.testing.expectEqualStrings("0.000000", output.written());
    output.clearRetainingCapacity();
    try fixed(allocator, &output.writer, -0.0000005);
    try std.testing.expectEqualStrings("-0.000000", output.written());
    output.clearRetainingCapacity();
    try fixed(allocator, &output.writer, 0.0078125);
    try std.testing.expectEqualStrings("0.007813", output.written());
}

test "eval Markdown includes repeated trial estimates once" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const aggregate = (try @import("trials.zig").aggregate(scratch.allocator(), &.{
        .{ .name = "first", .outcomes = &.{ true, false } },
        .{ .name = "second", .outcomes = &.{true} },
    }, 2)).ok;
    const report: regression.Report = .{
        .suite = "suite",
        .baseline = .{ .suite = "suite", .records = &.{} },
        .run = .{ .run_id = "run", .suite = "suite", .trials_summary = aggregate, .k = 2 },
        .regressions = &.{},
        .nondeterminism = &.{},
        .missing = &.{},
        .samples = &.{},
        .inconclusive = &.{},
    };
    const output = try markdown(allocator, report);
    defer allocator.free(output);
    try std.testing.expect(std.mem.endsWith(u8, output, "- pass@1: 0.750000\n- pass@2: 1.000000\n- pass^2: 0.500000\n- stderr: 0.176777\n"));
}

test {
    _ = wire;
}
