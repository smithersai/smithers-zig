//! Version 1 saved project eval runs, compatible with the headless CLI.
const std = @import("std");
const canonical = @import("canonical.zig");
const common = @import("evals/common.zig");
const model = @import("evals/model.zig");
const trials = @import("evals/trials.zig");
const trial_json = @import("evals/report_json.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Json = common.Json;
const Object = std.json.ObjectMap;

pub const version = 1;
pub const max_bytes = 16 * 1024 * 1024;
pub const Error = Allocator.Error || error{InvalidEvaluationArtifact};

pub const Artifact = struct {
    run_id: []const u8,
    suite: []const u8,
    cases: []const CaseResult,
    observations: []const model.Observation,
    trials_summary: ?trials.Aggregate = null,
    k: ?usize = null,

    pub const CaseResult = struct {
        case_name: []const u8,
        failure: ?Failure = null,
        observations: []const model.Observation,
        trials_summary: ?trials.Summary = null,
    };

    pub const Failure = struct { code: []const u8, message: []const u8 };

    /// The cases slice belongs to the arena. Remaining data borrows the run.
    pub fn fromRun(arena: Allocator, run: model.RunResult) Allocator.Error!Artifact {
        const cases = try arena.alloc(CaseResult, run.cases.len);
        for (run.cases, cases) |entry, *output| {
            output.* = .{
                .case_name = entry.case_name,
                .failure = if (entry.failure) |failure| .{
                    .code = @tagName(failure.code),
                    .message = failure.message,
                } else null,
                .observations = entry.observations,
                .trials_summary = entry.trials_summary,
            };
        }
        return .{
            .run_id = run.run_id,
            .suite = run.suite,
            .cases = cases,
            .observations = run.observations,
            .trials_summary = run.trials_summary,
            .k = if (run.trials_summary != null) run.k else null,
        };
    }

    /// Storage and executable metadata remain outside a rehydrated run.
    pub fn toRun(artifact: Artifact, arena: Allocator) Allocator.Error!model.RunResult {
        const cases = try arena.alloc(model.CaseResult, artifact.cases.len);
        errdefer arena.free(cases);
        for (artifact.cases, cases) |entry, *output| {
            output.* = .{
                .case_name = entry.case_name,
                .failure = if (entry.failure) |failure| common.errorAt(
                    .executor,
                    try std.fmt.allocPrint(arena, "{s}: {s}", .{ failure.code, failure.message }),
                    null,
                ) else null,
                .observations = entry.observations,
                .trials_summary = entry.trials_summary,
            };
        }
        return .{
            .run_id = artifact.run_id,
            .suite = artifact.suite,
            .cases = cases,
            .observations = artifact.observations,
            .trials_summary = artifact.trials_summary,
            .k = if (artifact.trials_summary != null) artifact.k else null,
        };
    }
};

pub const Saved = struct {
    parsed: std.json.Parsed(Json),
    arena: *std.heap.ArenaAllocator,
    artifact: Artifact,

    pub fn deinit(saved: *Saved) void {
        const allocator = saved.arena.child_allocator;
        saved.arena.deinit();
        allocator.destroy(saved.arena);
        saved.parsed.deinit();
        saved.* = undefined;
    }
};

pub fn read(allocator: Allocator, input: []const u8) Error!Saved {
    const parsed = canonical.parseLegacyDocument(allocator, input, .{
        .max_bytes = max_bytes,
        .max_depth = 96,
        .max_tokens = 2_000_000,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEvaluationArtifact,
    };
    errdefer parsed.deinit();
    const arena = try allocator.create(std.heap.ArenaAllocator);
    errdefer allocator.destroy(arena);
    arena.* = .init(allocator);
    errdefer arena.deinit();
    return .{ .parsed = parsed, .arena = arena, .artifact = try decode(arena.allocator(), parsed.value) };
}

fn decode(arena: Allocator, input: Json) Error!Artifact {
    const fields = try asObject(input);
    if (try count(try field(fields, "version")) != version) return error.InvalidEvaluationArtifact;
    const items = try asArray(try field(fields, "cases"));
    const cases = try arena.alloc(Artifact.CaseResult, items.len);
    for (items, cases) |item, *entry| {
        const values = try asObject(item);
        entry.* = .{
            .case_name = try identity(try field(values, "case")),
            .failure = if (values.get("error")) |value| failure: {
                const failure = try asObject(value);
                break :failure .{ .code = try string(try field(failure, "code")), .message = try string(try field(failure, "message")) };
            } else null,
            .observations = try decodeObservations(arena, try field(values, "observations")),
            .trials_summary = if (values.get("trials")) |value| try decodeSummary(value) else null,
        };
    }
    return .{
        .run_id = try identity(try field(fields, "runId")),
        .suite = try identity(try field(fields, "suite")),
        .cases = cases,
        .observations = try decodeObservations(arena, try field(fields, "observations")),
        .trials_summary = if (fields.get("trials")) |value| try decodeAggregate(arena, value) else null,
        .k = if (fields.get("k")) |value| try count(value) else null,
    };
}

fn decodeObservations(arena: Allocator, value: Json) Error![]const model.Observation {
    const items = try asArray(value);
    const result = try arena.alloc(model.Observation, items.len);
    for (items, result) |item, *output| {
        const fields = try asObject(item);
        const kind = try string(try field(fields, "kind"));
        const reason = if (fields.get("reason")) |msg| try string(msg) else null;
        const metadata = fields.get("meta");
        const outcome: model.Observation.Outcome = if (std.mem.eql(u8, kind, "score")) score: {
            const score = try number(try field(fields, "score"));
            if (!common.validScore(score)) return error.InvalidEvaluationArtifact;
            break :score .{ .score = .{ .value = score, .reason = reason, .meta = metadata } };
        } else if (std.mem.eql(u8, kind, "inconclusive"))
            .{ .inconclusive = .{ .reason = reason orelse return error.InvalidEvaluationArtifact, .meta = metadata } }
        else
            return error.InvalidEvaluationArtifact;
        output.* = .{
            .case_name = try identity(try field(fields, "case")),
            .scorer = try identity(try field(fields, "scorer")),
            .scorer_name = if (fields.get("scorerName")) |name| try string(name) else null,
            .step_key = try identity(try field(fields, "stepKey")),
            .at = try identity(try field(fields, "at")),
            .outcome = outcome,
        };
    }
    return result;
}

fn decodeSummary(value: Json) Error!trials.Summary {
    const row = try asObject(value);
    return .{
        .n = try count(try field(row, "n")),
        .passes = try count(try field(row, "passes")),
        .rate = try number(try field(row, "rate")),
        .pass_at_1 = try number(try field(row, "passAt1")),
        .pass_at_k = try number(try field(row, "passAtK")),
        .pass_hat_k = try number(try field(row, "passHatK")),
        .stderr = try number(try field(row, "stderr")),
    };
}

fn decodeAggregate(arena: Allocator, value: Json) Error!trials.Aggregate {
    const row = try asObject(value);
    const raw = try asObject(try field(row, "perCase"));
    const cases = try arena.alloc(trials.CaseSummary, raw.count());
    for (raw.keys(), raw.values(), cases) |label, summary, *entry| {
        entry.* = .{ .name = label, .summary = try decodeSummary(summary) };
    }
    return .{
        .cases = try count(try field(row, "cases")),
        .pass_at_1 = try number(try field(row, "passAt1")),
        .pass_at_k = try number(try field(row, "passAtK")),
        .pass_hat_k = try number(try field(row, "passHatK")),
        .all_pass = try number(try field(row, "allPass")),
        .per_case = cases,
    };
}

fn asObject(value: Json) Error!Object {
    return if (value == .object) value.object else error.InvalidEvaluationArtifact;
}

fn asArray(value: Json) Error![]const Json {
    return if (value == .array) value.array.items else error.InvalidEvaluationArtifact;
}

fn field(object: Object, key: []const u8) Error!Json {
    return object.get(key) orelse error.InvalidEvaluationArtifact;
}

fn string(value: Json) Error![]const u8 {
    return if (value == .string) value.string else error.InvalidEvaluationArtifact;
}

fn identity(value: Json) Error![]const u8 {
    const bytes = try string(value);
    return if (bytes.len != 0) bytes else error.InvalidEvaluationArtifact;
}

fn count(value: Json) Error!usize {
    const size = try number(value);
    if (@trunc(size) != size or size < 0 or size > (1 << 53) - 1)
        return error.InvalidEvaluationArtifact;
    return std.math.cast(usize, @as(u64, @intFromFloat(size))) orelse error.InvalidEvaluationArtifact;
}

fn number(value: Json) Error!f64 {
    const result: f64 = switch (value) {
        .integer => |n| @floatFromInt(n),
        .float => |n| n,
        else => return error.InvalidEvaluationArtifact,
    };
    return if (std.math.isFinite(result)) result else error.InvalidEvaluationArtifact;
}

pub const WriteError = Error || Writer.Error;

/// The native artifact uses the same object member order as the CLI schema.
/// The returned JSON has no trailing newline and may be stored as a flow result.
pub fn json(allocator: Allocator, artifact: Artifact) Error![]u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const projected = try project(scratch.allocator(), artifact);
    const len = try measure(allocator, projected);
    const bytes = try allocator.alloc(u8, len);
    errdefer allocator.free(bytes);
    var output: Writer = .fixed(bytes);
    render(allocator, &output, projected) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEvaluationArtifact,
    };
    return bytes;
}

pub fn write(allocator: Allocator, writer: *Writer, artifact: Artifact) WriteError!void {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const projected = try project(scratch.allocator(), artifact);
    _ = try measure(allocator, projected);
    try render(allocator, writer, projected);
}

fn measure(allocator: Allocator, value: Json) Error!usize {
    var counter: Writer.Discarding = .init(&.{});
    render(allocator, &counter.writer, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEvaluationArtifact,
    };
    const len = counter.fullCount();
    if (len > max_bytes) return error.InvalidEvaluationArtifact;
    return @intCast(len);
}

fn render(allocator: Allocator, writer: *Writer, value: Json) WriteError!void {
    canonical.writeWith(allocator, writer, value, .{
        .object_order = .javascript_insertion,
        .lone_surrogates = .escape,
        .non_finite = .stringify_null,
    }) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => |cause| return cause,
        else => return error.InvalidEvaluationArtifact,
    };
}

fn project(arena: Allocator, artifact: Artifact) Error!Json {
    var cases = try std.json.Array.initCapacity(arena, artifact.cases.len);
    for (artifact.cases) |entry| {
        var shape: Object = .empty;
        try shape.put(arena, "case", try nonempty(entry.case_name));
        if (entry.failure) |failure| {
            var fault: Object = .empty;
            try fault.ensureTotalCapacity(arena, 2);
            fault.putAssumeCapacity("code", text(failure.code));
            fault.putAssumeCapacity("message", text(failure.message));
            try shape.put(arena, "error", .{ .object = fault });
        }
        try shape.put(arena, "observations", try encodeObservations(arena, entry.observations));
        if (entry.trials_summary) |summary| {
            try validateSummary(summary);
            try shape.put(arena, "trials", try trial_json.trialSummary(arena, summary));
        }
        cases.appendAssumeCapacity(.{ .object = shape });
    }
    var result: Object = .empty;
    try result.ensureTotalCapacity(arena, 7);
    result.putAssumeCapacity("version", .{ .integer = version });
    result.putAssumeCapacity("runId", try nonempty(artifact.run_id));
    result.putAssumeCapacity("suite", try nonempty(artifact.suite));
    result.putAssumeCapacity("cases", .{ .array = cases });
    result.putAssumeCapacity("observations", try encodeObservations(arena, artifact.observations));
    if (artifact.trials_summary) |summary| {
        if (summary.cases > (1 << 53) - 1 or !finite(&.{ summary.pass_at_1, summary.pass_at_k, summary.pass_hat_k, summary.all_pass }))
            return error.InvalidEvaluationArtifact;
        for (summary.per_case) |entry| try validateSummary(entry.summary);
        result.putAssumeCapacity("trials", try trial_json.aggregateTrials(arena, summary));
    }
    if (artifact.k) |value| {
        if (value > (1 << 53) - 1) return error.InvalidEvaluationArtifact;
        result.putAssumeCapacity("k", .{ .integer = @intCast(value) });
    }
    return .{ .object = result };
}

fn encodeObservations(arena: Allocator, entries: []const model.Observation) Error!Json {
    var values = try std.json.Array.initCapacity(arena, entries.len);
    for (entries) |entry| {
        var shape: Object = .empty;
        try shape.ensureTotalCapacity(arena, 9);
        shape.putAssumeCapacity("case", try nonempty(entry.case_name));
        shape.putAssumeCapacity("scorer", try nonempty(entry.scorer));
        if (entry.scorer_name) |name| shape.putAssumeCapacity("scorerName", text(name));
        shape.putAssumeCapacity("stepKey", try nonempty(entry.step_key));
        shape.putAssumeCapacity("at", try nonempty(entry.at));
        switch (entry.outcome) {
            .score => |score| {
                if (!common.validScore(score.value)) return error.InvalidEvaluationArtifact;
                if (score.reason) |reason| shape.putAssumeCapacity("reason", text(reason));
                if (score.meta) |meta| shape.putAssumeCapacity("meta", meta);
                shape.putAssumeCapacity("kind", text("score"));
                shape.putAssumeCapacity("score", .{ .float = score.value });
            },
            .inconclusive => |failure| {
                shape.putAssumeCapacity("reason", text(failure.reason));
                if (failure.meta) |meta| shape.putAssumeCapacity("meta", meta);
                shape.putAssumeCapacity("kind", text("inconclusive"));
            },
        }
        values.appendAssumeCapacity(.{ .object = shape });
    }
    return .{ .array = values };
}

fn validateSummary(summary: trials.Summary) Error!void {
    if (summary.n > (1 << 53) - 1 or summary.passes > (1 << 53) - 1 or
        !finite(&.{ summary.rate, summary.pass_at_1, summary.pass_at_k, summary.pass_hat_k, summary.stderr }))
        return error.InvalidEvaluationArtifact;
}

fn nonempty(value: []const u8) Error!Json {
    return if (value.len != 0) text(value) else error.InvalidEvaluationArtifact;
}

fn text(value: []const u8) Json {
    return .{ .string = value };
}

fn finite(values: []const f64) bool {
    for (values) |value| if (!std.math.isFinite(value)) return false;
    return true;
}

test "evaluation artifact matches the CLI v1 envelope and rehydrates saved errors" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var meta: Object = .empty;
    try meta.put(arena, "z", .{ .bool = true });
    try meta.put(arena, "a", .{ .integer = 1 });
    const observations = [_]model.Observation{.{
        .case_name = "ok",
        .scorer = "measure",
        .scorer_name = "Measure",
        .step_key = "step",
        .at = "time",
        .outcome = .{ .score = .{ .value = 0.5, .reason = "partial", .meta = .{ .object = meta } } },
    }};
    const trial: trials.Summary = .{ .n = 2, .passes = 1, .rate = 0.5, .pass_at_1 = 0.5, .pass_at_k = 1, .pass_hat_k = 0, .stderr = 0.25 };
    var token: u8 = 0;
    const run: model.RunResult = .{
        .run_id = "r",
        .suite = "suite",
        .cases = &.{
            .{ .case_name = "ok", .execution = .{
                .output = .{ .string = "never persist" },
                .step_key = "step",
                .latency_ms = 2,
                .target = .{ .name = "never persist", .identity = &token },
            }, .observations = &observations, .trials_summary = trial },
            .{ .case_name = "bad", .failure = common.errorAt(.invalid_suite, "refused", "not saved") },
        },
        .observations = &observations,
        .trials_summary = .{
            .cases = 1,
            .pass_at_1 = 0.5,
            .pass_at_k = 1,
            .pass_hat_k = 0,
            .all_pass = 0,
            .per_case = &.{.{ .name = "ok", .summary = trial }},
        },
        .k = 2,
    };
    const score = "{\"case\":\"ok\",\"scorer\":\"measure\",\"scorerName\":\"Measure\",\"stepKey\":\"step\",\"at\":\"time\",\"reason\":\"partial\",\"meta\":{\"z\":true,\"a\":1},\"kind\":\"score\",\"score\":0.5}";
    const trial_wire = "{\"n\":2,\"passes\":1,\"rate\":0.5,\"passAt1\":0.5,\"passAtK\":1,\"passHatK\":0,\"stderr\":0.25}";
    const expected = "{\"version\":1,\"runId\":\"r\",\"suite\":\"suite\",\"cases\":[{\"case\":\"ok\",\"observations\":[" ++ score ++
        "],\"trials\":" ++ trial_wire ++ "},{\"case\":\"bad\",\"error\":{\"code\":\"invalid_suite\",\"message\":\"refused\"},\"observations\":[]}],\"observations\":[" ++
        score ++ "],\"trials\":{\"cases\":1,\"passAt1\":0.5,\"passAtK\":1,\"passHatK\":0,\"allPass\":0,\"perCase\":{\"ok\":" ++ trial_wire ++ "}},\"k\":2}";
    const artifact = try Artifact.fromRun(arena, run);
    const output = try json(allocator, artifact);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
    var writer: Writer.Allocating = .init(allocator);
    defer writer.deinit();
    try write(allocator, &writer.writer, artifact);
    try std.testing.expectEqualStrings(expected, writer.written());
    var saved = try read(allocator, output);
    defer saved.deinit();
    const restored = try saved.artifact.toRun(arena);
    try std.testing.expectEqual(.executor, restored.cases[1].failure.?.code);
    try std.testing.expectEqualStrings("invalid_suite: refused", restored.cases[1].failure.?.message);
    try std.testing.expectEqual(@as(?model.Execution, null), restored.cases[0].execution);
    try std.testing.expectEqual(trial, restored.cases[0].trials_summary.?);
    try std.testing.expectEqual(@as(usize, 2), restored.k.?);
}

test "evaluation artifact rejects malformed saved fields and ignores unknown fields" {
    const allocator = std.testing.allocator;
    const blank = "{\"version\":1,\"runId\":\"a\",\"suite\":\"b\",\"cases\":[],\"observations\":[],\"unknown\":true}";
    var parsed = try read(allocator, blank);
    defer parsed.deinit();
    const filtered = try json(allocator, parsed.artifact);
    defer allocator.free(filtered);
    try std.testing.expectEqualStrings("{\"version\":1,\"runId\":\"a\",\"suite\":\"b\",\"cases\":[],\"observations\":[]}", filtered);
    const parts = "{\"version\":1,\"runId\":\"a\",\"suite\":\"b\",\"cases\":[],\"observations\":[";
    const row = "{\"case\":\"ok\",\"scorer\":\"measure\",\"stepKey\":\"step\",\"at\":\"time\",";
    for ([_][]const u8{
        "{\"version\":1,\"runId\":\"\",\"suite\":\"b\",\"cases\":[],\"observations\":[]}",
        parts ++ row ++ "\"kind\":\"score\",\"score\":1.1}]}",
        parts ++ row ++ "\"kind\":\"inconclusive\"}]}",
        parts ++ row ++ "\"kind\":\"inconclusive\",\"reason\":null}]}",
    }) |input| try std.testing.expectError(error.InvalidEvaluationArtifact, read(allocator, input));
}

/// The CLI comparison embeds whole observations. The public Report module
/// separately supports a compact versioned encoding for archived reports.
pub fn comparison(arena: Allocator, report: @import("evals/regression.zig").Report) Error!Json {
    var encoded = try trial_json.data(arena, report);
    _ = encoded.object.orderedRemove("reportVersion");
    const run = encoded.object.getPtr("run") orelse return error.InvalidEvaluationArtifact;
    const observations = run.object.getPtr("observations") orelse return error.InvalidEvaluationArtifact;
    const pool = try asArray(observations.*);
    const cases = run.object.getPtr("cases") orelse return error.InvalidEvaluationArtifact;
    for (cases.array.items) |*case| {
        const refs = case.object.getPtr("observations") orelse return error.InvalidEvaluationArtifact;
        for (refs.array.items) |*ref| ref.* = try resolve(pool, ref.*);
    }
    for ([_][]const u8{ "regressions", "nondeterminism" }) |group| {
        const findings = encoded.object.getPtr(group) orelse return error.InvalidEvaluationArtifact;
        for (findings.array.items) |*finding| {
            const ref = finding.object.getPtr("actual") orelse return error.InvalidEvaluationArtifact;
            ref.* = try resolve(pool, ref.*);
        }
    }
    observations.* = try encodeObservations(arena, report.run.observations);
    try encoded.object.put(arena, "samples", try encodeObservations(arena, report.samples));
    try encoded.object.put(arena, "inconclusive", try encodeObservations(arena, report.inconclusive));
    return encoded;
}

fn resolve(pool: []const Json, reference: Json) Error!Json {
    const index = try count(reference);
    return if (index < pool.len) pool[index] else error.InvalidEvaluationArtifact;
}

pub const observationsJson = encodeObservations;
pub const numberText = common.numberText;
