//! Versioned eval report wire projection with shared observation references.
const std = @import("std");
const model = @import("model.zig");
const common = @import("common.zig");
const regression = @import("regression.zig");
const baseline = @import("baseline.zig");
const trials = @import("trials.zig");
const value = @import("report_value.zig");

const Allocator = common.Allocator;
const Json = common.Json;
const Writer = std.Io.Writer;
pub const version = 1;

pub const CanonicalJson = value;

pub fn writeJson(allocator: Allocator, writer: *Writer, report: regression.Report) (Allocator.Error || Writer.Error)!void {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    try value.write(allocator, writer, try data(memory.allocator(), report), .{ .max_string = value.max_string_length });
}

/// Caller owns the versioned JSON bytes. Target output passes through the
/// report's bounded JSON projection.
pub fn json(allocator: Allocator, report: regression.Report) Allocator.Error![]u8 {
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    writeJson(allocator, &output.writer, report) catch return error.OutOfMemory;
    return output.toOwnedSlice();
}

/// The arena owns wire containers, which borrow the report's actual values.
pub fn data(arena: Allocator, report: regression.Report) Allocator.Error!Json {
    var pool: Pool = .{ .observations = .init(arena) };
    defer pool.positions.deinit(arena);
    for (report.run.observations) |*observation| _ = try pool.refer(arena, observation);
    var cases = try std.json.Array.initCapacity(arena, report.run.cases.len);
    for (report.run.cases) |item| {
        var refs = try std.json.Array.initCapacity(arena, item.observations.len);
        for (item.observations) |*observation| refs.appendAssumeCapacity(try pool.refer(arena, observation));
        var encoded = try object(arena, &.{
            .{ "case", str(item.case_name) },
            .{ "observations", .{ .array = refs } },
        });
        if (item.execution) |execution| try encoded.object.put(arena, "execution", try executionJson(arena, execution));
        if (item.failure) |failure| try encoded.object.put(arena, "error", try errorJson(arena, failure));
        if (item.ungraded) |ungraded| try encoded.object.put(arena, "ungraded", str(@tagName(ungraded)));
        if (item.trials_summary) |summary| try encoded.object.put(arena, "trials", try trialSummary(arena, summary));
        cases.appendAssumeCapacity(encoded);
    }
    var regressions = try std.json.Array.initCapacity(arena, report.regressions.len);
    for (report.regressions) |*item| regressions.appendAssumeCapacity(try object(arena, &.{
        .{ "case", str(item.case_name) },                               .{ "scorer", str(item.scorer) },                    .{ "drop", num(item.drop) },
        .{ "baseline", try baseline.recordJson(arena, item.baseline) }, .{ "actual", try pool.refer(arena, &item.actual) },
    }));
    var nondeterminism = try std.json.Array.initCapacity(arena, report.nondeterminism.len);
    for (report.nondeterminism) |*item| nondeterminism.appendAssumeCapacity(try object(arena, &.{
        .{ "case", str(item.case_name) },                               .{ "scorer", str(item.scorer) },                    .{ "delta", num(item.delta) },
        .{ "baseline", try baseline.recordJson(arena, item.baseline) }, .{ "actual", try pool.refer(arena, &item.actual) },
    }));
    var missing = try std.json.Array.initCapacity(arena, report.missing.len);
    for (report.missing) |item| {
        var encoded = try object(arena, &.{
            .{ "case", str(item.case_name) },      .{ "scorer", str(item.scorer) }, .{ "stepKey", str(item.step_key) },
            .{ "side", str(@tagName(item.side)) },
        });
        if (item.scorer_name) |name| try encoded.object.put(arena, "scorerName", str(name));
        missing.appendAssumeCapacity(encoded);
    }
    var run = try object(arena, &.{
        .{ "runId", str(report.run.run_id) }, .{ "suite", str(report.run.suite) },
        .{ "cases", .{ .array = cases } },    .{ "observations", .{ .array = pool.observations } },
    });
    if (report.run.trials_summary) |summary| try run.object.put(arena, "trials", try aggregateTrials(arena, summary));
    if (report.run.k) |k| try run.object.put(arena, "k", integer(k));
    var records = try std.json.Array.initCapacity(arena, report.baseline.records.len);
    for (report.baseline.records) |record| records.appendAssumeCapacity(try baseline.recordJson(arena, record));
    return object(arena, &.{
        .{ "reportVersion", integer(version) },              .{ "suite", str(report.suite) },
        .{ "baseline", try object(arena, &.{
            .{ "version", integer(report.baseline.version) }, .{ "suite", str(report.baseline.suite) }, .{ "records", .{ .array = records } },
        }) },
        .{ "run", run },                                     .{ "regressions", .{ .array = regressions } },
        .{ "nondeterminism", .{ .array = nondeterminism } }, .{ "missing", .{ .array = missing } },
    });
}

const Pool = struct {
    observations: std.json.Array,
    positions: std.AutoHashMapUnmanaged(*const model.Observation, usize) = .empty,

    fn refer(pool: *Pool, arena: Allocator, observation: *const model.Observation) Allocator.Error!Json {
        const identity = try pool.positions.getOrPut(arena, observation.reference());
        if (!identity.found_existing) {
            const position = pool.observations.items.len;
            try pool.observations.append(try observationJson(arena, observation.*));
            identity.value_ptr.* = position;
        }
        return integer(identity.value_ptr.*);
    }
};

fn executionJson(arena: Allocator, execution: model.Execution) Allocator.Error!Json {
    return object(arena, &.{
        .{ "output", execution.output },                                               .{ "stepKey", str(execution.step_key) }, .{ "latencyMs", num(execution.latency_ms) },
        .{ "target", try object(arena, &.{.{ "name", str(execution.target.name) }}) },
    });
}

fn errorJson(arena: Allocator, failure: common.EvalError) Allocator.Error!Json {
    var output = try object(arena, &.{
        .{ "_tag", str(common.EvalError.tag) },   .{ "name", str(common.EvalError.tag) },
        .{ "code", str(@tagName(failure.code)) }, .{ "message", str(failure.message) },
    });
    if (failure.path) |path| try output.object.put(arena, "path", str(path));
    if (failure.cause) |cause| try output.object.put(arena, "cause", cause);
    return output;
}

fn observationJson(arena: Allocator, observation: model.Observation) Allocator.Error!Json {
    var output = try object(arena, &.{
        .{ "case", str(observation.case_name) },         .{ "scorer", str(observation.scorer) },
        .{ "stepKey", str(observation.step_key) },       .{ "at", str(observation.at) },
        .{ "kind", str(@tagName(observation.outcome)) },
    });
    if (observation.scorer_name) |name| try output.object.put(arena, "scorerName", str(name));
    switch (observation.outcome) {
        .score => |grade| {
            try output.object.put(arena, "score", num(grade.value));
            if (grade.reason) |reason| try output.object.put(arena, "reason", str(reason));
            if (grade.meta) |meta| try output.object.put(arena, "meta", meta);
        },
        .inconclusive => |failure| {
            try output.object.put(arena, "reason", str(failure.reason));
            if (failure.meta) |meta| try output.object.put(arena, "meta", meta);
        },
    }
    return output;
}

pub fn aggregateTrials(arena: Allocator, aggregate: trials.Aggregate) Allocator.Error!Json {
    var cases: std.json.ObjectMap = .empty;
    for (aggregate.per_case) |case_| try cases.put(arena, case_.name, try trialSummary(arena, case_.summary));
    return object(arena, &.{
        .{ "cases", integer(aggregate.cases) },   .{ "passAt1", num(aggregate.pass_at_1) },
        .{ "passAtK", num(aggregate.pass_at_k) }, .{ "passHatK", num(aggregate.pass_hat_k) },
        .{ "allPass", num(aggregate.all_pass) },  .{ "perCase", .{ .object = cases } },
    });
}

pub fn trialSummary(arena: Allocator, summary: trials.Summary) Allocator.Error!Json {
    return object(arena, &.{
        .{ "n", integer(summary.n) },           .{ "passes", integer(summary.passes) }, .{ "rate", num(summary.rate) },
        .{ "passAt1", num(summary.pass_at_1) }, .{ "passAtK", num(summary.pass_at_k) }, .{ "passHatK", num(summary.pass_hat_k) },
        .{ "stderr", num(summary.stderr) },
    });
}

const Field = struct { []const u8, Json };
fn object(arena: Allocator, fields: []const Field) Allocator.Error!Json {
    var result: std.json.ObjectMap = .empty;
    errdefer result.deinit(arena);
    try result.ensureTotalCapacity(arena, @intCast(fields.len));
    for (fields) |field| result.putAssumeCapacity(field[0], field[1]);
    return .{ .object = result };
}

fn str(bytes: []const u8) Json {
    return .{ .string = bytes };
}

fn num(value_: f64) Json {
    return .{ .float = value_ };
}

fn integer(value_: usize) Json {
    return .{ .integer = @intCast(value_) };
}

test "eval JSON report freezes the version one wire shape and typed case errors" {
    const allocator = std.testing.allocator;
    var report: regression.Report = .{
        .suite = "s",
        .baseline = .{ .suite = "s", .records = &.{} },
        .run = .{ .run_id = "run", .suite = "s" },
        .regressions = &.{},
        .nondeterminism = &.{},
        .missing = &.{},
        .samples = &.{},
        .inconclusive = &.{},
    };
    const blank = try json(allocator, report);
    defer allocator.free(blank);
    try std.testing.expectEqualStrings(
        "{\"baseline\":{\"records\":[],\"suite\":\"s\",\"version\":1},\"missing\":[],\"nondeterminism\":[]," ++
            "\"regressions\":[],\"reportVersion\":1,\"run\":{\"cases\":[],\"observations\":[],\"runId\":\"run\",\"suite\":\"s\"},\"suite\":\"s\"}\n",
        blank,
    );
    report.run.cases = &.{.{
        .case_name = "broken",
        .failure = .{ .code = .executor, .message = "Target failed for case 'broken': boom", .path = "cases[0].input" },
    }};
    const errored = try json(allocator, report);
    defer allocator.free(errored);
    try std.testing.expectEqualStrings(
        "{\"baseline\":{\"records\":[],\"suite\":\"s\",\"version\":1},\"missing\":[],\"nondeterminism\":[]," ++
            "\"regressions\":[],\"reportVersion\":1,\"run\":{\"cases\":[{\"case\":\"broken\",\"error\":{" ++
            "\"_tag\":\"flows/evals/EvalError\",\"code\":\"executor\",\"message\":\"Target failed for case 'broken': boom\"," ++
            "\"name\":\"flows/evals/EvalError\",\"path\":\"cases[0].input\"},\"observations\":[]}]," ++
            "\"observations\":[],\"runId\":\"run\",\"suite\":\"s\"},\"suite\":\"s\"}\n",
        errored,
    );
}

test "eval JSON report pools actual observation identities rather than equal values" {
    var stored: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer stored.deinit();
    const arena = stored.allocator();
    const observation: model.Observation = .{
        .case_name = "case",
        .scorer = "scorer",
        .step_key = "new",
        .at = "2026-01-01T00:00:00.000Z",
        .outcome = .{ .score = .{ .value = 0.25, .reason = "once-per-observation" } },
    };
    const rows = try arena.alloc(model.Observation, 3);
    rows[0] = observation;
    rows[1] = observation;
    rows[2] = observation;
    var attached = rows[0];
    attached.origin = &rows[0];
    var orphan = rows[2];
    orphan.origin = &rows[2];
    const run: model.RunResult = .{ .run_id = "run", .suite = "s", .observations = rows[0..2], .cases = &.{.{
        .case_name = "case",
        .observations = &.{ attached, orphan },
    }} };
    const prior: baseline.Baseline = .{ .suite = "s", .records = &.{.{
        .suite = "s",
        .case_name = "case",
        .scorer = "scorer",
        .step_key = "old",
        .score = 0.75,
    }} };
    const report = (try regression.compare(arena, prior, run, .{})).ok;
    const projected = (try data(arena, report)).object;
    const view = projected.get("run").?.object;
    try std.testing.expectEqual(@as(usize, 3), view.get("observations").?.array.items.len);
    const refs = view.get("cases").?.array.items[0].object.get("observations").?.array.items;
    try std.testing.expectEqual(@as(i64, 0), refs[0].integer);
    try std.testing.expectEqual(@as(i64, 2), refs[1].integer);
    try std.testing.expectEqual(@as(i64, 0), projected.get("regressions").?.array.items[0].object.get("actual").?.integer);
    const bytes = try json(std.testing.allocator, report);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, bytes, "once-per-observation"));
    try std.testing.expect(std.mem.find(u8, bytes, "\"samples\"") == null);
}

test "eval JSON reports preserve bounded traversal, native cycles, and UTF-16 cuts" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var cycle: std.json.ObjectMap = .empty;
    try cycle.ensureTotalCapacity(arena, 4);
    cycle.putAssumeCapacity("self", .null);
    cycle.putAssumeCapacity("astral", str("ab😀xyz"));
    cycle.putAssumeCapacity("NaN", num(std.math.nan(f64)));
    cycle.putAssumeCapacity("infinity", num(-std.math.inf(f64)));
    cycle.getPtr("self").?.* = .{ .object = cycle };
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    try value.write(allocator, &output.writer, .{ .object = cycle }, .{ .max_string = 3 });
    try std.testing.expectEqualStrings("{\"NaN\":\"[NaN]\",\"astral\":\"ab\\ud83d[truncated 4 chars]\",\"infinity\":\"[-Infinity]\",\"self\":\"[circular]\"}\n", output.written());
    output.clearRetainingCapacity();
    const raw = try std.json.parseFromSliceLeaky(Json, arena, "{\"2\":2,\"10\":10,\"z\":1,\"a\":[1,2,3]}", .{});
    try value.write(allocator, &output.writer, raw, .{ .nodes = 2 });
    try std.testing.expectEqualStrings("{\"2\":\"[budget exceeded]\",\"10\":10}\n", output.written());
    output.clearRetainingCapacity();
    const shared = try std.json.parseFromSliceLeaky(Json, arena, "[1,2]", .{});
    var branches = try std.json.Array.initCapacity(arena, 2);
    branches.appendAssumeCapacity(shared);
    branches.appendAssumeCapacity(shared);
    try value.write(allocator, &output.writer, .{ .array = branches }, .{});
    try std.testing.expectEqualStrings("[[1,2],[1,2]]\n", output.written());
}
