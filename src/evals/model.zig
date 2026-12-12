//! Fixed-suite execution and observation data.
const std = @import("std");
const common = @import("common.zig");
const trials = @import("trials.zig");

pub const Case = struct {
    name: []const u8,
    input: common.Json,
    expected: ?common.Json = null,
    /// The runner supplies this parent only on an executor-bound case copy.
    trace_context: ?@import("../observability/trace.zig").Context = null,
};

/// The declaration owner supplies the reference identity matched by scorer bindings.
pub const Target = struct {
    name: []const u8,
    identity: *const anyopaque,

    pub fn same(left: Target, right: Target) bool {
        return left.identity == right.identity;
    }
};

pub const Execution = struct { output: common.Json, step_key: []const u8, latency_ms: f64, target: Target };

pub const CaseExecutor = struct {
    context: ?*anyopaque = null,
    run: *const fn (?*anyopaque, common.Allocator, std.Io, Case) common.Error!common.Result(Execution),

    pub const noop: CaseExecutor = .{ .run = unavailable };

    fn unavailable(_: ?*anyopaque, allocator: common.Allocator, io: std.Io, entry: Case) common.Error!common.Result(Execution) {
        try io.checkCancel();
        const message = try std.fmt.allocPrint(allocator, "No executor is available for case '{s}'", .{entry.name});
        errdefer allocator.free(message);
        const path = try std.fmt.allocPrint(allocator, "cases['{s}']", .{entry.name});
        return .{ .refused = common.errorAt(.executor, message, path) };
    }
};

pub const Observation = struct {
    case_name: []const u8,
    scorer: []const u8,
    scorer_name: ?[]const u8 = null,
    step_key: []const u8,
    at: []const u8,
    outcome: Outcome,
    /// A copied observation retains the source identity for report references.
    origin: ?*const Observation = null,

    pub fn reference(observation: *const Observation) *const Observation {
        return observation.origin orelse observation;
    }

    pub const Outcome = union(enum) {
        score: struct { value: f64, reason: ?[]const u8 = null, meta: ?common.Json = null },
        inconclusive: struct { reason: []const u8, meta: ?common.Json = null },
    };

    pub fn value(observation: Observation) ?f64 {
        return if (observation.outcome == .score) observation.outcome.score.value else null;
    }

    pub fn jsonStringify(observation: Observation, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("case");
        try writer.write(observation.case_name);
        try writer.objectField("scorer");
        try writer.write(observation.scorer);
        if (observation.scorer_name) |name| {
            try writer.objectField("scorerName");
            try writer.write(name);
        }
        try writer.objectField("stepKey");
        try writer.write(observation.step_key);
        try writer.objectField("at");
        try writer.write(observation.at);
        try writer.objectField("kind");
        try writer.write(@tagName(observation.outcome));
        switch (observation.outcome) {
            .score => |score| {
                try writer.objectField("score");
                try writer.write(score.value);
                if (score.reason) |reason| {
                    try writer.objectField("reason");
                    try writer.write(reason);
                }
                if (score.meta) |meta| {
                    try writer.objectField("meta");
                    try writer.write(meta);
                }
            },
            .inconclusive => |fault| {
                try writer.objectField("reason");
                try writer.write(fault.reason);
                if (fault.meta) |meta| {
                    try writer.objectField("meta");
                    try writer.write(meta);
                }
            },
        }
        try writer.endObject();
    }
};

pub const Ungraded = enum { unbound, sampled_out };
pub const CaseResult = struct {
    case_name: []const u8,
    execution: ?Execution = null,
    failure: ?common.EvalError = null,
    observations: []const Observation = &.{},
    ungraded: ?Ungraded = null,
    trials_summary: ?trials.Summary = null,
};

pub const RunResult = struct {
    run_id: []const u8,
    suite: []const u8,
    cases: []const CaseResult = &.{},
    observations: []const Observation = &.{},
    trials_summary: ?trials.Aggregate = null,
    k: ?usize = null,
};

pub fn meanScore(run: RunResult) ?f64 {
    var total: f64 = 0;
    var count: usize = 0;
    for (run.observations) |sample| {
        const score = sample.value() orelse continue;
        total += score;
        count += 1;
    }
    return if (count == 0) null else total / @as(f64, @floatFromInt(count));
}
