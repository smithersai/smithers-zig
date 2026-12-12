//! Durable evaluation request envelopes and live binding restoration.
const std = @import("std");
const evals = @import("evals.zig");
const common = @import("evals/common.zig");
const scorers = @import("scorers.zig");

const Allocator = common.Allocator;
const Json = common.Json;
const Object = std.json.ObjectMap;
const DecodeError = Allocator.Error || error{ InvalidRequest, ScorerUnavailable };
const safe_integer = (1 << 53) - 1;

pub const Input = struct {
    run_id: []const u8,
    at: []const u8,
    trials: ?usize = null,
    k: ?usize = null,
};

pub const Prepared = struct { run: Input, suite: evals.Suite };

pub fn executionId(allocator: Allocator, suite_name: []const u8, run_id: []const u8) (Allocator.Error || error{InvalidRequest})![]u8 {
    return scorers.Scoring.jobIdentity(allocator, &.{ "evaluation", suite_name, run_id });
}

/// Snapshot author data and binding identities. The live scorer and target
/// services are supplied again by the host when the engine executes the action.
pub fn encode(allocator: Allocator, suite: evals.Suite, input: Input) Allocator.Error!common.Owned([]const u8) {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const unsigned = wire(scratch.allocator(), suite, input) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidRequest, error.ScorerUnavailable => {
            var refused = try common.Owned([]const u8).init(allocator);
            refused.result = .{ .refused = invalid() };
            return refused;
        },
    };
    return evals.DurableJson.encode(allocator, unsigned);
}

pub fn decode(allocator: Allocator, input: []const u8, live: evals.Suite) Allocator.Error!common.Owned(Prepared) {
    var owned = try common.Owned(Prepared).init(allocator);
    errdefer owned.deinit();
    var graph = try evals.DurableData.decode(allocator, input);
    defer graph.deinit();
    if (graph.result == .refused) {
        owned.result = .{ .refused = graph.result.refused };
        return owned;
    }
    const arena = owned.arena.allocator();
    const native = evals.DurableJson.toJson(arena, graph.result.ok) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidData => {
            owned.result = .{ .refused = invalid() };
            return owned;
        },
    };
    const prepared = restore(arena, native, live) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidRequest => {
            owned.result = .{ .refused = invalid() };
            return owned;
        },
        error.ScorerUnavailable => {
            owned.result = .{ .refused = common.errorAt(
                .invalid_suite,
                "The recorded evaluation scorer is no longer available; restore its suite implementation",
                null,
            ) };
            return owned;
        },
    };
    owned.result = .{ .ok = prepared };
    return owned;
}

fn invalid() common.EvalError {
    return common.errorAt(.invalid_suite, "The recorded evaluation request is invalid", null);
}

fn wire(arena: Allocator, suite: evals.Suite, input: Input) DecodeError!Json {
    var run: Object = .empty;
    try run.ensureTotalCapacity(arena, 4);
    run.putAssumeCapacity("runId", str(input.run_id));
    run.putAssumeCapacity("at", str(input.at));
    if (input.trials) |value| run.putAssumeCapacity("trials", try integer(value));
    if (input.k) |value| run.putAssumeCapacity("k", try integer(value));

    var cases = try std.json.Array.initCapacity(arena, suite.cases.len);
    for (suite.cases) |entry| {
        var row: Object = .empty;
        try row.ensureTotalCapacity(arena, 3);
        row.putAssumeCapacity("name", str(entry.name));
        row.putAssumeCapacity("input", entry.input);
        if (entry.expected) |expected| row.putAssumeCapacity("expected", expected);
        cases.appendAssumeCapacity(.{ .object = row });
    }
    var declaration: Object = .empty;
    try declaration.ensureTotalCapacity(arena, 4);
    declaration.putAssumeCapacity("name", str(suite.name));
    declaration.putAssumeCapacity("cases", .{ .array = cases });
    declaration.putAssumeCapacity("concurrency", try integer(suite.concurrency));
    declaration.putAssumeCapacity("trials", try integer(suite.trials));

    var bindings = try std.json.Array.initCapacity(arena, suite.bindings.len);
    for (suite.bindings, 0..) |*binding, index| {
        var row: Object = .empty;
        try row.ensureTotalCapacity(arena, 6);
        row.putAssumeCapacity("index", try integer(index));
        row.putAssumeCapacity("scorerKey", str(&binding.scorer.scorer_key));
        row.putAssumeCapacity("target", str(binding.applies_to.name));
        row.putAssumeCapacity("sampling", try samplingValue(arena, binding.sampling));
        if (binding.ground_truth) |value| row.putAssumeCapacity("groundTruth", value);
        if (binding.context) |value| row.putAssumeCapacity("context", value);
        bindings.appendAssumeCapacity(.{ .object = row });
    }
    var data: Object = .empty;
    try data.ensureTotalCapacity(arena, 3);
    data.putAssumeCapacity("run", .{ .object = run });
    data.putAssumeCapacity("suite", .{ .object = declaration });
    data.putAssumeCapacity("bindings", .{ .array = bindings });
    return .{ .object = data };
}

fn restore(arena: Allocator, data: Json, live: evals.Suite) DecodeError!Prepared {
    const root = try asObject(data);
    const run = try asObject(try get(root, "run"));
    const suite = try asObject(try get(root, "suite"));
    const raw_cases = try array(try get(suite, "cases"));
    const raw_bindings = try array(try get(root, "bindings"));
    if (raw_cases.len == 0 or raw_cases.len > evals.limits.cases) return error.InvalidRequest;

    const cases = try arena.alloc(evals.Case, raw_cases.len);
    for (raw_cases, cases) |raw, *entry| {
        const object = try asObject(raw);
        entry.* = .{
            .name = try text(try get(object, "name")),
            .input = try get(object, "input"),
            .expected = object.get("expected"),
        };
    }
    const bindings = try arena.alloc(evals.Binding, raw_bindings.len);
    for (raw_bindings, bindings) |raw, *entry| {
        const object = try asObject(raw);
        const index = try count(try get(object, "index"));
        const key = try text(try get(object, "scorerKey"));
        const target = try text(try get(object, "target"));
        const selection = try parseSampling(try get(object, "sampling"));
        if (index >= live.bindings.len) return error.ScorerUnavailable;
        const current = live.bindings[index];
        if (!std.mem.eql(u8, &current.scorer.scorer_key, key) or !std.mem.eql(u8, current.applies_to.name, target))
            return error.ScorerUnavailable;
        entry.* = .{
            .scorer = current.scorer,
            .applies_to = current.applies_to,
            .sampling = selection,
            .ground_truth = object.get("groundTruth"),
            .context = object.get("context"),
        };
    }
    return .{
        .run = .{
            .run_id = try text(try get(run, "runId")),
            .at = try text(try get(run, "at")),
            .trials = try optionalCount(run, "trials"),
            .k = try optionalCount(run, "k"),
        },
        .suite = .{
            .name = try text(try get(suite, "name")),
            .cases = cases,
            .bindings = bindings,
            .concurrency = try count(try get(suite, "concurrency")),
            .trials = (try optionalCount(suite, "trials")) orelse 1,
        },
    };
}

fn samplingValue(arena: Allocator, value: scorers.Sampling) DecodeError!Json {
    return switch (value) {
        .all => str("all"),
        .none => str("none"),
        .ratio => |ratio| result: {
            var fields: Object = .empty;
            try fields.ensureTotalCapacity(arena, 2);
            fields.putAssumeCapacity("ratio", .{ .float = ratio.value });
            fields.putAssumeCapacity("seed", str(ratio.seed));
            break :result .{ .object = fields };
        },
    };
}

pub fn parseSampling(value: Json) DecodeError!scorers.Sampling {
    if (value == .string) {
        if (std.mem.eql(u8, value.string, "all")) return .all;
        if (std.mem.eql(u8, value.string, "none")) return .none;
        return error.InvalidRequest;
    }
    const fields = try asObject(value);
    const ratio = try get(fields, "ratio");
    if (ratio != .float or !std.math.isFinite(ratio.float) or ratio.float <= 0 or ratio.float >= 1) return error.InvalidRequest;
    const seed = try text(try get(fields, "seed"));
    if (seed.len == 0) return error.InvalidRequest;
    return .{ .ratio = .{ .value = ratio.float, .seed = seed } };
}

fn integer(value: usize) DecodeError!Json {
    if (value > safe_integer) return error.InvalidRequest;
    return .{ .integer = @intCast(value) };
}

fn asObject(value: Json) DecodeError!Object {
    return if (value == .object) value.object else error.InvalidRequest;
}

fn array(value: Json) DecodeError![]const Json {
    return if (value == .array) value.array.items else error.InvalidRequest;
}

fn get(object: Object, key: []const u8) DecodeError!Json {
    return object.get(key) orelse error.InvalidRequest;
}

fn text(value: Json) DecodeError![]const u8 {
    return if (value == .string) value.string else error.InvalidRequest;
}

fn count(value: Json) DecodeError!usize {
    if (value != .integer or value.integer < 0 or value.integer > safe_integer) return error.InvalidRequest;
    return std.math.cast(usize, value.integer) orelse error.InvalidRequest;
}

fn optionalCount(object: Object, key: []const u8) DecodeError!?usize {
    return if (object.get(key)) |value| try count(value) else null;
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}

test "evaluation request preserves the project envelope and restores saved binding data" {
    const allocator = std.testing.allocator;
    const clock = "2026-01-01T00:00:00.000Z";
    const cases = [_]evals.Case{.{ .name = "one", .input = .null, .expected = .null }};
    const suite: evals.Suite = .{ .name = "original", .concurrency = 1, .trials = 1, .cases = &cases, .bindings = &.{} };
    var plain = try encode(allocator, suite, .{ .run_id = "r", .at = clock });
    defer plain.deinit();
    try std.testing.expectEqualStrings(
        evals.DurableData.version ++ "[{\"run\":1,\"suite\":4,\"bindings\":11},{\"runId\":2,\"at\":3},\"r\",\"" ++ clock ++
            "\",{\"name\":5,\"cases\":6,\"concurrency\":10,\"trials\":10},\"original\",[7],{\"name\":8,\"input\":9,\"expected\":9},\"one\",null,1,[]]",
        plain.result.ok,
    );
    const identity = try executionId(allocator, suite.name, "r");
    defer allocator.free(identity);
    try std.testing.expectEqualStrings("v1:10:evaluation:8:original:1:r", identity);

    const scorer = try scorers.exact(allocator, .standard);
    var token: u8 = 0;
    const target: evals.Target = .{ .name = "target", .identity = &token };
    var old = suite;
    old.bindings = &.{.{
        .scorer = scorer,
        .applies_to = target,
        .sampling = .{ .ratio = .{ .value = 0.5, .seed = "saved" } },
        .ground_truth = .null,
        .context = .{ .string = "snapshot" },
    }};
    var request = try encode(allocator, old, .{ .run_id = "r", .at = clock, .trials = 3, .k = 2 });
    defer request.deinit();

    var different: u8 = 0;
    var updated = suite;
    updated.cases = &.{.{ .name = "changed", .input = .{ .bool = true } }};
    updated.bindings = &.{.{
        .scorer = scorer,
        .applies_to = .{ .name = "target", .identity = &different },
        .sampling = .none,
        .ground_truth = .{ .bool = true },
    }};
    var restored = try decode(allocator, request.result.ok, updated);
    defer restored.deinit();
    const result = restored.result.ok;
    try std.testing.expectEqual(@as(?usize, 3), result.run.trials);
    try std.testing.expectEqual(@as(?usize, 2), result.run.k);
    try std.testing.expectEqualStrings(clock, result.run.at);
    try std.testing.expectEqualStrings("one", result.suite.cases[0].name);
    try std.testing.expectEqual(Json.null, result.suite.cases[0].expected.?);
    const restored_binding = result.suite.bindings[0];
    try std.testing.expectEqual(updated.bindings[0].applies_to.identity, restored_binding.applies_to.identity);
    try std.testing.expectEqualStrings("saved", restored_binding.sampling.ratio.seed);
    try std.testing.expectEqual(Json.null, restored_binding.ground_truth.?);
    try std.testing.expectEqualStrings("snapshot", restored_binding.context.?.string);

    var removed = try decode(allocator, request.result.ok, suite);
    defer removed.deinit();
    try std.testing.expectEqual(.invalid_suite, removed.result.refused.code);
    try std.testing.expectEqualStrings("The recorded evaluation scorer is no longer available; restore its suite implementation", removed.result.refused.message);

    var invalid_shape = try decode(allocator, evals.DurableData.version ++ "[{\"run\":0}]", suite);
    defer invalid_shape.deinit();
    try std.testing.expectEqualStrings("The recorded evaluation request is invalid", invalid_shape.result.refused.message);
}
