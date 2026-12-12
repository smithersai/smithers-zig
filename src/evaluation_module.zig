//! Native evaluation modules execute through the injected Zig Code Mode runner.
const std = @import("std");
const codemode = @import("codemode/runner.zig");
const crypto = @import("crypto.zig");
const evals = @import("evals.zig");
const common = @import("evals/common.zig");
const scorers = @import("scorers.zig");
const scorer_common = @import("scorers/common.zig");
const clone = @import("json_clone.zig");
const request_codec = @import("evaluation_request.zig");
const wire = @import("plan/wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = common.Json;
pub const Error = codemode.ScriptFailure || error{InvalidEvaluationModule};
pub const input_tool = "evaluation.input";

pub const Services = struct {
    runner: codemode.Runner,
    digest: crypto.Digest,
    tools: ?codemode.Handler = null,
};

pub const Loaded = struct {
    arena: *std.heap.ArenaAllocator,
    admitted: common.Owned(evals.Suite),
    suite: evals.Suite,
    executor: evals.CaseExecutor,

    pub fn deinit(loaded: *Loaded) void {
        loaded.admitted.deinit();
        const allocator = loaded.arena.child_allocator;
        loaded.arena.deinit();
        allocator.destroy(loaded.arena);
        loaded.* = undefined;
    }
};

pub fn load(allocator: Allocator, io: Io, services: Services, source: []const u8) Error!Loaded {
    const heap = try allocator.create(std.heap.ArenaAllocator);
    errdefer allocator.destroy(heap);
    heap.* = .init(allocator);
    errdefer heap.deinit();
    const arena = heap.allocator();
    const program = try arena.create(Module);
    program.* = .{ .services = services, .script = try codemode.Script.make(services.digest, try arena.dupe(u8, source)) };
    const inspect = try wire.object(arena, &.{.{ .name = "kind", .value = wire.str("describe") }});
    var description = try program.invoke(allocator, io, inspect, null);
    defer description.deinit();
    if (description.value != .done) return error.InvalidEvaluationModule;
    const manifest = description.value.done;
    const targets = try array(try field(manifest, "targets"));
    if (targets.len == 0 or targets.len > evals.limits.cases) return error.InvalidEvaluationModule;
    for (targets) |value| {
        const name = try identity(value);
        const slot = try program.targets.getOrPut(arena, name);
        if (slot.found_existing) return error.InvalidEvaluationModule;
        const label = try arena.dupe(u8, name);
        slot.key_ptr.* = label;
        const token = try arena.create(u8);
        token.* = 0;
        slot.value_ptr.* = .{ .name = label, .identity = token };
    }
    const raw_cases = try array(try field(manifest, "cases"));
    if (raw_cases.len == 0 or raw_cases.len > evals.limits.cases) return error.InvalidEvaluationModule;
    const cases = try arena.alloc(evals.Case, raw_cases.len);
    for (raw_cases, cases) |item, *out| {
        out.* = .{
            .name = try identity(try field(item, "name")),
            .input = try field(item, "input"),
            .expected = get(item, "expected"),
        };
    }
    const raw_bindings = if (get(manifest, "bindings")) |values| try array(values) else &.{};
    if (raw_bindings.len > evals.limits.cases) return error.InvalidEvaluationModule;
    const bindings = try arena.alloc(evals.Binding, raw_bindings.len);
    for (raw_bindings, bindings) |entry, *out| {
        const name = try identity(try field(entry, "target"));
        const target = program.targets.get(name) orelse return error.InvalidEvaluationModule;
        out.* = .{
            .applies_to = target,
            .scorer = try makeScorer(arena, program, try field(entry, "scorer")),
            .sampling = if (get(entry, "sampling")) |value| request_codec.parseSampling(value) catch return error.InvalidEvaluationModule else .all,
            .ground_truth = get(entry, "groundTruth"),
            .context = get(entry, "context"),
        };
    }
    var admitted = try evals.Suites.make(allocator, .{
        .name = try identity(try field(manifest, "name")),
        .cases = cases,
        .bindings = bindings,
        .concurrency = if (get(manifest, "concurrency")) |value| try count(value) else 1,
        .trials = if (get(manifest, "trials")) |value| try count(value) else 1,
    });
    errdefer admitted.deinit();
    if (admitted.result == .refused) return error.InvalidEvaluationModule;
    return .{
        .arena = heap,
        .admitted = admitted,
        .suite = admitted.result.ok,
        .executor = .{ .context = program, .run = executeCase },
    };
}

const Module = struct {
    services: Services,
    script: codemode.Script,
    targets: std.StringHashMapUnmanaged(evals.Target) = .empty,

    fn invoke(program: *const Module, allocator: Allocator, io: Io, input: Json, tools: ?codemode.Handler) codemode.ScriptFailure!codemode.OwnedOutcome {
        var phase: Invocation = .{ .input = input, .tools = tools };
        return program.services.runner.run(allocator, io, program.script, .{ .context = &phase, .call_fn = Invocation.call });
    }
};

const Invocation = struct {
    input: Json,
    tools: ?codemode.Handler,

    fn call(context: ?*anyopaque, arena: Allocator, io: Io, tool: codemode.Request) codemode.ScriptFailure!Json {
        const phase: *const Invocation = @ptrCast(@alignCast(context orelse return error.ToolDenied));
        if (std.mem.eql(u8, tool.name, input_tool)) {
            if (tool.payload != .null) return error.ToolDenied;
            return phase.input;
        }
        const delegate = phase.tools orelse return error.ToolDenied;
        return delegate.call_fn(delegate.context, arena, io, tool);
    }
};

fn executeCase(context: ?*anyopaque, arena: Allocator, io: Io, entry: evals.Case) common.Error!common.Result(evals.Execution) {
    const program: *const Module = @ptrCast(@alignCast(context orelse return error.Canceled));
    var payload = try wire.object(arena, &.{
        .{ .name = "name", .value = wire.str(entry.name) },
        .{ .name = "input", .value = entry.input },
    });
    if (entry.expected) |expected| try payload.object.put(arena, "expected", expected);
    const phase = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str("case") },
        .{ .name = "case", .value = payload },
    });
    var result = program.invoke(arena, io, phase, program.services.tools) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        else => return .{ .refused = common.errorAt(.executor, try std.fmt.allocPrint(arena, "Zig evaluation case execution failed ({t})", .{err}), null) },
    };
    defer result.deinit();
    if (result.value != .done) return unexpectedExecution();
    const value = result.value.done;
    const target_name = common.string(get(value, "target") orelse .null) orelse return unexpectedExecution();
    const target = program.targets.get(target_name) orelse return unexpectedExecution();
    const step = common.string(get(value, "stepKey") orelse .null) orelse return unexpectedExecution();
    const latency = number(get(value, "latencyMs") orelse .null) orelse return unexpectedExecution();
    const output = get(value, "output") orelse return unexpectedExecution();
    return .{ .ok = .{
        .target = target,
        .step_key = try arena.dupe(u8, step),
        .latency_ms = latency,
        .output = clone.copy(arena, arena, output) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidData => return unexpectedExecution(),
        },
    } };
}

fn unexpectedExecution() common.Result(evals.Execution) {
    return .{ .refused = common.errorAt(.executor, "Zig evaluation case returned an invalid execution", null) };
}

const Judge = struct {
    program: *const Module,
    id: []const u8,
    version: []const u8,

    fn score(context: ?*anyopaque, arena: Allocator, io: Io, input: scorers.Input) scorers.EvalError!scorers.Outcome {
        const judge: *const Judge = @ptrCast(@alignCast(context orelse return error.Canceled));
        var values = try wire.object(arena, &.{
            .{ .name = "input", .value = input.input },
            .{ .name = "output", .value = input.output },
        });
        if (input.ground_truth) |value| try values.object.put(arena, "groundTruth", value);
        if (input.context) |value| try values.object.put(arena, "context", value);
        if (input.latency_ms) |value| try values.object.put(arena, "latencyMs", .{ .float = value });
        const phase = try wire.object(arena, &.{
            .{ .name = "kind", .value = wire.str("score") },
            .{ .name = "scorer", .value = wire.str(judge.id) },
            .{ .name = "version", .value = wire.str(judge.version) },
            .{ .name = "input", .value = values },
        });
        var outcome = judge.program.invoke(arena, io, phase, judge.program.services.tools) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return scorer_common.failed(.inconclusive, try std.fmt.allocPrint(arena, "Zig scorer execution failed ({t})", .{err})),
        };
        defer outcome.deinit();
        if (outcome.value != .done) return invalidScore();
        const value = outcome.value.done;
        if (get(value, "inconclusive")) |reason| {
            const message = common.string(reason) orelse return invalidScore();
            if (message.len == 0) return invalidScore();
            return scorer_common.failed(.inconclusive, try arena.dupe(u8, message));
        }
        var result = scorers.Result.decode(value) catch return invalidScore();
        if (result.reason) |reason| result.reason = try arena.dupe(u8, reason);
        if (result.meta) |meta| result.meta = clone.copy(arena, arena, meta) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidData => return invalidScore(),
        };
        return .{ .scored = result };
    }
};

fn invalidScore() scorers.Outcome {
    return scorer_common.failed(.invalid_score, "Zig scorer returned an invalid result");
}

fn makeScorer(arena: Allocator, program: *const Module, value: Json) Error!scorers.Scorer {
    const digest = program.services.digest;
    if (value == .string) {
        const scorer = if (std.mem.eql(u8, value.string, "exact"))
            scorers.exact(arena, digest)
        else if (std.mem.eql(u8, value.string, "contains"))
            scorers.contains(arena, digest)
        else
            return error.InvalidEvaluationModule;
        return scorer catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidEvaluationModule,
        };
    }
    const judge = try arena.create(Judge);
    judge.* = .{
        .program = program,
        .id = try arena.dupe(u8, try identity(try field(value, "id"))),
        .version = try arena.dupe(u8, try identity(try field(value, "version"))),
    };
    const config = try wire.object(arena, &.{
        .{ .name = "codeDigest", .value = wire.str(&program.script.digest) },
        .{ .name = "config", .value = get(value, "config") orelse .null },
    });
    return scorers.make(arena, digest, .{
        .declaration = .{
            .id = judge.id,
            .version = judge.version,
            .name = if (get(value, "name")) |name| try arena.dupe(u8, try identity(name)) else null,
            .config = config,
        },
        .score = .{ .context = judge, .score = Judge.score },
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEvaluationModule,
    };
}

fn field(object: Json, key: []const u8) Error!Json {
    return get(object, key) orelse error.InvalidEvaluationModule;
}

fn get(object: Json, key: []const u8) ?Json {
    return if (object == .object) object.object.get(key) else null;
}

fn array(value: Json) Error![]const Json {
    return if (value == .array) value.array.items else error.InvalidEvaluationModule;
}

fn identity(value: Json) Error![]const u8 {
    const bytes = common.string(value) orelse return error.InvalidEvaluationModule;
    return if (common.validIdentity(bytes)) bytes else error.InvalidEvaluationModule;
}

fn count(value: Json) Error!usize {
    const size = number(value) orelse return error.InvalidEvaluationModule;
    if (size < 1 or size > (1 << 53) - 1 or @trunc(size) != size) return error.InvalidEvaluationModule;
    return std.math.cast(usize, @as(u64, @intFromFloat(size))) orelse error.InvalidEvaluationModule;
}

fn number(value: Json) ?f64 {
    const real: f64 = switch (value) {
        .integer => |integer| @floatFromInt(integer),
        .float => |float| float,
        else => return null,
    };
    return if (std.math.isFinite(real)) real else null;
}

test "evaluation module scopes Zig phases and binds builtin and authored scorers" {
    const Fixture = struct {
        inspect: *usize,
        cases: *usize,
        scores: *usize,

        fn run(context: *const anyopaque, allocator: Allocator, io: Io, _: codemode.Script, handler: codemode.Handler) codemode.ScriptFailure!codemode.OwnedOutcome {
            const fixture: *const @This() = @ptrCast(@alignCast(context));
            const memory = try allocator.create(std.heap.ArenaAllocator);
            errdefer allocator.destroy(memory);
            memory.* = .init(allocator);
            errdefer memory.deinit();
            const arena = memory.allocator();
            const request = try handler.call_fn(handler.context, arena, io, .{ .name = input_tool, .payload = .null, .ordinal = 0 });
            const phase = common.string(get(request, "kind") orelse .null) orelse return error.InvalidFrame;
            const response =
                if (std.mem.eql(u8, phase, "describe")) inspect: {
                    fixture.inspect.* += 1;
                    if (handler.call_fn(handler.context, arena, io, .{ .name = "other", .payload = .null, .ordinal = 1 })) |_|
                        return error.ToolDenied
                    else |err| if (err != error.ToolDenied) return err;
                    break :inspect "{\"name\":\"suite\",\"targets\":[\"test\"],\"cases\":[{\"name\":\"case\",\"input\":\"text\",\"expected\":\"text\"}]," ++
                        "\"bindings\":[{\"target\":\"test\",\"scorer\":\"exact\"},{\"target\":\"test\",\"scorer\":{\"id\":\"authored\",\"version\":\"2\"}}]}";
                } else if (std.mem.eql(u8, phase, "case")) target: {
                    fixture.cases.* += 1;
                    const entry = get(request, "case") orelse return error.InvalidFrame;
                    const input = get(entry, "input") orelse return error.InvalidFrame;
                    if (input != .string or !std.mem.eql(u8, input.string, "text")) return error.InvalidFrame;
                    break :target "{\"target\":\"test\",\"stepKey\":\"step\",\"latencyMs\":1,\"output\":\"text\"}";
                } else if (std.mem.eql(u8, phase, "score")) score: {
                    fixture.scores.* += 1;
                    const scorer = common.string(get(request, "scorer") orelse .null) orelse return error.InvalidFrame;
                    const version = common.string(get(request, "version") orelse .null) orelse return error.InvalidFrame;
                    if (!std.mem.eql(u8, scorer, "authored") or !std.mem.eql(u8, version, "2")) return error.InvalidFrame;
                    break :score "{\"score\":0.75,\"reason\":\"authored\",\"meta\":{\"observed\":true}}";
                } else return error.InvalidFrame;
            const value = std.json.parseFromSliceLeaky(Json, arena, response, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidFrame,
            };
            return .{ .arena = memory, .value = .{ .done = value } };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var describes: usize = 0;
    var cases: usize = 0;
    var scores: usize = 0;
    const fixture: Fixture = .{ .inspect = &describes, .cases = &cases, .scores = &scores };
    var module = try load(allocator, io, .{
        .runner = .{ .context = &fixture, .run_fn = Fixture.run },
        .digest = .standard,
    }, "authored program");
    defer module.deinit();
    var run = try evals.Runner.run(allocator, io, .{
        .executor = module.executor,
        .scoring = .{ .store = .noop, .redactor = .structural },
    }, module.suite, .{ .run_id = "run", .at = "2026-01-01T00:00:00.000Z" });
    defer run.deinit();
    const observed = run.result.ok.observations;
    try std.testing.expectEqual(@as(usize, 2), observed.len);
    try std.testing.expectEqual(@as(?f64, 1), observed[0].value());
    try std.testing.expectEqual(@as(?f64, 0.75), observed[1].value());
    try std.testing.expectEqualStrings("authored", observed[1].outcome.score.reason.?);
    try std.testing.expectEqual(@as(usize, 1), describes);
    try std.testing.expectEqual(@as(usize, 1), cases);
    try std.testing.expectEqual(@as(usize, 1), scores);
}
