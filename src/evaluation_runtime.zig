//! Durable project evaluation through the native action and engine ports.
const std = @import("std");
const action = @import("action_declaration.zig");
const artifacts = @import("evaluation_artifact.zig");
const request = @import("evaluation_request.zig");
const engine = @import("engine.zig");
const evals = @import("evals.zig");
const common = @import("evals/common.zig");
const fault = @import("flow_fault.zig");
const clone = @import("json_clone.zig");
const plan = @import("plan.zig");
const retry = @import("retry_policy.zig");
const wire = @import("plan/wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const flow_name = "smithers/evaluation";
pub const action_name = flow_name ++ "/Run";
pub const implementation_version = "evaluation/v1";
const idempotency_key = "evaluation/run";

pub const Error = engine.RuntimeError || action.Error || error{
    InvalidRequest,
};
pub const Progress = union(enum) {
    completed: []const u8,
    waiting: Wait,

    pub const Wait = struct { status: engine.Status, wake_at_ms: ?i64 = null };
};

pub const Services = struct {
    runtime: engine.Runtime,
    faults: *fault.Registry,
    runner: evals.Runner.Services,
};

/// Poll and advance one native engine turn. On resume the persisted request
/// remains authoritative, even when the caller now supplies different defaults.
pub fn advance(services: Services, suite: evals.Suite, input: request.Input) Error!common.Owned(Progress) {
    const allocator = services.runtime.allocator;
    var owned = try common.Owned(Progress).init(allocator);
    errdefer owned.deinit();
    const arena = owned.arena.allocator();
    const id = try request.executionId(arena, suite.name, input.run_id);
    try services.runtime.io.checkCancel();

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const declaration = try declare(temporary);
    var catalog: action.Catalog = .{ .items = &.{declaration} };
    var evaluation: Evaluation = .{ .services = services.runner, .suite = suite };
    const binding = try action.Binding.init(allocator, declaration, .{
        .context = &evaluation,
        .execute = execute,
    }, implementation_version);
    defer binding.deinit(allocator);

    var runtime = services.runtime;
    runtime.actions = binding.implementation.actions;
    runtime.transient_retries = catalog.transientRetries(services.faults);
    const load = runtime.poll(id) catch |err| switch (err) {
        error.FlowExecutionNotFound => null,
        else => return err,
    };
    var saved = load orelse loaded: {
        var encoded = try request.encode(allocator, suite, input);
        defer encoded.deinit();
        if (encoded.result == .refused) {
            owned.result = .{ .refused = encoded.result.refused };
            return owned;
        }
        const payload = try wire.object(temporary, &.{.{ .name = "data", .value = wire.str(encoded.result.ok) }});
        var proposed = try compile(runtime, temporary, declaration, payload);
        defer proposed.deinit();
        _ = runtime.admit(id, proposed, payload) catch |err| switch (err) {
            // A second caller can admit different defaults for the same ID.
            // The persisted request wins and is revalidated below.
            error.ExecutionIdentityConflict => .pending,
            else => return err,
        };
        break :loaded try runtime.poll(id);
    };
    defer saved.deinit();
    if (!std.mem.eql(u8, saved.state.flowName, flow_name)) return error.ExecutionIdentityConflict;
    var compiled = try compile(runtime, temporary, declaration, saved.state.payload);
    defer compiled.deinit();
    _ = runtime.advance(id, compiled) catch |err| switch (err) {
        error.RevisionConflict => saved.state.status,
        else => return err,
    };
    var current = try runtime.poll(id);
    defer current.deinit();
    owned.result = try project(arena, allocator, runtime.io, current.state);
    return owned;
}

fn compile(runtime: engine.Runtime, arena: Allocator, declaration: action.Declaration, payload: Json) Error!plan.Plan {
    const node = try declaration.call(arena, action_name, payload);
    return plan.compile(runtime.allocator, runtime.digest, .{
        .plan_id = flow_name,
        .flow = flow_name,
        .nodes = &.{node},
    });
}

const Evaluation = struct { services: evals.Runner.Services, suite: evals.Suite };

fn execute(context: ?*anyopaque, allocator: Allocator, io: Io, invocation: action.Invocation) engine.RuntimeError!engine.ActionOutcome {
    const evaluation: *const Evaluation = @ptrCast(@alignCast(context orelse return error.UnresolvedAction));
    const data = stringField(invocation.payload, "data") orelse return error.InvalidRunState;
    var decoded = try request.decode(allocator, data, evaluation.suite);
    defer decoded.deinit();
    if (decoded.result == .refused) return .{ .failure = try encodeFailure(allocator, decoded.result.refused) };
    const opened = decoded.result.ok;
    const id = request.executionId(allocator, opened.suite.name, opened.run.run_id) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidRequest => return error.InvalidRunState,
    };
    defer allocator.free(id);
    if (!std.mem.eql(u8, invocation.action.execution_id, id)) return error.ExecutionIdentityConflict;

    var result = evals.Runner.run(allocator, io, evaluation.services, opened.suite, .{
        .run_id = opened.run.run_id,
        .at = opened.run.at,
        .trials = opened.run.trials,
        .k = opened.run.k orelse 1,
    }) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        else => return error.ActionDispatchFailed,
    };
    defer result.deinit();
    if (result.result == .refused) return .{ .failure = try encodeFailure(allocator, result.result.refused) };
    const artifact = try artifacts.Artifact.fromRun(allocator, result.result.ok);
    const serialized = artifacts.json(allocator, artifact) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvaluationArtifact => return error.ActionDispatchFailed,
    };
    return .{ .success = wire.str(serialized) };
}

fn declare(arena: Allocator) Allocator.Error!action.Declaration {
    var policy = retry.transient;
    policy.retryable = &.{.{ .tag = common.EvalError.tag, .code = "scorer_unavailable" }};
    return .{
        .name = action_name,
        .implementation_version = implementation_version,
        .idempotency_key = .{ .string = idempotency_key },
        .retry_policy = policy,
        .payload = .{
            .identity = try wire.object(arena, &.{.{ .name = "data", .value = wire.str("string") }}),
            .context = null,
            .apply = payloadCodec,
        },
        .success = .{
            .identity = wire.str("string"),
            .context = null,
            .apply = resultCodec,
            .validate_recorded = validateResult,
        },
        .failure = .{
            .identity = wire.str(common.EvalError.tag),
            .context = null,
            .apply = failureCodec,
        },
    };
}

fn payloadCodec(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
    _ = stringField(value, "data") orelse return error.InvalidRunState;
    return value;
}

fn resultCodec(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
    if (value != .string or value.string.len > artifacts.max_bytes) return error.InvalidRunState;
    return value;
}

fn validateResult(_: ?*anyopaque, allocator: Allocator, io: Io, value: Json) engine.RuntimeError!void {
    try io.checkCancel();
    if (value != .string) return error.InvalidRunState;
    var verified = artifacts.read(allocator, value.string) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvaluationArtifact => return error.InvalidRunState,
    };
    verified.deinit();
}

fn failureCodec(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
    const tag = stringField(value, "_tag") orelse return error.InvalidRunState;
    const code = stringField(value, "code") orelse return error.InvalidRunState;
    _ = stringField(value, "message") orelse return error.InvalidRunState;
    if (!std.mem.eql(u8, tag, common.EvalError.tag) or std.meta.stringToEnum(common.Code, code) == null) return error.InvalidRunState;
    return value;
}

fn encodeFailure(arena: Allocator, value: common.EvalError) Allocator.Error!Json {
    var result = try wire.object(arena, &.{
        .{ .name = "_tag", .value = wire.str(common.EvalError.tag) },
        .{ .name = "code", .value = wire.str(@tagName(value.code)) },
        .{ .name = "message", .value = wire.str(try arena.dupe(u8, value.message)) },
    });
    if (value.path) |path| try result.object.put(arena, "path", wire.str(try arena.dupe(u8, path)));
    if (value.cause) |cause| try result.object.put(arena, "cause", clone.copy(arena, arena, cause) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidData => wire.str("[REDACTED]"),
    });
    return result;
}

fn project(arena: Allocator, allocator: Allocator, io: Io, state: engine.State) Error!common.Result(Progress) {
    switch (state.status) {
        .completed => {
            const payload = state.result orelse return error.InvalidRunState;
            if (payload != .string) return error.InvalidRunState;
            return .{ .ok = .{ .completed = try arena.dupe(u8, payload.string) } };
        },
        .failed => {
            const payload = state.failure orelse return error.ActionDispatchFailed;
            _ = try failureCodec(null, allocator, io, payload);
            const code = stringField(payload, "code") orelse return error.InvalidRunState;
            const message = stringField(payload, "message") orelse return error.InvalidRunState;
            return .{ .refused = .{
                .code = std.meta.stringToEnum(common.Code, code) orelse return error.InvalidRunState,
                .message = try arena.dupe(u8, message),
                .path = if (stringField(payload, "path")) |path| try arena.dupe(u8, path) else null,
                .cause = if (payload.object.get("cause")) |cause| clone.copy(arena, allocator, cause) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidData => wire.str("[REDACTED]"),
                } else null,
            } };
        },
        .cancelled => return error.Canceled,
        .pending, .running, .suspended => return .{ .ok = .{ .waiting = .{
            .status = state.status,
            .wake_at_ms = if (state.waiting) |wait| wait.wakeAt else state.leaseUntil,
        } } },
    }
}

fn stringField(value: Json, key: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const item = value.object.get(key) orelse return null;
    return if (item == .string) item.string else null;
}

test "evaluation runtime resumes the admitted inputs after a retryable score-store failure" {
    const scoring = @import("scorers.zig");
    const Fixture = struct {
        now: i64 = 1000,
        executor_calls: usize = 0,
        batch_calls: usize = 0,
        target: evals.Target,

        fn milliseconds(context: ?*anyopaque, _: Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return fixture.now;
        }

        fn transitions(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}

        fn unexpected(_: ?*anyopaque, _: Allocator, _: Io, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            return error.UnresolvedAction;
        }

        fn targetCase(context: ?*anyopaque, _: Allocator, _: Io, entry: evals.Case) common.Error!common.Result(evals.Execution) {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.executor_calls += 1;
            if (!std.mem.eql(u8, entry.name, "original")) return .{ .refused = common.errorAt(.executor, "wrong admission", null) };
            return .{ .ok = .{ .output = entry.input, .latency_ms = 3, .step_key = "step", .target = fixture.target } };
        }

        fn score(context: ?*anyopaque, allocator: Allocator, _: Io, jobs: []const scoring.Scoring.Job, _: scoring.Scoring.Options) evals.Runner.Error!common.Result([]const evals.ScoreProtocol.BatchResult) {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.batch_calls += 1;
            const job = jobs[0];
            const receipts = try allocator.alloc(evals.ScoreProtocol.BatchResult, 1);
            receipts[0] = .{
                .identity = job.identity,
                .recorded = if (fixture.batch_calls == 1) .failed else .persisted,
                .observation = .{
                    .target_step_key = job.observation.target_step_key,
                    .scorer_key = job.observation.scorer_key,
                    .at = job.at,
                    .value = .{ .score = .{ .score = 1 } },
                },
            };
            return .{ .ok = receipts };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var directory = std.testing.tmpDir(.{});
    defer directory.cleanup();
    const storage: @import("engine_store.zig").FileStore = .{ .directory = directory.dir, .digest = .standard };
    var faults = fault.Registry.init(allocator, io);
    defer faults.deinit();
    var prng = std.Random.DefaultPrng.init(1);
    var target_token: u8 = 0;
    var fixture: Fixture = .{ .target = .{ .name = "flow", .identity = &target_token } };
    const scorer = try scoring.exact(allocator, .standard);
    const bindings = [_]evals.Binding{.{ .scorer = scorer, .applies_to = fixture.target }};
    const cases = [_]evals.Case{.{ .name = "original", .input = .{ .bool = true }, .expected = .{ .bool = true } }};
    const suite: evals.Suite = .{ .name = "suite", .concurrency = 1, .trials = 1, .cases = &cases, .bindings = &bindings };
    const services: Services = .{
        .runtime = .{
            .allocator = allocator,
            .io = io,
            .store = storage.service(),
            .actions = .{ .context = null, .run = Fixture.unexpected },
            .clock = .{ .context = &fixture, .now_ms = Fixture.milliseconds },
            .digest = .standard,
            .random = prng.random(),
            .policy = retry.default_policy,
            .observer = .{ .context = null, .transition = Fixture.transitions },
        },
        .faults = &faults,
        .runner = .{
            .executor = .{ .context = &fixture, .run = Fixture.targetCase },
            .scorer = .{ .correlated = .{ .context = &fixture, .run = Fixture.score } },
            .scoring = .{ .store = .noop, .redactor = .structural },
        },
    };
    const initial: request.Input = .{ .run_id = "first", .at = "2026-01-01T00:00:00.000Z" };
    var first = try advance(services, suite, initial);
    defer first.deinit();
    try std.testing.expectEqual(.suspended, first.result.ok.waiting.status);
    try std.testing.expectEqual(@as(?i64, 6000), first.result.ok.waiting.wake_at_ms);
    try std.testing.expectEqual(@as(usize, 1), fixture.executor_calls);

    var changed = suite;
    changed.cases = &.{.{ .name = "wrong", .input = .{ .bool = false } }};
    const next: request.Input = .{ .run_id = "first", .at = "2026-12-31T00:00:00.000Z", .trials = 2 };
    var waiting = try advance(services, changed, next);
    defer waiting.deinit();
    try std.testing.expectEqual(.suspended, waiting.result.ok.waiting.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.batch_calls);
    fixture.now = 6000;
    var finished = try advance(services, changed, next);
    defer finished.deinit();
    var parsed = try artifacts.read(allocator, finished.result.ok.completed);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("original", parsed.artifact.cases[0].case_name);
    try std.testing.expectEqualStrings(initial.at, parsed.artifact.observations[0].at);
    try std.testing.expectEqual(@as(usize, 2), fixture.executor_calls);

    var replayed = try advance(services, changed, next);
    defer replayed.deinit();
    try std.testing.expectEqualStrings(finished.result.ok.completed, replayed.result.ok.completed);
    try std.testing.expectEqual(@as(usize, 2), fixture.batch_calls);
}
