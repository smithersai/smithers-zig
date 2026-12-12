const std = @import("std");
const action = @import("action_declaration.zig");
const effects = @import("action_implementations.zig");
const action_plan = @import("action_plan.zig");
const engine = @import("engine.zig");
const fault = @import("flow_fault.zig");
const plan = @import("plan.zig");
const scope = @import("scope.zig");
const storage = @import("engine_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

test "infrastructure interrupt retries stay inside the authored attempt and preserve exhaustion as a defect" {
    const Fixture = struct {
        calls: u53 = 0,
        samples: u53 = 0,
        marker_count: u53 = 0,
        ordinary_seen: bool = false,
        mode: enum { recover, exhaust, business, cancellation, spaced } = .recover,

        fn execute(pointer: ?*anyopaque, arena: Allocator, io: Io, request: action.Invocation) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            try io.checkCancel();
            if (request.action.attempt != 1 or request.action.invocation_key == null) return error.ActionDispatchFailed;
            fixture.calls += 1;
            if (fixture.mode == .cancellation) return error.Canceled;
            if (fixture.mode == .recover and fixture.calls == 3) return .{ .success = .{ .integer = 7 } };
            if (fixture.mode == .business and fixture.calls == 2) return .{ .failure = .{ .string = "business refused" } };
            const marker: action.InfraInterrupt = .{ .reason = .{ .integer = fixture.calls } };
            return .{ .failure = try marker.document(arena) };
        }

        fn next(pointer: ?*anyopaque, _: Allocator, _: Io, step: action.InterruptRetry.Policy.Step) engine.RuntimeError!?Io.Duration {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.samples += 1;
            if (fixture.samples != step.attempts) return error.InvalidInterruptRetrySchedule;
            fixture.ordinary_seen = step.failure == .string;
            if (step.failure == .object) fixture.marker_count += 1;
            if (fixture.mode == .spaced) return .fromSeconds(10);
            return if (step.attempts <= 2) .zero else null;
        }

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            return value;
        }

        fn encodeFailure(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            if (value != .string) return error.ActionDispatchFailed;
            return value;
        }

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 100;
        }

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    const store: storage.FileStore = .{ .directory = dir.dir, .digest = .standard };
    var fixture: Fixture = .{};
    const codec: action.Codec = .{ .identity = .null, .context = null, .apply = Fixture.encode };
    const declaration: action.Declaration = .{
        .name = "Infra/inline",
        .implementation_version = "native",
        .idempotency_key = .{ .string = "interrupts" },
        .interrupt_retry_policy = .{ .custom = .{ .context = &fixture, .next = Fixture.next } },
        .bounds = .{ .attempt_ms = 160 },
        .payload = codec,
        .success = codec,
        .failure = .{ .identity = .null, .context = null, .apply = Fixture.encodeFailure },
    };
    const binding = try action.Binding.init(allocator, declaration, .{ .context = &fixture, .execute = Fixture.execute }, "native");
    defer binding.deinit(allocator);
    var registry = effects.Registry.init(allocator, io);
    defer registry.deinit() catch |err| std.log.err("closing interrupt fixture action registry: {t}", .{err});
    var lifetime = scope.Scope.init(allocator, io, .sequential);
    defer {
        var closed = lifetime.close(.success);
        closed.deinit();
    }
    try binding.register(&registry, &lifetime, false);
    var draft: std.heap.ArenaAllocator = .init(allocator);
    defer draft.deinit();
    const node = try declaration.call(draft.allocator(), "interrupts", .null);
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "interrupt-policy", .flow = "Infra/host", .nodes = &.{node} });
    defer compiled.deinit();
    var catalog: action.Catalog = .{ .items = &.{declaration} };
    var prepared = try action_plan.prepare(allocator, io, &registry, compiled, catalog.declarations(), null, null);
    defer prepared.deinit();
    var faults = try fault.Registry.initFlow(allocator, io);
    defer faults.deinit();
    var random = std.Random.DefaultPrng.init(0);
    const runtime: engine.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = prepared.actions(),
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .digest = .standard,
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 1, .max_ms = 1, .max_attempts = 1 },
        .observer = .{ .context = null, .transition = Fixture.observe },
        .transient_retries = catalog.transientRetries(&faults),
    };
    try std.testing.expectEqual(.pending, try runtime.admit("infra-recover", compiled, .null));
    try std.testing.expectEqual(.completed, try runtime.advance("infra-recover", compiled));
    try std.testing.expectEqual(3, fixture.calls);
    try std.testing.expectEqual(2, fixture.samples);

    fixture = .{ .mode = .exhaust };
    try std.testing.expectEqual(.pending, try runtime.admit("infra-exhaust", compiled, .null));
    try std.testing.expectEqual(.failed, try runtime.advance("infra-exhaust", compiled));
    var exhausted = try runtime.poll("infra-exhaust");
    defer exhausted.deinit();
    const failure = exhausted.state.defect.?.object;
    try std.testing.expectEqualStrings(action.InfraInterruptRetriesExhausted.tag, failure.get("_tag").?.string);
    try std.testing.expectEqualStrings(action.InfraInterruptRetriesExhausted.code, failure.get("code").?.string);
    try std.testing.expectEqualStrings("Action \"Infra/inline\" infrastructure interrupt retry attempts exhausted after 3 attempts.", failure.get("message").?.string);
    try std.testing.expectEqual(3, failure.get("attempts").?.integer);
    try std.testing.expectEqual(3, failure.get("interrupt").?.object.get("reason").?.integer);
    try std.testing.expectEqual(3, fixture.calls);
    try std.testing.expect(exhausted.state.failure == null and exhausted.state.waiting == null);

    fixture = .{ .mode = .business };
    try std.testing.expectEqual(.pending, try runtime.admit("infra-business", compiled, .null));
    try std.testing.expectEqual(.failed, try runtime.advance("infra-business", compiled));
    var rejected = try runtime.poll("infra-business");
    defer rejected.deinit();
    try std.testing.expectEqualStrings("business refused", rejected.state.failure.?.string);
    try std.testing.expect(fixture.ordinary_seen);
    try std.testing.expectEqual(2, fixture.samples);
    try std.testing.expectEqual(1, fixture.marker_count);
    try std.testing.expectEqual(2, fixture.calls);

    fixture = .{ .mode = .cancellation };
    try std.testing.expectEqual(.pending, try runtime.admit("infra-cancellation", compiled, .null));
    try std.testing.expectError(error.Canceled, runtime.advance("infra-cancellation", compiled));
    try std.testing.expectEqual(1, fixture.calls);
    try std.testing.expectEqual(0, fixture.samples);

    fixture = .{ .mode = .spaced };
    try std.testing.expectEqual(.pending, try runtime.admit("infra-deadline", compiled, .null));
    try std.testing.expectEqual(.failed, try runtime.advance("infra-deadline", compiled));
    var timed_out = try runtime.poll("infra-deadline");
    defer timed_out.deinit();
    try std.testing.expectEqualStrings(action.AttemptTimedOut.tag, timed_out.state.defect.?.object.get("_tag").?.string);
    try std.testing.expectEqual(1, fixture.samples);
    try std.testing.expectEqual(1, fixture.calls);
}

test "local infrastructure retries release intermediate results and detach their final value" {
    const Fixture = struct {
        calls: u16 = 0,

        fn execute(pointer: ?*anyopaque, arena: Allocator, _: Io, _: void) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.calls += 1;
            if (fixture.calls == 65) return .{ .success = .{ .string = try arena.dupe(u8, "retained after arena reset") } };
            const bytes = try arena.alloc(u8, 4 * 1024);
            @memset(bytes, 'r');
            const marker: action.InfraInterrupt = .{ .reason = .{ .string = bytes } };
            return .{ .failure = try marker.document(arena) };
        }
    };
    var bytes: [64 * 1024]u8 = undefined;
    var backing = std.heap.FixedBufferAllocator.init(&bytes);
    var arena: std.heap.ArenaAllocator = .init(backing.allocator());
    defer arena.deinit();
    var fixture: Fixture = .{};
    const result = try action.InterruptRetry.run(arena.allocator(), std.testing.io, "Infra/memory", .{ .recurs = 64 }, Fixture.execute, &fixture, {});
    try std.testing.expect(result == .success);
    try std.testing.expectEqualStrings("retained after arena reset", result.success.string);
    try std.testing.expectEqual(65, fixture.calls);
}
