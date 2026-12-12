const std = @import("std");
const action = @import("action_declaration.zig");
const actions = @import("action_implementations.zig");
const action_plan = @import("action_plan.zig");
const engine = @import("engine.zig");
const fault = @import("flow_fault.zig");
const plan = @import("plan.zig");
const scope = @import("scope.zig");
const storage = @import("engine_store.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

test "typed infrastructure retries wake durably and retain the last failure when the budget expires" {
    const Fixture = struct {
        now: i64 = 0,
        calls: usize = 0,
        mode: enum { recover, invalid_work, outage, defect } = .recover,

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            return value;
        }

        fn dispatch(pointer: ?*anyopaque, allocator: Allocator, io: Io, invocation: action.Invocation) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            try io.checkCancel();
            fixture.calls += 1;
            const attempt = invocation.action.attempt;
            if (fixture.mode == .defect) return error.ActionDispatchFailed;
            if (fixture.mode == .recover and attempt == 4) return .{ .success = .{ .string = "recovered" } };
            if (fixture.mode == .invalid_work and attempt == 2) return .{ .failure = .{ .string = "invalid work" } };
            var value: std.json.ObjectMap = .empty;
            try value.put(allocator, "_tag", .{ .string = "test/TransientOutage" });
            try value.put(allocator, "attempt", .{ .integer = @intCast(attempt) });
            var wrapped: std.json.ObjectMap = .empty;
            try wrapped.put(allocator, "_tag", .{ .string = "test/Unregistered" });
            try wrapped.put(allocator, "cause", .{ .object = value });
            return .{ .failure = .{ .object = wrapped } };
        }

        fn nowMillis(pointer: ?*anyopaque, _: Io) i64 {
            const fixture: *const @This() = @ptrCast(@alignCast(pointer.?));
            return fixture.now;
        }

        fn observed(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    const codec: action.Codec = .{ .identity = .null, .context = null, .apply = Fixture.encode };
    const definition: action.Declaration = .{
        .name = "TransientRetry/operation",
        .has_idempotency_key = true,
        .implementation_version = "pinned",
        .payload = codec,
        .success = codec,
        .failure = codec,
    };
    const handler: action.Handler = .{ .context = &fixture, .execute = Fixture.dispatch };
    const binding = try action.Binding.init(allocator, definition, handler, "pinned");
    defer binding.deinit(allocator);
    var registry = actions.Registry.init(allocator, io);
    defer registry.deinit() catch |err| std.log.err("closing retry fixture action registry: {t}", .{err});
    var lifetime = scope.Scope.init(allocator, io, .sequential);
    defer {
        var result = lifetime.close(.success);
        result.deinit();
    }
    try binding.register(&registry, &lifetime, false);
    var draft: std.heap.ArenaAllocator = .init(allocator);
    defer draft.deinit();
    const node = try definition.call(draft.allocator(), "operation", .null);
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "fixture", .flow = "TransientRetry/host", .nodes = &.{node} });
    defer compiled.deinit();
    var catalog: action.Catalog = .{ .items = &.{definition} };
    var prepared = try action_plan.prepare(allocator, io, &registry, compiled, catalog.declarations(), null, null);
    defer prepared.deinit();
    var faults = try fault.Registry.initFlow(allocator, io);
    defer faults.deinit();
    try faults.register(.{ .tag = "test/TransientOutage", .table = .{ .whole = .infra } });
    var random = std.Random.DefaultPrng.init(0);
    var runtime: engine.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = prepared.actions(),
        .clock = .{ .context = &fixture, .now_ms = Fixture.nowMillis },
        .digest = .standard,
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 1, .max_ms = 1, .max_attempts = 1 },
        .observer = .{ .context = null, .transition = Fixture.observed },
        .transient_retries = catalog.transientRetries(&faults),
    };
    const reopened: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    try std.testing.expectEqual(.pending, try runtime.admit("recover", compiled, .null));
    for ([_]i64{ 5_000, 15_000, 35_000 }, 0..) |wake, prior| {
        try std.testing.expectEqual(.suspended, try runtime.advance("recover", compiled));
        var record = try runtime.poll("recover");
        defer record.deinit();
        try std.testing.expectEqual(@as(?i64, 0), record.state.firstAttemptAt);
        try std.testing.expectEqual(wake, record.state.waiting.?.wakeAt.?);
        try std.testing.expectEqual(prior + 2, record.state.attempt);
        runtime.store = reopened.service();
        fixture.now = wake - 1;
        try std.testing.expectEqual(.suspended, try runtime.advance("recover", compiled));
        try std.testing.expectEqual(prior + 1, fixture.calls);
        fixture.now = wake;
    }
    try std.testing.expectEqual(.completed, try runtime.advance("recover", compiled));
    try std.testing.expectEqual(.completed, try runtime.admit("recover", compiled, .null));
    try std.testing.expectEqual(.completed, try runtime.advance("recover", compiled));
    try std.testing.expectEqual(4, fixture.calls);

    fixture.mode = .invalid_work;
    fixture.now = 0;
    try std.testing.expectEqual(.pending, try runtime.admit("invalid", compiled, .null));
    try std.testing.expectEqual(.suspended, try runtime.advance("invalid", compiled));
    fixture.now = 5_000;
    try std.testing.expectEqual(.failed, try runtime.advance("invalid", compiled));
    var failed = try runtime.poll("invalid");
    defer failed.deinit();
    try std.testing.expectEqualStrings("invalid work", failed.state.failure.?.string);

    fixture.mode = .outage;
    fixture.now = 0;
    try std.testing.expectEqual(.pending, try runtime.admit("expire", compiled, .null));
    const before_expiration = fixture.calls;
    var status = try runtime.advance("expire", compiled);
    while (status == .suspended) {
        var retrying = try runtime.poll("expire");
        defer retrying.deinit();
        const wake = retrying.state.waiting.?.wakeAt.?;
        try std.testing.expect(wake > fixture.now and wake <= 7_200_000);
        fixture.now = wake;
        status = try runtime.advance("expire", compiled);
    }
    try std.testing.expectEqual(.failed, status);
    try std.testing.expectEqual(7_200_000, fixture.now);
    try std.testing.expectEqual(30, fixture.calls - before_expiration);
    var expired = try runtime.poll("expire");
    defer expired.deinit();
    const retained = expired.state.failure.?.object.get("cause").?.object;
    try std.testing.expectEqualStrings("test/TransientOutage", retained.get("_tag").?.string);
    try std.testing.expectEqual(fixture.calls - before_expiration, @as(usize, @intCast(retained.get("attempt").?.integer)));

    try std.testing.expectEqual(.pending, try runtime.admit("canceled", compiled, .null));
    try std.testing.expectEqual(.suspended, try runtime.advance("canceled", compiled));
    const called = fixture.calls;
    try std.testing.expectEqual(.cancelled, try runtime.cancel("canceled"));
    fixture.now += 300_000;
    try std.testing.expectEqual(.cancelled, try runtime.advance("canceled", compiled));
    try std.testing.expectEqual(called, fixture.calls);

    fixture.mode = .defect;
    try std.testing.expectEqual(.pending, try runtime.admit("defect", compiled, .null));
    try std.testing.expectError(error.ActionDispatchFailed, runtime.advance("defect", compiled));
    try std.testing.expectEqual(called + 1, fixture.calls);
}
