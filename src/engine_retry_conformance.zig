const std = @import("std");
const action = @import("action_declaration.zig");
const actions = @import("action_implementations.zig");
const crypto = @import("crypto.zig");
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
        invocation_key: ?@import("keys.zig").StoredKey = null,
        mode: enum { recover, invalid_work, outage, defect } = .recover,

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            return value;
        }

        fn dispatch(pointer: ?*anyopaque, allocator: Allocator, io: Io, invocation: action.Invocation) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            try io.checkCancel();
            fixture.calls += 1;
            const attempt = invocation.action.attempt;
            const key = invocation.action.invocation_key orelse return error.ActionDispatchFailed;
            if (attempt == 1) {
                fixture.invocation_key = key;
            } else if (!std.mem.eql(u8, &key.hash, &fixture.invocation_key.?.hash)) {
                return error.ExecutionIdentityConflict;
            }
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
    const handler: action.Handler = .{ .context = &fixture, .execute = Fixture.dispatch };
    const binding = try fault.retryTransient(allocator, handler, .{
        .name = "TransientRetry/operation",
        .idempotency_key = .{ .string = "recorded-operation" },
        .implementation_version = "pinned",
        .success = codec,
        .failure = codec,
    });
    defer binding.deinit(allocator);
    const definition = binding.declaration;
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
    var declarations = [1]action.Declaration{definition};
    var catalog: action.Catalog = .{ .items = &declarations };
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
        try std.testing.expectEqualStrings(&fixture.invocation_key.?.text(), record.state.actionInvocationKey.?);
        runtime.store = reopened.service();
        fixture.now = wake - 1;
        try std.testing.expectEqual(.suspended, try runtime.advance("recover", compiled));
        try std.testing.expectEqual(prior + 1, fixture.calls);
        fixture.now = wake;
        if (prior == 0) {
            declarations[0].idempotency_key = .{ .string = "different-external-operation" };
            try std.testing.expectError(error.ExecutionIdentityConflict, runtime.advance("recover", compiled));
            try std.testing.expectEqual(1, fixture.calls);
            declarations[0] = definition;
        }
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

test "configured retry policy overrides the transient default and refuses a second unkeyed irreversible dispatch" {
    const Fixture = struct {
        now: i64 = 500,
        calls: usize = 0,

        fn dispatch(pointer: ?*anyopaque, _: Allocator, _: Io, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.calls += 1;
            return .{ .failure = .{ .string = "explicitly retryable work" } };
        }

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            return value;
        }

        fn nowMillis(pointer: ?*anyopaque, _: Io) i64 {
            const fixture: *const @This() = @ptrCast(@alignCast(pointer.?));
            return fixture.now;
        }

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    const codec: action.Codec = .{ .identity = .null, .context = null, .apply = Fixture.encode };
    const sealed: action.Declaration = .{
        .name = "Configured/sealed",
        .implementation_version = "pinned",
        .has_idempotency_key = true,
        .retry_policy = .{ .initial_ms = 13, .factor = 1, .max_ms = 13, .max_attempts = 2 },
        .payload = codec,
        .success = codec,
        .failure = codec,
    };
    var keyed = sealed;
    keyed.name = "Configured/keyed";
    keyed.tier = .irreversible;
    var single = keyed;
    single.name = "Configured/unkeyed";
    single.has_idempotency_key = false;
    var catalog: action.Catalog = .{ .items = &.{ sealed, keyed, single } };
    var draft: std.heap.ArenaAllocator = .init(allocator);
    defer draft.deinit();
    var faults = try fault.Registry.initFlow(allocator, io);
    defer faults.deinit();
    var random = std.Random.DefaultPrng.init(0);
    var runtime: engine.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = .{ .context = &fixture, .run = Fixture.dispatch },
        .clock = .{ .context = &fixture, .now_ms = Fixture.nowMillis },
        .digest = .standard,
        .random = random.random(),
        .policy = sealed.retry_policy.?,
        .observer = .{ .context = null, .transition = Fixture.observe },
        .transient_retries = catalog.transientRetries(&faults),
    };
    for ([_]action.Declaration{ sealed, keyed, single }) |definition| {
        const node = try definition.call(draft.allocator(), "selected", .null);
        const run_id = if (definition.tier == .sealed) "sealed" else if (definition.has_idempotency_key) "keyed" else "unkeyed";
        var compiled = try plan.compile(allocator, .standard, .{ .plan_id = run_id, .flow = "Configured/host", .nodes = &.{node} });
        defer compiled.deinit();
        try std.testing.expectEqual(.pending, try runtime.admit(run_id, compiled, .null));
        const before = fixture.calls;
        if (!definition.has_idempotency_key) {
            try std.testing.expectEqual(.failed, try runtime.advance(run_id, compiled));
            var failed = try runtime.poll(run_id);
            defer failed.deinit();
            try std.testing.expect(failed.state.failure == null and failed.state.waiting == null);
            const defect = failed.state.defect.?.object;
            try std.testing.expectEqualStrings(action.IrreversibleRetryRequiresIdempotencyKey.tag, defect.get("_tag").?.string);
            try std.testing.expectEqualStrings(action.IrreversibleRetryRequiresIdempotencyKey.code, defect.get("code").?.string);
            try std.testing.expectEqualStrings(single.name, defect.get("actionName").?.string);
            try std.testing.expectEqual(2, defect.get("attempt").?.integer);
            try std.testing.expectEqual(.failed, try runtime.advance(run_id, compiled));
            try std.testing.expectEqual(before + 1, fixture.calls);

            // A previous runtime without the declaration could have already
            // recorded a second attempt's wake time. Refuse it before dispatch.
            var previous = runtime;
            previous.transient_retries = null;
            try std.testing.expectEqual(.pending, try previous.admit("legacy", compiled, .null));
            try std.testing.expectEqual(.suspended, try previous.advance("legacy", compiled));
            fixture.now += 13;
            try std.testing.expectEqual(.failed, try runtime.advance("legacy", compiled));
            try std.testing.expectEqual(before + 2, fixture.calls);
            var refused = try runtime.poll("legacy");
            defer refused.deinit();
            try std.testing.expectEqual(2, refused.state.attempt);
            try std.testing.expectEqualStrings(single.name, refused.state.defect.?.object.get("actionName").?.string);
        } else {
            try std.testing.expectEqual(.suspended, try runtime.advance(run_id, compiled));
            var suspended = try runtime.poll(run_id);
            defer suspended.deinit();
            try std.testing.expectEqual(fixture.now + 13, suspended.state.waiting.?.wakeAt.?);
            fixture.now += 13;
            try std.testing.expectEqual(.failed, try runtime.advance(run_id, compiled));
            try std.testing.expectEqual(before + 2, fixture.calls);
            var failed = try runtime.poll(run_id);
            defer failed.deinit();
            try std.testing.expect(failed.state.defect == null);
            try std.testing.expectEqualStrings("explicitly retryable work", failed.state.failure.?.string);
        }
    }
}

test "durable attempt bounds retry a clean timeout only when policy allows it" {
    const Fixture = struct {
        now: i64 = 500,
        calls: usize = 0,
        mode: enum { recover, expire, cleanup } = .recover,

        fn dispatch(pointer: ?*anyopaque, _: Allocator, io: Io, invocation: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.calls += 1;
            if (fixture.mode == .recover and invocation.attempt == 2) return .{ .success = .{ .integer = 10 } };
            var never: Io.Event = .unset;
            never.wait(io) catch |err| switch (err) {
                error.Canceled => return if (fixture.mode == .cleanup) error.ActionDispatchFailed else error.Canceled,
            };
            return error.ActionDispatchFailed;
        }

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            return value;
        }

        fn nowMillis(pointer: ?*anyopaque, _: Io) i64 {
            const fixture: *const @This() = @ptrCast(@alignCast(pointer.?));
            return fixture.now;
        }

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    const codec: action.Codec = .{ .identity = .null, .context = null, .apply = Fixture.encode };
    const timeout = action.AttemptTimedOut.tag;
    const declaration: action.Declaration = .{
        .name = "Timeout/native",
        .implementation_version = "1",
        .idempotency_key = .{ .string = "work" },
        .bounds = .{ .attempt_ms = 80 },
        .retry_policy = .{
            .initial_ms = 7,
            .factor = 1,
            .max_ms = 7,
            .max_attempts = 2,
            .retryable = &.{.{ .tag = timeout }},
        },
        .payload = codec,
        .success = codec,
        .failure = codec,
    };
    var declared = [1]action.Declaration{declaration};
    var catalog: action.Catalog = .{ .items = &declared };
    var draft: std.heap.ArenaAllocator = .init(allocator);
    defer draft.deinit();
    const node = try declaration.call(draft.allocator(), "bound", .null);
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "timeout", .flow = "Timeout/host", .nodes = &.{node} });
    defer compiled.deinit();
    var faults = try fault.Registry.initFlow(allocator, io);
    defer faults.deinit();
    var random = std.Random.DefaultPrng.init(0);
    const runtime: engine.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = .{ .context = &fixture, .run = Fixture.dispatch },
        .clock = .{ .context = &fixture, .now_ms = Fixture.nowMillis },
        .digest = .standard,
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 1, .max_ms = 1, .max_attempts = 1 },
        .observer = .{ .context = null, .transition = Fixture.observe },
        .transient_retries = catalog.transientRetries(&faults),
    };
    try std.testing.expectEqual(.pending, try runtime.admit("timeout-recover", compiled, .null));
    try std.testing.expectEqual(.suspended, try runtime.advance("timeout-recover", compiled));
    var scheduled = try runtime.poll("timeout-recover");
    defer scheduled.deinit();
    try std.testing.expectEqual(507, scheduled.state.waiting.?.wakeAt.?);
    try std.testing.expectEqualStrings(timeout, scheduled.state.lastAttemptTimeout.?.object.get("_tag").?.string);
    try std.testing.expectEqual(1, scheduled.state.lastAttemptTimeout.?.object.get("attempt").?.integer);
    try std.testing.expect(scheduled.state.failure == null and scheduled.state.defect == null);
    fixture.now = 507;
    try std.testing.expectEqual(.completed, try runtime.advance("timeout-recover", compiled));
    try std.testing.expectEqual(2, fixture.calls);

    fixture.mode = .expire;
    try std.testing.expectEqual(.pending, try runtime.admit("timeout-exhaust", compiled, .null));
    try std.testing.expectEqual(.suspended, try runtime.advance("timeout-exhaust", compiled));
    fixture.now += 7;
    try std.testing.expectEqual(.failed, try runtime.advance("timeout-exhaust", compiled));
    var expired = try runtime.poll("timeout-exhaust");
    defer expired.deinit();
    const terminal = expired.state.defect.?.object;
    try std.testing.expectEqualStrings(timeout, terminal.get("_tag").?.string);
    try std.testing.expectEqualStrings("Action \"Timeout/native\" attempt 2 ran past 80ms", terminal.get("message").?.string);
    try std.testing.expectEqual(80, terminal.get("timeoutMs").?.integer);
    try std.testing.expectEqual(4, fixture.calls);

    fixture.mode = .cleanup;
    try std.testing.expectEqual(.pending, try runtime.admit("timeout-cleanup", compiled, .null));
    try std.testing.expectEqual(.failed, try runtime.advance("timeout-cleanup", compiled));
    var refused = try runtime.poll("timeout-cleanup");
    defer refused.deinit();
    const reasons = refused.state.defect.?.object.get("reasons").?.array.items;
    try std.testing.expectEqual(2, reasons.len);
    try std.testing.expectEqualStrings(timeout, reasons[0].object.get("defect").?.object.get("_tag").?.string);
    try std.testing.expectEqualStrings("ActionDispatchFailed", reasons[1].object.get("defect").?.string);
    try std.testing.expectEqual(5, fixture.calls);

    fixture.mode = .expire;
    declared[0].retry_policy = null;
    try std.testing.expectEqual(.pending, try runtime.admit("timeout-default", compiled, .null));
    try std.testing.expectEqual(.failed, try runtime.advance("timeout-default", compiled));
    try std.testing.expectEqual(6, fixture.calls);
}

test "authored key refusals settle the pinned defect without exposing input or executing the body" {
    const Fixture = struct {
        calls: usize = 0,
        allocation_hashes: usize = 0,
        invocation_hashes: usize = 0,

        fn dispatch(pointer: ?*anyopaque, _: Allocator, _: Io, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.calls += 1;
            return .{ .success = .null };
        }

        fn digest(pointer: ?*anyopaque, bytes: []const u8) crypto.DigestError![32]u8 {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            if (std.mem.find(u8, bytes, "\"kind\":\"declaration\"") != null) fixture.allocation_hashes += 1;
            if (std.mem.find(u8, bytes, "\"kind\":\"invocation\"") != null) {
                fixture.invocation_hashes += 1;
                return error.DigestFailed;
            }
            return crypto.Digest.standard.hash(bytes);
        }

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            return value;
        }

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 100;
        }

        fn observe(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var fixture: Fixture = .{};
    const codec: action.Codec = .{ .identity = .null, .context = null, .apply = Fixture.encode };
    var input: std.json.ObjectMap = .empty;
    defer input.deinit(allocator);
    try input.put(allocator, "private_fixture_key", .{ .float = std.math.inf(f64) });
    var declared = [1]action.Declaration{.{
        .name = "Uncanonical/native",
        .tier = .irreversible,
        .idempotency_key = .{ .object = input },
        .payload = codec,
        .success = codec,
        .failure = codec,
    }};
    var catalog: action.Catalog = .{ .items = &declared };
    var draft: std.heap.ArenaAllocator = .init(allocator);
    defer draft.deinit();
    const node = try declared[0].call(draft.allocator(), "derive", .null);
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "refused-key", .flow = "Uncanonical/host", .nodes = &.{node} });
    defer compiled.deinit();
    var faults = try fault.Registry.initFlow(allocator, io);
    defer faults.deinit();
    var random = std.Random.DefaultPrng.init(0);
    var digest = crypto.Digest.standard;
    digest.context = &fixture;
    digest.sha256_fn = Fixture.digest;
    const runtime: engine.Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = .{ .context = &fixture, .run = Fixture.dispatch },
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .digest = digest,
        .random = random.random(),
        .policy = .{ .initial_ms = 1, .factor = 1, .max_ms = 1, .max_attempts = 2 },
        .observer = .{ .context = null, .transition = Fixture.observe },
        .transient_retries = catalog.transientRetries(&faults),
    };
    const ids = [_][]const u8{ "bad-value", "bad-digest" };
    const messages = [_][]const u8{ "[canonicalization_failed] Infinity cannot be keyed", "[digest_failed] Canonical key material could not be hashed" };
    for (ids, messages, 0..) |id, message, index| {
        if (index == 1) input.getPtr("private_fixture_key").?.* = .{ .integer = 1 };
        try std.testing.expectEqual(.pending, try runtime.admit(id, compiled, .null));
        try std.testing.expectEqual(.failed, try runtime.advance(id, compiled));
        try std.testing.expectEqual(.failed, try runtime.advance(id, compiled));
        var execution = try runtime.poll(id);
        defer execution.deinit();
        const state = execution.state;
        try std.testing.expect(state.failure == null and state.waiting == null and state.actionInvocationKey == null);
        const refused = state.defect.?.object;
        try std.testing.expectEqualStrings(action.UncanonicalIdempotencyKey.tag, refused.get("_tag").?.string);
        try std.testing.expectEqualStrings(action.UncanonicalIdempotencyKey.code, refused.get("code").?.string);
        try std.testing.expectEqualStrings("Uncanonical/native", refused.get("actionName").?.string);
        try std.testing.expectEqualStrings("canonicalize_failed", refused.get("reason").?.string);
        try std.testing.expectEqualStrings("$", refused.get("path").?.string);
        try std.testing.expectEqualStrings(message, refused.get("message").?.string);
        try std.testing.expectEqual(0, fixture.calls);
        try std.testing.expectEqual(index, fixture.allocation_hashes);
        try std.testing.expectEqual(index, fixture.invocation_hashes);
    }
}
