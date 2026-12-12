const std = @import("std");
const plan = @import("../plan.zig");
const capability = @import("../capability.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const scheduler = @import("plan_scheduler.zig");
const merges = @import("plan_merge_graph.zig");
const wire = @import("plan_merge_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const options: scheduler.Options = .{
    .run_id = "evolution-fixture",
    .source_id = "coordinator",
    .owner = .{ .host_id = "fixture", .pid = 1, .nonce = "first" },
    .steps = 3,
};

test "stop-merge recovers a committed extension and keeps unrelated in-flight declarations alive" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const allocator = testing.allocator;
    const io = testing.io;
    var base = try plan.compile(allocator, .standard, .{
        .plan_id = "scheduler-evolution",
        .flow = "merge-fixture",
        .nodes = &.{
            .{ .id = "peer", .material = .{ .body = .null }, .effects = .{ .writes = &.{.{ .path = "shared" }} } },
            .{
                .id = "stop",
                .material = .{ .body = .{ .bool = true } },
                .effects = .{ .writes = &.{.{ .path = "shared" }} },
                .conflict_strategy = .lane,
                .runtime_strategy = .@"stop-merge",
            },
            .{ .id = "held", .material = .{ .body = .{ .string = "borrowed action bytes" } } },
            .{ .id = "blocked", .material = .{ .body = .null, .inputs = &.{.{ .pending = "stop" }} } },
        },
    });
    defer base.deinit();
    var host: Merge = .{ .persisted = .init(allocator) };
    defer host.persisted.deinit();

    // A committed receipt survives loss of the append response. A peer
    // previously queued beside the stopped node is replayed on the next run.
    host.lose_response = true;
    try testing.expectError(error.PlanEvolutionFailed, scheduler.run(allocator, io, base, options, host.services()));
    try testing.expect(host.saved.?.completion != null);
    try testing.expectEqualStrings("peer", host.saved.?.completion.?.winners[0]);
    try testing.expectEqual(@as(usize, 1), host.commits);
    host.lose_response = false;
    host.release_held = .unset;

    var recovered = try scheduler.run(allocator, io, base, options, host.services());
    defer recovered.deinit();
    try testing.expectEqual(@as(u32, 1), recovered.compiled.generation);
    try testing.expectEqual(@as(usize, 0), recovered.appended.len);
    try testing.expectEqual(@as(usize, 1), host.commits);
    try testing.expectEqual(@as(usize, 1), host.stop_calls.load(.acquire));
    try testing.expectEqualStrings("stop+merge", recovered.settlements[4].node_id);
    try testing.expectEqual(.built, recovered.settlements[4].outcome);

    host.saved = null;
    host.intent_written = .unset;
    host.release_held = .unset;
    var direct = try scheduler.run(allocator, io, base, options, host.services());
    defer direct.deinit();
    try testing.expectEqual(@as(usize, 1), direct.appended.len);
    try testing.expectEqualStrings("stop+merge", direct.appended[0]);
    for (direct.settlements, direct.values) |settlement, value| {
        if (std.mem.eql(u8, settlement.node_id, "held"))
            try testing.expectEqualStrings("borrowed action bytes", value.?.string);
        if (std.mem.eql(u8, settlement.node_id, "stop"))
            try testing.expectEqual(@as(u32, 1), settlement.attempts);
        if (std.mem.eql(u8, settlement.node_id, "blocked"))
            try testing.expectEqual(.skipped, settlement.outcome);
    }
    try testing.expectEqual(@as(usize, 2), host.commits);
}

const Merge = struct {
    persisted: std.heap.ArenaAllocator,
    saved: ?merges.Decision = null,
    lose_response: bool = false,
    intent_written: Io.Event = .unset,
    release_held: Io.Event = .unset,
    stop_calls: std.atomic.Value(usize) = .init(0),
    commits: usize = 0,

    fn services(host: *Merge) scheduler.Services {
        return .{
            .digest = .standard,
            .boundary = .{ .measure = .{ .context = null, .measure = measure }, .environment = .{ .declared = true } },
            .executor = .{ .context = host, .run = execute },
            .recorder = .{ .context = null, .record = record },
            .evolution = .{ .context = host, .list = list, .open = open, .intend = intend, .commit = commit },
        };
    }

    fn execute(ctx: ?*anyopaque, _: Allocator, io: Io, request: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
        const host: *Merge = @ptrCast(@alignCast(ctx orelse return error.DispatchFailed));
        const node = request.node;
        if (std.mem.eql(u8, node.id, "stop")) {
            _ = host.stop_calls.fetchAdd(1, .acq_rel);
            return .conflicted;
        }
        if (std.mem.eql(u8, node.id, "peer")) {
            try wait(io, &host.intent_written);
            return .{ .clean = null };
        }
        if (std.mem.eql(u8, node.id, "held")) {
            try wait(io, &host.release_held);
            return .{ .built = node.material.body };
        }
        if (node.kind != .merge or node.depends_on.len != 1 or !std.mem.eql(u8, node.depends_on[0], "peer"))
            return error.DispatchFailed;
        host.release_held.set(io);
        return .{ .built = .null };
    }

    fn list(ctx: ?*anyopaque, arena: Allocator, _: Io, _: scheduler.RunIdentity) scheduler.Error![]const merges.Decision {
        const host: *Merge = @ptrCast(@alignCast(ctx orelse return error.PlanEvolutionFailed));
        const saved = host.saved orelse return &.{};
        const decisions = try arena.alloc(merges.Decision, 1);
        decisions[0] = saved;
        return decisions;
    }

    fn open(_: ?*anyopaque, _: Allocator, _: Io, identity: scheduler.RunIdentity, compiled: plan.Plan, _: ?*const capability.CapabilitySet) scheduler.Error!void {
        if (!std.mem.eql(u8, &identity.plan_key.hash, &compiled.digest.hash)) return error.PlanEvolutionFailed;
    }

    fn intend(ctx: ?*anyopaque, arena: Allocator, io: Io, _: scheduler.RunIdentity, intent: merges.Intent) scheduler.Error!merges.Intent {
        const host: *Merge = @ptrCast(@alignCast(ctx orelse return error.PlanEvolutionFailed));
        if (host.saved != null or intent.peers.len != 1 or !std.mem.eql(u8, intent.peers[0], "peer")) return error.PlanEvolutionFailed;
        host.saved = .{ .intent = try copy(merges.Intent, host.persisted.allocator(), intent) };
        host.intent_written.set(io);
        return copy(merges.Intent, arena, intent);
    }

    fn commit(ctx: ?*anyopaque, _: Allocator, _: Io, _: scheduler.RunIdentity, current: plan.Plan, _: merges.Intent, grown: merges.Prepared, _: ?*const capability.CapabilitySet) scheduler.Error!void {
        const host: *Merge = @ptrCast(@alignCast(ctx orelse return error.PlanEvolutionFailed));
        if (!std.mem.eql(u8, grown.completion.parentDigest, &current.digest.text()) or host.release_held.isSet())
            return error.PlanEvolutionFailed;
        if (host.saved) |*saved| {
            saved.completion = try copy(merges.Completion, host.persisted.allocator(), grown.completion);
        } else return error.PlanEvolutionFailed;
        host.commits += 1;
        if (host.lose_response) return error.PlanEvolutionFailed;
    }

    fn copy(comptime T: type, arena: Allocator, value: T) scheduler.Error!T {
        const bytes = wire.encode(arena, value) catch |err| return map(err);
        defer arena.free(bytes);
        return wire.decode(T, arena, bytes) catch |err| return map(err);
    }

    fn map(err: wire.Error) scheduler.Error {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidDecision => error.PlanEvolutionFailed,
        };
    }

    fn wait(io: Io, gate: *Io.Event) scheduler.Error!void {
        gate.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => return error.DispatchFailed,
        };
    }
};

fn measure(_: ?*anyopaque, _: Allocator, _: Io, _: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
    return &.{};
}

fn record(_: ?*anyopaque, _: Allocator, _: Io, _: scheduler.RunIdentity, _: scheduler.Event) scheduler.Error!void {}

test "delay-rebase remeasures and keeps the node active while irreversible conflicts fail once" {
    const Harness = struct {
        measures: usize = 0,
        first: ?dispatch.KeyText = null,

        fn fingerprint(ctx: ?*anyopaque, arena: Allocator, _: Io, request: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
            const host: *@This() = @ptrCast(@alignCast(ctx orelse return error.InvalidBoundary));
            if (!std.mem.eql(u8, request.step.id, "rebase")) return &.{};
            host.measures += 1;
            return try arena.dupe(plan.dispatch_identity.Hermetic.Read, &.{.{
                .path = "source",
                .digest = if (host.measures == 1) "first" else "second",
            }});
        }

        fn execute(ctx: ?*anyopaque, _: Allocator, _: Io, request: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
            const host: *@This() = @ptrCast(@alignCast(ctx orelse return error.DispatchFailed));
            if (std.mem.eql(u8, request.node.id, "irreversible")) {
                if (request.attempt != 1) return error.DispatchFailed;
                return .conflicted;
            }
            const key = request.dispatch.key.text();
            if (request.attempt == 1) {
                host.first = key;
                return .conflicted;
            }
            if (host.first == null or std.mem.eql(u8, &host.first.?, &key)) return error.DispatchFailed;
            return .{ .built = .{ .float = 1.0 } };
        }
    };
    const allocator = testing.allocator;
    const io = testing.io;
    var harness: Harness = .{};
    var base = try plan.compile(allocator, .standard, .{
        .plan_id = "rebase",
        .flow = "fixture",
        .nodes = &.{
            .{ .id = "rebase", .material = .{ .body = .null }, .effects = .{ .reads = &.{.{ .path = "source" }} } },
            .{ .id = "irreversible", .material = .{ .body = .null, .kind = .irreversible } },
        },
    });
    defer base.deinit();
    var settings = options;
    settings.steps = 1;
    settings.rebase_limit = 1;
    var report = try scheduler.run(allocator, io, base, settings, .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = &harness, .measure = Harness.fingerprint }, .environment = .{ .declared = true } },
        .executor = .{ .context = &harness, .run = Harness.execute },
        .recorder = .{ .context = null, .record = record },
    });
    defer report.deinit();
    try testing.expectEqual(@as(usize, 2), harness.measures);
    try testing.expectEqual(.built, report.settlements[0].outcome);
    try testing.expectEqual(@as(u32, 2), report.settlements[0].attempts);
    try testing.expectEqual(@as(u32, 1), report.settlements[0].rebases);
    try testing.expectEqual(@as(f64, 1), report.values[0].?.float);
    try testing.expectEqual(.failed, report.settlements[1].outcome);
    try testing.expectEqual(@as(u32, 1), report.settlements[1].attempts);
}

test "an exhausted materialization conflict journals the injected reordering before settlement" {
    const reconciliation = @import("reconciliation.zig");
    const Harness = struct {
        events: usize = 0,

        fn drive(_: ?*anyopaque, _: Allocator, _: Io, invocation: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
            if (!std.mem.eql(u8, invocation.node.id, "conflict")) return error.DispatchFailed;
            return .conflicted;
        }

        fn choose(_: ?*anyopaque, _: Allocator, _: Io, context: reconciliation.Conflict) reconciliation.Error!reconciliation.Verdict {
            if (!std.mem.eql(u8, context.node_id, "conflict") or context.attempt != 1 or context.rebases != 0)
                return error.ReconciliationFailed;
            return .{ .reorder = .{ .depends_on = &.{ "owner", "owner", "not-in-plan" }, .reason = "observed ownership" } };
        }

        fn observe(ctx: ?*anyopaque, _: Allocator, _: Io, _: scheduler.RunIdentity, event: scheduler.Event) scheduler.Error!void {
            const state: *@This() = @ptrCast(@alignCast(ctx orelse return error.ScheduleRecordFailed));
            switch (event) {
                .reconciled => |row| {
                    if (state.events != 0 or row.ordinal != 1 or row.decision.trigger != .@"materialization-conflict")
                        return error.ScheduleRecordFailed;
                    state.events += 1;
                },
                .settled => {
                    if (state.events == 0) return error.ScheduleRecordFailed;
                    state.events += 1;
                },
                else => {},
            }
        }
    };
    const allocator = testing.allocator;
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "reconciliation",
        .flow = "fixture",
        .nodes = &.{
            .{ .id = "conflict", .priority = 7, .material = .{ .body = .null } },
            .{ .id = "owner", .material = .{ .body = .null } },
        },
    });
    defer compiled.deinit();
    var harness: Harness = .{};
    var settings = options;
    settings.steps = 1;
    settings.rebase_limit = 0;
    var report = try scheduler.run(allocator, testing.io, compiled, settings, .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = null, .measure = measure } },
        .executor = .{ .context = null, .run = Harness.drive },
        .recorder = .{ .context = &harness, .record = Harness.observe },
        .reconciler = .{ .context = null, .on_deviation = reconciliation.Service.deterministic.on_deviation, .on_conflict = Harness.choose },
    });
    defer report.deinit();
    try testing.expectEqual(@as(usize, 3), harness.events);
    try testing.expectEqual(@as(usize, 1), report.verdicts.len);
    try testing.expectEqualStrings("observed ownership", report.verdicts[0].verdict.reorder.reason);
    try testing.expectEqual(.failed, report.settlements[0].outcome);
    try testing.expectEqual(.skipped, report.settlements[1].outcome);
}
