const std = @import("std");
const action = @import("../action_declaration.zig");
const fault = @import("../flow_fault.zig");
const claimed = @import("../claimed_runtime.zig");
const engine = @import("../engine.zig");
const storage = @import("../engine_store.zig");
const sql_storage = @import("../engine_store_sql.zig");
const runs = @import("../run_store.zig");
const plan = @import("../plan.zig");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const travel = @import("../time_travel.zig");

const first: claimed.Claim = .{ .owner = .{ .host_id = "machine", .pid = 3, .nonce = "first" } };
const second: claimed.Claim = .{ .owner = .{ .host_id = "machine", .pid = 4, .nonce = "replacement" } };

const Harness = struct {
    now: i64 = 100,
    calls: usize = 0,
    store: ?runs.RunStore = null,
    takeover: enum { none, before_action, during_action } = .none,
    took_ownership: bool = false,
    failure: ?anyerror = null,

    fn time(context: ?*anyopaque, _: std.Io) i64 {
        const harness: *@This() = @ptrCast(@alignCast(context.?));
        return harness.now;
    }

    fn event(context: ?*anyopaque, id: []const u8, _: u64, status: engine.Status, _: usize) void {
        const harness: *@This() = @ptrCast(@alignCast(context.?));
        if (status == .running and harness.takeover == .before_action) harness.steal(id);
    }

    fn execute(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const harness: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        harness.calls += 1;
        if (harness.takeover == .during_action) harness.steal(request.execution_id);
        if (std.mem.eql(u8, request.step.id, "wait")) {
            const value = request.resume_value orelse return .{ .park = .{ .reason = "approval", .token = "approval-token" } };
            if (value != .integer) return error.ActionDispatchFailed;
            return .{ .success = .{ .integer = value.integer } };
        }
        return .{ .success = .{ .integer = 5 } };
    }

    fn steal(harness: *Harness, id: []const u8) void {
        const store = harness.store orelse {
            harness.failure = error.InvalidRun;
            return;
        };
        var record = store.get(id) catch |err| {
            harness.failure = err;
            return;
        };
        defer record.deinit();
        const evidence: runs.ownership.LivenessEvidence = .{
            .expected_owner = first.owner,
            .checked_at_ms = harness.now,
            .kind = .@"same-host-pid-dead",
        };
        const outcome = store.claimAndOwn(id, record.row().snapshot, second.owner, harness.now, evidence) catch |err| {
            harness.failure = err;
            return;
        };
        harness.took_ownership = outcome == .activated;
    }

    fn host(harness: *Harness, io: std.Io, allocator: std.mem.Allocator, store: storage.Store, random: std.Random) claimed.ClaimedRuntime {
        return .{
            .run_store = .{
                .allocator = allocator,
                .io = io,
                .backend = store,
                .digest = .standard,
                .clock = .{ .context = harness, .now_ms = time },
            },
            .actions = .{ .context = harness, .run = execute },
            .observer = .{ .context = harness, .transition = event },
            .random = random,
            .policy = .{ .initial_ms = 10, .factor = 1, .max_ms = 10, .max_attempts = 2 },
        };
    }
};

test "claimed engine admission, park, resume, and terminal replay share the run revision" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var random = std.Random.DefaultPrng.init(3);
    var fixture: Harness = .{};
    const host = fixture.host(io, allocator, file.service(), random.random());
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "plan",
        .flow = "demo",
        .nodes = &.{
            .{ .id = "prepare", .material = .{ .body = .null } },
            .{ .id = "wait", .material = .{ .body = .null } },
        },
    });
    defer compiled.deinit();
    const launch: runs.Launch = .{ .sequence = 7, .actor = .{ .id = "fixture-user", .kind = "user" } };
    try std.testing.expectEqual(engine.Status.pending, try host.admitLaunched("run", compiled, .null, launch, null));
    try std.testing.expectEqual(engine.Status.pending, try host.admitLaunched("run", compiled, .null, launch, null));
    var foreign = launch;
    foreign.actor.?.kind = "service";
    try std.testing.expectError(error.ExecutionIdentityConflict, host.admitLaunched("run", compiled, .null, foreign, null));
    try std.testing.expectError(error.ExecutionIdentityConflict, host.admit("run", compiled, .{ .bool = true }));
    var tampered = compiled;
    const nodes = try allocator.dupe(plan.PlanNode, compiled.nodes);
    defer allocator.free(nodes);
    nodes[0].id = "tampered";
    tampered.nodes = nodes;
    try std.testing.expectError(error.InvalidPlan, host.advance("run", tampered, first));
    try std.testing.expectEqual(engine.Status.pending, try host.advance("run", compiled, first));
    try std.testing.expectEqual(engine.Status.suspended, try host.advance("run", compiled, second));
    var parked = try host.run_store.get("run");
    defer parked.deinit();
    try std.testing.expectEqual(runs.RunStatus.suspended, parked.row().snapshot.status);
    try std.testing.expect(parked.row().snapshot.owner == null);
    try std.testing.expectEqualStrings("approval-token", parked.row().waiting.?.token.?);
    try std.testing.expect(parked.row().launch.?.eql(launch));
    var read = try host.poll("run");
    defer read.deinit();
    try std.testing.expectEqual(parked.revision, read.revision);
    try std.testing.expectEqual(engine.Status.suspended, try host.advance("run", compiled, first));
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);

    const reopened: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const new_host = fixture.host(io, allocator, reopened.service(), random.random());
    try std.testing.expectError(error.StaleWait, new_host.wake("run", "bad-token", .null, first));
    var still_parked = try new_host.run_store.get("run");
    defer still_parked.deinit();
    try std.testing.expect(still_parked.row().snapshot.owner == null);
    try std.testing.expectEqualStrings("approval-token", still_parked.row().waiting.?.token.?);
    try new_host.wake("run", "approval-token", .{ .integer = 17 }, second);
    try std.testing.expectEqual(engine.Status.completed, try new_host.advance("run", compiled, first));
    try std.testing.expectEqual(engine.Status.completed, try new_host.advance("run", compiled, second));
    try std.testing.expectEqual(engine.Status.completed, try new_host.admit("run", compiled, .null));
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
    var settled = try new_host.poll("run");
    defer settled.deinit();
    try std.testing.expectEqual(@as(i64, 17), settled.state.result.?.integer);
    var terminal = try new_host.run_store.get("run");
    defer terminal.deinit();
    try std.testing.expectEqual(settled.revision, terminal.revision);
    try std.testing.expectEqual(runs.RunStatus.completed, terminal.row().snapshot.status);
    try std.testing.expect(terminal.row().waiting == null and terminal.row().snapshot.owner == null);

    try std.testing.expectEqual(engine.Status.pending, try new_host.admit("cancel", compiled, .null));
    try std.testing.expectEqual(engine.Status.cancelled, try new_host.cancel("cancel", second));
    try std.testing.expectEqual(engine.Status.cancelled, try new_host.advance("cancel", compiled, first));
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
}

test "claimed engine fences takeover both before dispatch and before outcome commit" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var random = std.Random.DefaultPrng.init(3);
    var fixture: Harness = .{};
    const host = fixture.host(io, allocator, file.service(), random.random());
    fixture.store = host.run_store;
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "plan",
        .flow = "demo",
        .nodes = &.{.{ .id = "execute", .material = .{ .body = .null } }},
    });
    defer compiled.deinit();
    try std.testing.expectEqual(engine.Status.pending, try host.admit("before", compiled, .null));
    fixture.takeover = .before_action;
    try std.testing.expectError(error.FenceLost, host.advance("before", compiled, first));
    try std.testing.expect(fixture.failure == null and fixture.took_ownership);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    try std.testing.expectError(error.Busy, host.advance("before", compiled, first));
    var still_running = try host.poll("before");
    defer still_running.deinit();
    try std.testing.expectEqual(engine.Status.running, still_running.state.status);
    try std.testing.expect(still_running.state.result == null);

    try std.testing.expectEqual(engine.Status.pending, try host.admit("during", compiled, .null));
    fixture.takeover = .during_action;
    fixture.took_ownership = false;
    try std.testing.expectError(error.FenceLost, host.advance("during", compiled, first));
    try std.testing.expect(fixture.failure == null and fixture.took_ownership);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    var current = try host.run_store.get("during");
    defer current.deinit();
    try std.testing.expect(current.row().snapshot.owner.?.eql(second.owner));
    var unsettled = try host.poll("during");
    defer unsettled.deinit();
    try std.testing.expectEqual(engine.Status.running, unsettled.state.status);
    try std.testing.expect(unsettled.state.result == null);
}

pub fn sqliteClaimedRuntimeConformance(allocator: std.mem.Allocator, io: std.Io, lib_path: []const u8) !void {
    const Support = struct {
        fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

        fn encode(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, value: std.json.Value) engine.RuntimeError!std.json.Value {
            return value;
        }

        fn validate(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, value: std.json.Value) engine.RuntimeError!void {
            if (value != .integer or value.integer != 5) return error.ActionDispatchFailed;
        }
    };
    var library = try sqlite.Library.open(lib_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("closing claimed runtime test SQLite connection: {t}", .{err});
    var writer: db.DurableWriter = .{ .allocator = allocator, .io = io, .client = connection.service(), .observer = .{ .context = null, .event = Support.observe } };
    const backend: sql_storage.SqlStore = .{ .writer = &writer };
    try backend.initialize();
    const quarantine: travel.NativeRunQuarantine = .{ .store = &backend, .digest = .standard };
    const audits: travel.rewind_store.SqlRewindStore = .{ .writer = &writer, .quarantine = quarantine.service() };
    try audits.initialize();
    var random = std.Random.DefaultPrng.init(3);
    var fixture: Harness = .{};
    const host = fixture.host(io, allocator, backend.service(), random.random());
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "plan", .flow = "demo", .nodes = &.{.{ .id = "wait", .material = .{ .body = .null } }} });
    defer compiled.deinit();
    try std.testing.expectEqual(engine.Status.pending, try host.admit("run", compiled, .null));
    try std.testing.expectEqual(engine.Status.suspended, try host.advance("run", compiled, first));
    try audits.writeAudit(.{ .id = "rewind", .run_id = "run", .frame = .{ .lineage_id = "root", .seq = 1 }, .status = .in_progress });
    try std.testing.expectError(error.Quarantined, host.advance("run", compiled, second));
    try std.testing.expectError(error.Quarantined, host.wake("run", "approval-token", .null, second));
    try std.testing.expectError(error.Quarantined, host.cancel("run", second));
    var inspected = try host.poll("run");
    defer inspected.deinit();
    try std.testing.expectEqual(engine.Status.suspended, inspected.state.status);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try audits.updateAudit("rewind", .{ .status = .failed });
    try host.wake("run", "approval-token", .{ .integer = 11 }, second);
    try std.testing.expectEqual(engine.Status.completed, try host.advance("run", compiled, first));
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);

    const codec: action.Codec = .{ .identity = .null, .context = null, .apply = Support.encode, .validate_recorded = Support.validate };
    const declaration: action.Declaration = .{
        .name = "Claimed/settled",
        .implementation_version = "1",
        .idempotency_key = .{ .string = "same-work" },
        .payload = codec,
        .success = codec,
        .failure = codec,
    };
    var catalog: action.Catalog = .{ .items = &.{declaration} };
    var faults = try fault.Registry.initFlow(allocator, io);
    defer faults.deinit();
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const original = try declaration.call(arena, "original", .null);
    const replay = try declaration.callWithInputs(arena, "repeated", &.{ .{ .literal = .null }, .{ .ref = .{ .from = "original" } } });
    var keyed = try plan.compile(allocator, .standard, .{ .plan_id = "keyed", .flow = "Claimed/host", .nodes = &.{ original, replay } });
    defer keyed.deinit();
    var catalog_host = host;
    catalog_host.transient_retries = catalog.transientRetries(&faults);
    try std.testing.expectEqual(engine.Status.pending, try catalog_host.admit("claimed-memo", keyed, .null));
    try std.testing.expectEqual(engine.Status.pending, try catalog_host.advance("claimed-memo", keyed, first));
    try std.testing.expectEqual(engine.Status.completed, try catalog_host.advance("claimed-memo", keyed, second));
    try std.testing.expectEqual(3, fixture.calls);
    var settled = try catalog_host.poll("claimed-memo");
    defer settled.deinit();
    try std.testing.expectEqual(2, settled.state.settled.len);
    try std.testing.expectEqual(1, settled.state.actionResults.len);
    try std.testing.expectEqual(5, settled.state.result.?.integer);
}
