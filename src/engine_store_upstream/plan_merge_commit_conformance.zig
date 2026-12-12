//! SQLite and PostgreSQL fixtures for atomic stop-merge evolution and replay.
const std = @import("std");
const db = @import("../database.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const journal_model = @import("../journal/model.zig");
const plan = @import("../plan.zig");
const plan_store = @import("../plan_store.zig");
const runs = @import("../run_store_upstream.zig");
const evolution = @import("plan_merge_commit.zig");
const graph = @import("plan_merge_graph.zig");
const inputs = @import("plan_inputs.zig");
const observations = @import("plan_observations.zig");
const scheduler = @import("plan_scheduler.zig");
const scheduler_evolution = @import("plan_scheduler_evolution.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const run_id = "plan-merge-commit";
const actor: runs.OwnerId = .{ .host_id = "merge-commit-fixture", .pid = 51, .nonce = "owner" };

/// Run against either dialect with the existing engine migrations installed.
pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    var fixture: Fixture = .{};
    const run_store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = lease },
    };
    try claim(run_store, run_id);
    var base = try fixturePlan(allocator, "dynamic-merges");
    defer base.deinit();
    const environment = try dispatch.environmentKey(allocator, .standard, .{ .scope = .declared });
    const identity: evolution.Identity = .{
        .run_id = run_id,
        .plan_id = base.plan_id,
        .base_digest = base.base_digest,
        .environment = environment,
        .owner = actor,
        .source_id = "scheduler-fixture",
    };
    const events: evolution.Journal = .{
        .store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = journalTime }, .digest = .standard, .redactor = .structural },
    };
    var adapter: evolution.Adapter = .{
        .writer = writer,
        .digest = .standard,
        .host = .{ .context = &fixture, .expand = Fixture.expand, .is_file = Fixture.isFile, .fingerprint = Fixture.fingerprint },
        .clock = run_store.clock,
        .journal = events,
    };
    defer adapter.deinit();
    try adapter.open(allocator, io, identity, base, null);
    try testing.expectEqual(@as(usize, 1), fixture.base_samples);

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const stop = for (base.nodes) |*node| {
        if (std.mem.eql(u8, node.id, "stop")) break node;
    } else return error.TestUnexpectedResult;
    const measure = adapter.measurements();
    const reads_before = try measure.measure(measure.context, arena, io, .{
        .execution_id = run_id,
        .compiled = &base,
        .step = stop,
        .environment_digest = environment,
        .authority = null,
    });
    try testing.expectEqualStrings("pinned-old", reads_before[0].digest);

    const first: graph.Intent = .{
        .version = 1,
        .nodeId = stop.id,
        .nodeKey = &stop.key.text(),
        .dispatchKey = &stop.key.text(),
        .attempts = 1,
        .rebases = 0,
        .peers = &.{"peer"},
    };
    const intent = try adapter.intend(arena, io, identity, first);
    var later = first;
    later.attempts = 2;
    later.peers = &.{};
    try testing.expectEqualDeep(intent, try adapter.intend(arena, io, identity, later));
    const listed = try adapter.list(arena, identity);
    try testing.expectEqual(@as(usize, 1), listed.len);
    try testing.expectEqual(null, listed[0].completion);
    var prepared = (try graph.prepare(allocator, .standard, base, intent, .{ .context = null, .state = settled })) orelse return error.TestUnexpectedResult;
    defer prepared.deinit();

    const base_text = base.base_digest.text();
    const environment_text = environment.text();
    const address: inputs.Address = .{
        .run_id = run_id,
        .plan_id = base.plan_id,
        .base_digest = &base_text,
        .environment_digest = &environment_text,
        .generation = 1,
    };
    const world_store: inputs.Store = .{ .writer = writer, .digest = .standard };
    const plans: plan_store.sql.Store = .{ .writer = writer, .digest = .standard };
    fixture.growing = true;

    // Fail the last SQL stage after observations, nodes and journal were staged.
    try installRefusal(writer);
    try testing.expectError(error.PersistenceFailed, adapter.commit(allocator, io, identity, base, intent, prepared, null));
    try testing.expect((try world_store.get(allocator, null, address, actor)) == null);
    var unchanged = (try plans.get(allocator, base.plan_id)).?;
    defer unchanged.deinit();
    try testing.expectEqualDeep(base.digest, unchanged.digest);
    try testing.expectEqualDeep(base.digest, adapter.world.?.compiled.digest);
    try testing.expectEqual(null, (try adapter.list(arena, identity))[0].completion);
    try checkEvents(allocator, events, false, prepared);
    try removeRefusal(writer);

    try adapter.commit(allocator, io, identity, base, intent, prepared, null);
    try testing.expectEqual(@as(usize, 1), fixture.base_samples);
    try testing.expectEqual(@as(usize, 2), fixture.delta_samples);
    try testing.expectEqualDeep(prepared.grown.digest, adapter.world.?.compiled.digest);
    var saved = (try world_store.get(allocator, null, address, actor)).?;
    defer saved.deinit();
    try testing.expectEqualDeep(@as([]const inputs.Pin, &.{.{ .path = "src/new.txt", .digest = "pinned-new" }}), saved.snapshot.pins);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "src/new.txt", "src/old.txt" }), saved.snapshot.nodes[0].reads[0].sourcePaths);
    try testing.expectEqualStrings("src/old.txt", reads_before[0].path);
    try testing.expectEqualStrings("pinned-old", reads_before[0].digest);
    try checkEvents(allocator, events, true, prepared);

    adapter.deinit();
    fixture.replaying = true;
    const decisions = try adapter.list(arena, identity);
    var recovered = try graph.recover(allocator, .standard, base, decisions);
    defer recovered.deinit();
    try testing.expect(decisions[0].completion.?.eql(prepared.completion));
    try testing.expectError(error.PlanChanged, adapter.open(allocator, io, identity, base, null));
    try adapter.open(allocator, io, identity, recovered, null);
    try adapter.commit(allocator, io, identity, base, intent, prepared, null);
    const new_reads = try measure.measure(measure.context, arena, io, .{
        .execution_id = run_id,
        .compiled = &recovered,
        .step = &recovered.nodes[plan.generationStart(recovered)],
        .environment_digest = environment,
        .authority = null,
    });
    try testing.expectEqualDeep(@as([]const plan.dispatch_identity.Hermetic.Read, &.{
        .{ .path = "src/new.txt", .digest = "pinned-new" },
        .{ .path = "src/old.txt", .digest = "pinned-old" },
    }), new_reads);
    try checkEvents(allocator, events, true, prepared);

    var stale = identity;
    stale.owner.nonce = "stale";
    try testing.expectError(error.FenceLost, adapter.list(arena, stale));
    try testing.expectError(error.FenceLost, adapter.commit(allocator, io, stale, base, intent, prepared, null));
    try verifyCoordinator(run_store, events);
}

fn verifyCoordinator(run_store: runs.Store, events: evolution.Journal) !void {
    const id = "plan-merge-scheduler";
    const allocator = run_store.writer.allocator;
    const io = run_store.writer.io;
    try claim(run_store, id);
    var base = try fixturePlan(allocator, "coordinator-merges");
    defer base.deinit();

    const Executor = struct {
        host: *Fixture,
        stopped: std.atomic.Value(usize) = .init(0),
        merged: std.atomic.Value(usize) = .init(0),

        fn run(context: ?*anyopaque, _: Allocator, _: Io, invocation: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const node = invocation.node;
            if (std.mem.eql(u8, node.id, "peer")) return .{ .clean = .{ .integer = 7 } };
            const reads = invocation.dispatch.boundary.read_set;
            if (std.mem.eql(u8, node.id, "stop")) {
                if (self.host.replaying or reads.len != 1 or !std.mem.eql(u8, reads[0].digest, "pinned-old")) return error.DispatchFailed;
                _ = self.stopped.fetchAdd(1, .monotonic);
                return .conflicted;
            }
            if (node.kind != .merge or node.depends_on.len != 1 or !std.mem.eql(u8, node.depends_on[0], "peer") or
                reads.len != 2 or !std.mem.eql(u8, reads[0].digest, "pinned-new") or !std.mem.eql(u8, reads[1].digest, "pinned-old")) return error.DispatchFailed;
            _ = self.merged.fetchAdd(1, .monotonic);
            return if (self.host.replaying) .{ .clean = .{ .integer = 9 } } else .{ .built = .{ .integer = 9 } };
        }

        fn record(context: ?*anyopaque, _: Allocator, _: Io, _: scheduler.RunIdentity, event: scheduler.Event) scheduler.Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (event == .settled and std.mem.eql(u8, event.settled.node_id, "stop")) self.host.growing = true;
        }
    };

    var host: Fixture = .{};
    var executor: Executor = .{ .host = &host };
    var adapter: evolution.Adapter = .{
        .writer = run_store.writer,
        .digest = .standard,
        .host = .{ .context = &host, .expand = Fixture.expand, .is_file = Fixture.isFile, .fingerprint = Fixture.fingerprint },
        .clock = run_store.clock,
        .journal = events,
    };
    defer adapter.deinit();
    const options: scheduler.Options = .{ .run_id = id, .source_id = "scheduler-fixture", .owner = actor, .steps = 1 };
    const services: scheduler.Services = .{
        .digest = .standard,
        .boundary = .{ .measure = adapter.measurements(), .environment = .{ .declared = true } },
        .executor = .{ .context = &executor, .run = Executor.run },
        .recorder = .{ .context = &executor, .record = Executor.record },
        .evolution = scheduler_evolution.service(&adapter),
    };

    var dispatch_report = try scheduler.run(allocator, io, base, options, services);
    defer dispatch_report.deinit();
    try testing.expectEqualDeep(@as([]const []const u8, &.{"stop+merge"}), dispatch_report.appended);
    const merge_index = plan.generationStart(dispatch_report.compiled);
    try testing.expectEqual(.built, dispatch_report.settlements[merge_index].outcome);
    try testing.expectEqual(@as(i64, 9), dispatch_report.values[merge_index].?.integer);
    try testing.expectEqual(@as(usize, 1), host.base_samples);
    try testing.expectEqual(@as(usize, 1), host.delta_samples);

    adapter.deinit();
    host.replaying = true;
    var restarted = try scheduler.run(allocator, io, base, options, services);
    defer restarted.deinit();
    try testing.expectEqualDeep(dispatch_report.compiled.digest, restarted.compiled.digest);
    try testing.expectEqual(@as(usize, 0), restarted.appended.len);
    try testing.expectEqual(.clean, restarted.settlements[merge_index].outcome);
    try testing.expectEqual(@as(usize, 1), executor.stopped.load(.monotonic));
    try testing.expectEqual(@as(usize, 2), executor.merged.load(.monotonic));
    var page = try events.store.entries(allocator, .{ .run_id = id, .limit = 8 }, null);
    defer page.deinit();
    try testing.expectEqual(@as(usize, 2), page.entries.len);
    try testing.expectEqualStrings("scheduler-fixture/plan/coordinator-merges/1", page.entries[1].source_id);
}

fn fixturePlan(allocator: Allocator, id: []const u8) !plan.Plan {
    return plan.compile(allocator, .standard, .{
        .plan_id = id,
        .flow = "MergeFixture",
        .nodes = &.{
            .{ .id = "peer", .material = .{ .body = .null }, .effects = .{ .writes = &.{.{ .path = "out.txt" }} }, .priority = 10 },
            .{
                .id = "stop",
                .material = .{ .body = .null },
                .effects = .{
                    .reads = &.{.{ .glob = .{ .include = &.{"src/**"} } }},
                    .writes = &.{.{ .path = "out.txt" }},
                },
                .conflict_strategy = .lane,
                .runtime_strategy = .@"stop-merge",
            },
        },
    });
}

fn claim(store: runs.Store, id: []const u8) !void {
    try testing.expectEqual(.created, try store.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"MergeFixture\",\"payload\":null}" }));
    var row = try store.get(store.writer.allocator, id);
    defer row.deinit();
    const claimed = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = row.row.snapshot, .claimant = actor, .now_ms = 70 } } });
    try testing.expect(claimed.claim_and_own == .activated);
}

const Fixture = struct {
    growing: bool = false,
    replaying: bool = false,
    base_samples: usize = 0,
    delta_samples: usize = 0,

    fn expand(context: ?*anyopaque, _: Allocator, _: Io, scope: observations.Scope, request: observations.Host.Expansion) dispatch.SchedulerError![]const []const u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        const node = scope.node orelse return error.InvalidBoundary;
        if (fixture.replaying or request != .glob or (node.generation == 0) == fixture.growing) return error.InvalidBoundary;
        return if (fixture.growing) &.{ "src/old.txt", "src/new.txt" } else &.{"src/old.txt"};
    }

    fn isFile(_: ?*anyopaque, _: Io, _: observations.Scope, _: []const u8) dispatch.SchedulerError!bool {
        return error.InvalidBoundary;
    }

    fn fingerprint(context: ?*anyopaque, _: Allocator, _: Io, scope: observations.Scope, paths: []const []const u8) dispatch.SchedulerError![]const inputs.Pin {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (fixture.replaying or scope.node != null or paths.len != 1) return error.InvalidBoundary;
        if (fixture.growing) {
            if (!std.mem.eql(u8, paths[0], "src/new.txt")) return error.InvalidBoundary;
            fixture.delta_samples += 1;
            return &.{.{ .path = "src/new.txt", .digest = "pinned-new" }};
        }
        if (!std.mem.eql(u8, paths[0], "src/old.txt")) return error.InvalidBoundary;
        fixture.base_samples += 1;
        return &.{.{ .path = "src/old.txt", .digest = "pinned-old" }};
    }
};

fn checkEvents(allocator: Allocator, events: evolution.Journal, appended: bool, prepared: graph.Prepared) !void {
    var page = try events.store.entries(allocator, .{ .run_id = run_id, .limit = 8 }, null);
    defer page.deinit();
    try testing.expectEqual(@as(usize, if (appended) 2 else 1), page.entries.len);
    try testing.expectEqualStrings("flows.engine.plan-recorded", page.entries[0].event_type);
    try testing.expectEqualStrings("scheduler-fixture/plan/dynamic-merges", page.entries[0].source_id);
    if (!appended) return;
    const event = page.entries[1];
    try testing.expectEqualStrings("flows.engine.subgraph-appended", event.event_type);
    try testing.expectEqualStrings("scheduler-fixture/plan/dynamic-merges/1", event.source_id);
    const meta = try std.json.parseFromSlice(std.json.Value, allocator, event.meta_json, .{});
    defer meta.deinit();
    try testing.expectEqualStrings("smithers-journal-lineage/v1:[\"plan-merge-commit\"]", meta.value.object.get("lineageId").?.string);
    const body = try std.json.parseFromSlice(std.json.Value, allocator, event.payload_json, .{});
    defer body.deinit();
    try testing.expectEqual(@as(i64, 1), body.value.object.get("generation").?.integer);
    try testing.expectEqualStrings(prepared.completion.planDigest, body.value.object.get("digest").?.string);
    try testing.expectEqualStrings(prepared.completion.mergeId, body.value.object.get("nodeIds").?.array.items[0].string);
    const summary = body.value.object.get("graph").?.object.get("nodes").?.array.items[0].object;
    try testing.expectEqualStrings("merge", summary.get("kind").?.string);
    try testing.expectEqualStrings(prepared.completion.mergeId, summary.get("id").?.string);
}

fn installRefusal(writer: *db.DurableWriter) !void {
    switch (writer.client.dialect) {
        .sqlite => try execute(writer, "CREATE TRIGGER fixture_merge_refusal BEFORE INSERT ON flows_plan_merge_completions BEGIN SELECT RAISE(ABORT,'fixture receipt refusal'); END"),
        .postgres => {
            try execute(writer, "CREATE FUNCTION fixture_merge_refusal() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture receipt refusal'; END $$");
            try execute(writer, "CREATE TRIGGER fixture_merge_refusal BEFORE INSERT ON flows_plan_merge_completions FOR EACH ROW EXECUTE FUNCTION fixture_merge_refusal()");
        },
    }
}

fn removeRefusal(writer: *db.DurableWriter) !void {
    switch (writer.client.dialect) {
        .sqlite => try execute(writer, "DROP TRIGGER fixture_merge_refusal"),
        .postgres => {
            try execute(writer, "DROP TRIGGER fixture_merge_refusal ON flows_plan_merge_completions");
            try execute(writer, "DROP FUNCTION fixture_merge_refusal()");
        },
    }
}

fn execute(writer: *db.DurableWriter, sql: []const u8) !void {
    _ = try writer.client.execute(writer.allocator, writer.io, sql, &.{}, null);
}

fn settled(_: ?*const anyopaque, _: []const u8) graph.PeerState {
    return .settled_with_result;
}

fn now(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 70;
}

fn journalTime(_: ?*anyopaque, _: Io) journal_model.JournalError!journal_model.TimestampMs {
    return 70;
}

fn lease(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}
