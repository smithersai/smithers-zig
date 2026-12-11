const std = @import("std");
const flows = @import("../flows.zig");
const sqlite = @import("../database_sqlite.zig");
const migrations = @import("../migrations.zig");
const rt = flows.Runtime;
const db = flows.Database;
const engine = flows.Engine;
const plan = flows.Plan;
const flow = flows.Flow;
const defs = flows.FlowRuntime;

const owner: flows.RunStore.OwnerId = .{ .host_id = "fixture", .pid = 8, .nonce = "process" };
const phases = [_]rt.Phase{ .migrations, .stores, .engine, .registry, .registration, .recovered };

test "flow namespaces name implemented native exports" {
    inline for (flows.namespaces, 0..) |name, i| {
        try std.testing.expect(@hasDecl(flows, name));
        if (i > 0) try std.testing.expect(std.mem.lessThan(u8, flows.namespaces[i - 1], name));
    }
}

test "flow runtime validation names the rejected host option" {
    var diagnostic: rt.Diagnostic = .{};
    var invalid: rt.Options = .{ .owner = owner };
    invalid.owner.host_id = "";
    try std.testing.expectError(error.InvalidRuntimeConfiguration, rt.validate(invalid, &diagnostic));
    try std.testing.expectEqualStrings("owner.hostId", diagnostic.field.?);
    invalid.owner = owner;
    invalid.sweep = .{ .host = .{ .execution_id = "run", .flow = "" } };
    try std.testing.expectError(error.InvalidRuntimeConfiguration, rt.validate(invalid, &diagnostic));
    try std.testing.expectEqualStrings("sweep.flow", diagnostic.field.?);
    try rt.validate(.{ .owner = owner }, &diagnostic);
    try std.testing.expect(diagnostic.field == null);
}

const Fixture = struct {
    events: [6]rt.Phase = undefined,
    observed: usize = 0,
    recoveries: usize = 0,
    calls: usize = 0,
    changed: bool = false,
    duplicate: bool = false,
    replay: bool = false,
    stores: ?*rt.Storage = null,
    clock_ms: i64 = 100,

    fn databaseEvent(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

    fn schema(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        _ = try tx.execute("CREATE TABLE runtime_fixture (ready INTEGER NOT NULL)", &.{}, null);
        _ = try tx.execute("INSERT INTO runtime_fixture VALUES (1)", &.{}, null);
    }

    fn readMarker(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const ready: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.InvalidStatement;
        ready.* = true;
    }

    fn storageOptions(fixture: *Fixture, writer: *db.DurableWriter) rt.StorageOptions {
        return .{
            .writer = writer,
            .digest = .standard,
            .run_clock = .{ .context = fixture, .now_ms = time },
            .cache_clock = .{ .context = fixture, .now_fn = cacheTime },
            .redactor = .structural,
            .journal_poll_interval_ms = 10,
        };
    }

    fn services(fixture: *Fixture, random: std.Random) rt.Services {
        return .{
            .actions = .{ .context = fixture, .run = action },
            .execution_ids = .derived,
            .random = random,
            .transitions = .{ .context = null, .transition = transition },
            .phases = .{ .context = fixture, .completed = phase },
            .registry = .{ .load = .{ .context = fixture, .definitions = load } },
            .recovery = .{ .context = fixture, .run = recover },
        };
    }

    fn time(context: ?*anyopaque, _: std.Io) i64 {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return 0));
        return fixture.clock_ms;
    }

    fn cacheTime(context: ?*const anyopaque, _: std.Io) i64 {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return 0));
        return fixture.clock_ms;
    }

    fn phase(context: ?*anyopaque, event: rt.PhaseEvent) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return));
        if (fixture.observed >= fixture.events.len) return;
        fixture.events[fixture.observed] = event.phase;
        fixture.observed += 1;
    }

    fn transition(_: ?*anyopaque, _: []const u8, _: u64, _: engine.Status, _: usize) void {}

    fn load(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, stores: *rt.Storage) rt.Error![]const defs.Definition {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.RegistrationFailed));
        fixture.stores = stores;
        var ready = false;
        try stores.writer.query("SELECT ready FROM runtime_fixture", &.{}, .{ .context = &ready, .row = readMarker });
        if (!ready or fixture.observed != 3) return error.RegistrationFailed;
        const definition: defs.Definition = .{ .flow = .{
            .tag = "fixture-flow",
            .context = fixture,
            .encode_payload = encode,
            .body = compile,
        } };
        if (fixture.duplicate) return arena.dupe(defs.Definition, &.{ definition, definition });
        return arena.dupe(defs.Definition, &.{definition});
    }

    fn recover(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, runtime: *const rt.Runtime, sweep: rt.Sweep) rt.Error!usize {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.RecoveryFailed));
        if (fixture.observed != 5 or runtime.registered.find("fixture-flow") == null or runtime.registered.definitions.len != 1) return error.RecoveryFailed;
        fixture.recoveries += 1;
        if (!fixture.replay) return if (sweep == .process) 1 else error.RecoveryFailed;
        if (sweep != .host or !std.mem.eql(u8, sweep.host.execution_id, "fixture-execution")) return error.RecoveryFailed;
        var persisted = try runtime.poll(sweep.host.execution_id);
        defer persisted.deinit();
        if (persisted.state.status != .suspended) return error.RecoveryFailed;
        return 1;
    }

    fn encode(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, payload: std.json.Value) flow.FlowError!std.json.Value {
        if (payload != .integer) return error.InvalidPayload;
        return payload;
    }

    fn compile(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, digest: flows.Crypto.Digest, payload: std.json.Value) flow.FlowError!plan.Plan {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidFlow));
        return plan.compile(allocator, digest, .{
            .flow = "fixture-flow",
            .plan_id = "fixture-plan",
            .nodes = &.{
                .{ .id = "prepare", .material = .{ .body = payload, .capabilities = &.{"fs:read:fixture/**"} } },
                .{ .id = "approve", .material = .{ .body = .{ .bool = fixture.changed } } },
            },
        });
    }

    fn action(context: ?*anyopaque, allocator: std.mem.Allocator, _: std.Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        fixture.calls += 1;
        if (std.mem.eql(u8, request.step.id, "approve")) {
            return if (request.resume_value) |value| .{ .success = value } else .{ .park = .{ .reason = "approved input", .token = "approval-token" } };
        }
        const stores = fixture.stores orelse return error.ActionDispatchFailed;
        _ = stores.journalService().emitDurable(allocator, .{
            .run_id = request.execution_id,
            .source_id = "fixture-source",
            .source_seq = 0,
            .event_type = "FixturePrepared",
            .payload = request.payload,
        }, owner) catch return error.ActionDispatchFailed;
        return .{ .success = request.payload };
    }
};

const sets = [_]migrations.MigrationSet{.{ .namespace = "runtime_fixture", .id_offset = 7000, .migrations = &.{.{
    .key = "0001_schema",
    .body = .{ .context = null, .run = Fixture.schema },
}} }};

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var left = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer left.close() catch |err| std.log.err("closing flow runtime fixture: {t}", .{err});
    var right = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer right.close() catch |err| std.log.err("closing isolated flow fixture: {t}", .{err});
    const observer: db.WriteObserver = .{ .context = null, .event = Fixture.databaseEvent };
    var a: db.DurableWriter = .{ .client = left.service(), .io = io, .allocator = allocator, .observer = observer };
    var b: db.DurableWriter = .{ .client = right.service(), .io = io, .allocator = allocator, .observer = observer };
    var random = std.Random.DefaultPrng.init(8);
    var fresh: Fixture = .{};
    {
        const runtime = try rt.make(.{ .owner = owner }, fresh.storageOptions(&a), &sets, fresh.services(random.random()), null);
        defer runtime.deinit() catch |err| std.log.err("closing flow runtime: {t}", .{err});
        try std.testing.expectEqualSlices(rt.Phase, &phases, &fresh.events);
        try std.testing.expectEqual(@as(usize, 1), fresh.recoveries);
        try std.testing.expect(runtime.stores.writer == &a);
        try std.testing.expect(runtime.stores.attempt_store.writer == &a);
        try std.testing.expectError(error.FlowNotRegistered, runtime.start("other", .null, null));
        try std.testing.expectError(error.InvalidPayload, runtime.start("fixture-flow", .null, null));
        var started = try runtime.start("fixture-flow", .{ .integer = 4 }, "fixture-execution");
        defer started.deinit(allocator);
        try std.testing.expectEqual(engine.Status.pending, started.status);
        try std.testing.expectEqual(engine.Status.pending, try runtime.advance(started.execution_id, null));
        try std.testing.expectEqual(engine.Status.suspended, try runtime.advance(started.execution_id, null));
        var journal = try runtime.stores.journalService().entries(allocator, .{ .run_id = started.execution_id, .limit = 20 });
        defer journal.deinit();
        try std.testing.expectEqual(@as(usize, 1), journal.entries.len);
        try std.testing.expectEqualStrings("FixturePrepared", journal.entries[0].event_type);
        try std.testing.expectEqual(@as(usize, 2), fresh.calls);
    }

    var replay: Fixture = .{ .replay = true };
    const host: rt.Options = .{ .owner = owner, .sweep = .{ .host = .{ .execution_id = "fixture-execution", .flow = "fixture-flow" } } };
    const reopened = try rt.make(host, replay.storageOptions(&a), &sets, replay.services(random.random()), null);
    defer reopened.deinit() catch |err| std.log.err("closing reopened flow runtime: {t}", .{err});
    try std.testing.expectEqual(@as(usize, 1), replay.recoveries);
    try std.testing.expectEqual(@as(usize, 0), replay.calls);
    try std.testing.expectError(error.StaleWait, reopened.wake("fixture-execution", "wrong", .null, null));
    replay.changed = true;
    try std.testing.expectError(error.ExecutionIdentityConflict, reopened.wake("fixture-execution", "approval-token", .{ .integer = 9 }, null));
    try std.testing.expectError(error.ExecutionIdentityConflict, reopened.advance("fixture-execution", null));
    replay.changed = false;
    try reopened.wake("fixture-execution", "approval-token", .{ .integer = 9 }, null);
    try std.testing.expectEqual(engine.Status.completed, try reopened.advance("fixture-execution", null));
    try std.testing.expectEqual(engine.Status.completed, try reopened.advance("fixture-execution", null));
    var settled = try reopened.poll("fixture-execution");
    defer settled.deinit();
    try std.testing.expectEqual(@as(i64, 9), settled.state.result.?.integer);
    try std.testing.expectEqual(@as(usize, 1), replay.calls);

    var isolated: Fixture = .{};
    const other = try rt.make(.{ .owner = owner }, isolated.storageOptions(&b), &sets, isolated.services(random.random()), null);
    defer other.deinit() catch |err| std.log.err("closing isolated flow runtime: {t}", .{err});
    try std.testing.expectError(error.FlowExecutionNotFound, other.poll("fixture-execution"));
    try std.testing.expect(other.stores.writer == &b);
    var deny = try flows.Capability.CapabilitySet.fromPatterns(allocator, &.{});
    defer deny.deinit();
    var wider = try flows.Capability.CapabilitySet.fromGroups(allocator, &.{});
    defer wider.deinit();
    var guarded = try other.startScoped("fixture-flow", .{ .integer = 4 }, "guarded-fixture", &deny);
    defer guarded.deinit(allocator);
    try std.testing.expectError(error.CapabilityOutsideGrant, other.advanceScoped(guarded.execution_id, &wider, null));
    try std.testing.expectError(error.CapabilityOutsideGrant, other.advance(guarded.execution_id, null));
    try std.testing.expectEqual(@as(usize, 0), isolated.calls);
    var derived = try other.start("fixture-flow", .{ .integer = 4 }, null);
    defer derived.deinit(allocator);
    var duplicate_start = try other.start("fixture-flow", .{ .integer = 4 }, null);
    defer duplicate_start.deinit(allocator);
    try std.testing.expectEqualStrings(derived.execution_id, duplicate_start.execution_id);
    try std.testing.expectEqual(engine.Status.cancelled, try other.cancel(derived.execution_id, null));
    {
        var follower = try other.stores.journalService().stream(.{ .run_id = derived.execution_id }, null);
        defer follower.deinit();
        try std.testing.expectError(error.ReaderBehind, other.deinit());
    }

    var duplicate: Fixture = .{ .duplicate = true };
    try std.testing.expectError(error.DuplicateFlow, rt.make(.{ .owner = owner }, duplicate.storageOptions(&b), &sets, duplicate.services(random.random()), null));
    try std.testing.expectEqual(@as(usize, 4), duplicate.observed);
    try std.testing.expectEqual(@as(usize, 0), duplicate.recoveries);

    var storage_only: Fixture = .{};
    var options = storage_only.storageOptions(&b);
    options.cache_backend = .indexed_sqlite;
    const stores = try rt.storage(options, &sets, storage_only.services(random.random()).phases, null);
    defer stores.deinit() catch |err| std.log.err("closing standalone flow storage: {t}", .{err});
    try std.testing.expectEqualSlices(rt.Phase, &.{ .migrations, .stores }, storage_only.events[0..storage_only.observed]);
    try std.testing.expect(stores.writer == &b);
    const indexed = stores.cacheService();
    const entry: flows.StepCache.CacheEntry = .{
        .key_digest = "fixture-indexed-cache",
        .result = .{ .integer = 9 },
        .meta = .null,
        .created_at_ms = 100,
        .recorded_by = .{ .run_id = "fixture-run", .event_seq = 1 },
    };
    try std.testing.expectEqual(.inserted, try indexed.put(allocator, io, entry));
    var replayed = (try indexed.get(allocator, io, entry.key_digest, .{ .recorded_by = entry.recorded_by })).?;
    defer replayed.deinit();
    try std.testing.expectEqual(@as(i64, 9), replayed.value.result.integer);
    try std.testing.expect(try stores.cache_adapter.service().get(allocator, io, entry.key_digest, .{}) == null);
}
