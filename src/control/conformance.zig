//! Conformance fixture against the selected system SQLite library.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const storage = @import("../engine_store_sql.zig");
const run_store = @import("../run_store.zig");
const read = @import("read.zig");
const protocol = @import("protocol.zig");
const plan = @import("../plan.zig");
const plan_store = @import("../plan_store.zig");
const watch = @import("watch.zig");
const journal = @import("../journal.zig");
const triggers = @import("../triggers.zig");
const trigger_list = @import("trigger_list.zig");
const execution_list = @import("execution_list.zig");
const plan_list = @import("plan_list.zig");
const approval = @import("plan_approval.zig");
const migrations = @import("../migrations.zig");
const control_schema = @import("schema_sql.zig");

pub const sqliteCancelConformance = @import("cancel_conformance.zig").sqliteConformance;
pub const sqliteExecutionConformance = @import("execution_sql_conformance.zig").sqliteConformance;
const SqlCatalog = @import("sql_catalog.zig").SqlCatalog;

/// Rejected candidates must not cost one catalog scan each, and a page that
/// fills inside a wide batch must resume directly after its last match.
fn sparsePages(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Fixture = struct {
        catalog: read.Catalog,
        scans: usize = 0,

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 100;
        }
        fn event(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}
        fn scan(context: *const anyopaque, arena: std.mem.Allocator, host: std.Io, query: read.Query) read.CatalogError!read.Page {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context)));
            fixture.scans += 1;
            return fixture.catalog.scan(fixture.catalog.context, arena, host, query);
        }
    };
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Sparse page fixture close failed: {s}", .{@errorName(err)});
    var writer: database.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Fixture.event },
    };
    const backing: storage.SqlStore = .{ .writer = &writer };
    try backing.initialize();
    const store: run_store.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = backing.service(),
        .digest = .standard,
        .clock = .{ .context = null, .now_ms = Fixture.now },
    };
    const matching = [_][]const u8{ "run-20", "run-21", "run-39" };
    for (0..40) |index| {
        var id: [6]u8 = undefined;
        const name = try std.fmt.bufPrint(&id, "run-{d:0>2}", .{index});
        const wanted = index == 20 or index == 21 or index == 39;
        try store.create(name, if (wanted) "{\"flowName\":\"wanted\"}" else "{\"flowName\":\"other\"}");
    }
    const catalog: SqlCatalog = .{ .writer = &writer, .digest = .standard };
    var fixture: Fixture = .{ .catalog = catalog.service() };
    const service: read.ReadService = .{
        .store = store,
        .catalog = .{ .context = &fixture, .find = fixture.catalog.find, .scan = Fixture.scan },
    };
    const reader: protocol.Access = .{ .principal = .{ .actor = .{ .id = "operator", .kind = "user" }, .stamped_at = 250 }, .sees_all_runs = true };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    for ([_]protocol.Order{ .oldest, .newest }) |order| {
        for ([_]usize{ 1, 2, 3, 4 }) |limit| {
            var request: protocol.List = .{ .order = order, .limit = limit, .filters = .{ .flowId = "wanted" } };
            var seen: usize = 0;
            while (true) {
                fixture.scans = 0;
                const page = (try service.list(scratch, io, reader, request)).ok;
                try std.testing.expect(fixture.scans <= 2);
                for (page.items) |item| {
                    try std.testing.expect(seen < matching.len);
                    const index = if (order == .oldest) seen else matching.len - 1 - seen;
                    try std.testing.expectEqualStrings(matching[index], item.runId);
                    seen += 1;
                }
                request.cursor = page.nextCursor orelse break;
                try std.testing.expectEqual(limit, page.items.len);
            }
            try std.testing.expectEqual(matching.len, seen);
        }
    }
}

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Fixture = struct {
        stamp: i64 = 100,
        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return fixture.stamp;
        }
        fn event(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}
    };
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Control fixture close failed: {s}", .{@errorName(err)});
    var writer: database.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Fixture.event },
    };
    const backing: storage.SqlStore = .{ .writer = &writer };
    try backing.initialize();
    _ = try backing.service().commit(allocator, io, "body-unrelated", null, "not a run or JSON");
    var clock: Fixture = .{};
    const store: run_store.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = backing.service(),
        .digest = .standard,
        .clock = .{ .context = &clock, .now_ms = Fixture.now },
    };
    try store.create("run-a", "{\"flowName\":\"discover\"}");
    try store.create("run-b", "{\"flowName\":\"discover\"}");
    clock.stamp = 200;
    try store.create("run-c", "{\"flowName\":\"different\"}");
    const owner: run_store.OwnerId = .{ .host_id = "fixture", .pid = 1, .nonce = "owner-fixture" };
    try std.testing.expectEqual(.activated, try store.claimAndOwn("run-a", .{}, owner, 200, null));
    try std.testing.expectEqual(.transitioned, try store.transitionOwned("run-a", owner, .completed, null, .cancel_absent));
    const catalog: SqlCatalog = .{ .writer = &writer, .digest = .standard };
    const service: read.ReadService = .{ .store = store, .catalog = catalog.service() };
    const reader: protocol.Access = .{ .principal = .{ .actor = .{ .id = "operator", .kind = "user" }, .stamped_at = 250 }, .sees_all_runs = true };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var request: protocol.List = .{ .order = .newest, .limit = 1 };

    const first = (try service.list(scratch, io, reader, request)).ok;
    try std.testing.expectEqualStrings("run-c", first.items[0].runId);
    request.cursor = first.nextCursor;
    const second = (try service.list(scratch, io, reader, request)).ok;
    try std.testing.expectEqualStrings("run-b", second.items[0].runId);
    request.cursor = second.nextCursor;
    const third = (try service.list(scratch, io, reader, request)).ok;
    try std.testing.expectEqualStrings("run-a", third.items[0].runId);
    try std.testing.expectEqual(.completed, third.items[0].status);
    try std.testing.expectEqual(@as(u64, 200), third.items[0].updatedAt);
    try std.testing.expect(third.nextCursor == null);

    const filtered = (try service.list(scratch, io, reader, .{ .order = .newest, .limit = 1, .filters = .{ .terminal = true, .since = 99.5, .until = 200 } })).ok;
    try std.testing.expectEqualStrings("run-a", filtered.items[0].runId);
    try std.testing.expect(filtered.nextCursor == null);
    try sparsePages(allocator, io, library_path);
    const exact = (try service.list(scratch, io, reader, .{ .filters = .{ .runId = "run-b" } })).ok;
    try std.testing.expectEqualStrings("run-b", exact.items[0].runId);

    var restricted = reader;
    restricted.sees_all_runs = false;
    const crossed = (try service.list(scratch, io, restricted, request)).fail;
    try std.testing.expectEqualStrings("cursor: belongs to different run filters", crossed.InvalidInput);
    const hidden = (try service.list(scratch, io, restricted, .{ .filters = .{ .runId = "run-b" } })).ok;
    try std.testing.expectEqual(@as(usize, 0), hidden.items.len);
    const scoped = (try service.list(scratch, io, restricted, .{})).ok;
    try std.testing.expectEqual(@as(usize, 0), scoped.items.len);

    const snapshots: plan_store.PlanStore = .{ .storage = backing.service(), .digest = .standard };
    const plans = catalog.plans();
    for ([_][]const u8{ "plan-a", "plan-b" }) |id| {
        var value = try plan.compile(allocator, .standard, .{ .plan_id = id, .flow = "fixture", .nodes = &.{} });
        defer value.deinit();
        try std.testing.expectEqual(.recorded, try snapshots.record(allocator, io, value, 200));
    }
    const first_plan = try plans.page(plans.context, scratch, io, .{ .after = null, .through = null, .limit = 1 });
    try std.testing.expectEqualStrings("plan-a", first_plan.ids[0]);
    try std.testing.expectEqualStrings("plan-b", first_plan.through.?);
    try std.testing.expect(first_plan.has_more);
    var later = try plan.compile(allocator, .standard, .{ .plan_id = "plan-c", .flow = "fixture", .nodes = &.{} });
    defer later.deinit();
    try std.testing.expectEqual(.recorded, try snapshots.record(allocator, io, later, 201));
    const second_plan = try plans.page(plans.context, scratch, io, .{ .after = first_plan.ids[0], .through = first_plan.through, .limit = 1 });
    try std.testing.expectEqualStrings("plan-b", second_plan.ids[0]);
    try std.testing.expectEqualStrings("plan-b", second_plan.through.?);
    try std.testing.expect(!second_plan.has_more);

    var events = journal.MemoryStore.init(allocator);
    defer events.deinit();
    const source: journal.Journal = .{ .io = io, .store = events.store(), .redactor = .structural, .digest = .standard };
    const watching: watch.Service = .{ .source = source, .catalog = catalog.service(), .plans = plans };
    const expected = [_][]const u8{ "plan:plan-b", "run-a", "run-c" };
    for (expected) |id| {
        _ = try source.emitDurableUnfenced(allocator, .{ .run_id = id, .source_id = "fixture", .event_type = "ready", .payload = .null });
    }
    var stream = (try watching.open(allocator, reader, .{ .follow = false })).stream;
    defer stream.deinit();
    for (expected) |id| try std.testing.expectEqualStrings(id, (try stream.next(.none)).event.runId);
    try std.testing.expectEqual(.done, try stream.next(.none));
    var private = (try watching.open(allocator, restricted, .{ .follow = false })).stream;
    defer private.deinit();
    try std.testing.expectEqual(.done, try private.next(.none));

    const user: run_store.LaunchActor = .{ .id = "operator", .kind = "user" };
    const peer: run_store.LaunchActor = .{ .id = "operator", .kind = "service" };
    const flow = "{\"flowName\":\"discovered\"}";
    try store.createLaunched("run-owned", flow, .{ .sequence = 42, .actor = user });
    try store.createLaunched("run-peer", flow, .{ .sequence = 43, .actor = peer });
    try store.createLaunched("run-unstamped", flow, .{ .sequence = 44 });
    try std.testing.expectError(error.InvalidRun, store.createLaunched("plan:foreign", flow, .{ .sequence = 44, .actor = user }));
    try std.testing.expectError(error.Constraint, store.createLaunched("run-owned", flow, .{ .sequence = 45, .actor = peer }));
    try std.testing.expectEqual(.activated, try store.claimAndOwn("run-owned", .{}, owner, 200, null));
    try std.testing.expectEqual(.transitioned, try store.transitionOwned("run-owned", owner, .completed, "{\"flowName\":\"replaced\"}", .cancel_absent));

    // The pre-attribution wire format may omit launch entirely. An executor
    // document naming a principal cannot make the row visible to that actor.
    const forged_key = try store.key("run-v0");
    _ = try backing.service().commit(allocator, io, &forged_key, null, "{\"runId\":\"run-v0\",\"createdAtMs\":100,\"stateJson\":\"{\\\"flowName\\\":\\\"old\\\",\\\"launchedBy\\\":{\\\"id\\\":\\\"operator\\\",\\\"kind\\\":\\\"user\\\"}}\"}");
    var legacy = try store.get("run-v0");
    defer legacy.deinit();
    try std.testing.expect(legacy.row().launch == null);

    const visible = (try service.list(scratch, io, restricted, .{ .limit = 1 })).ok;
    try std.testing.expectEqual(@as(usize, 1), visible.items.len);
    try std.testing.expectEqualStrings("run-owned", visible.items[0].runId);
    try std.testing.expectEqualStrings("replaced", visible.items[0].flowId);
    try std.testing.expectEqualStrings("user", visible.items[0].launchedBy.?.kind);
    try std.testing.expect(visible.nextCursor == null);
    for ([_][]const u8{ "run-peer", "run-v0", "run-unstamped" }) |id| {
        const absent = (try service.list(scratch, io, restricted, .{ .filters = .{ .runId = id } })).ok;
        try std.testing.expectEqual(@as(usize, 0), absent.items.len);
        const denied = (try watching.open(allocator, restricted, .{ .run_id = id, .follow = false })).fail;
        try std.testing.expect(denied == .RunNotFound);
        try std.testing.expectEqualStrings(id, denied.RunNotFound);
    }
    const both = (try service.list(scratch, io, reader, .{ .filters = .{ .principalId = user.id } })).ok;
    try std.testing.expectEqual(@as(usize, 2), both.items.len);
    try std.testing.expectEqualStrings("run-peer", both.items[1].runId);

    const unavailable = (try protocol.objectFrom(scratch, .{ .runId = "run-owned", .executionIds = [_][]const u8{"run-owned"} })).object;
    const no_engine = (try execution_list.list(scratch, io, restricted, service, null, unavailable)).page.object;
    try std.testing.expect(no_engine.get("source").? == .null);
    try std.testing.expect(no_engine.get("revision").? == .null);
    try std.testing.expectEqualStrings("unsupported", no_engine.get("items").?.array.items[0].object.get("reason").?.string);
    const foreign_root = (try protocol.objectFrom(scratch, .{ .runId = "run-peer", .executionIds = [_][]const u8{"run-peer"} })).object;
    const refused_root = (try execution_list.list(scratch, io, restricted, service, null, foreign_root)).fail;
    try std.testing.expect(refused_root == .RunNotFound);

    const orders = [_]?protocol.Order{ null, .oldest, .newest };
    const sorted = [orders.len][7][]const u8{
        .{ "run-owned", "run-peer", "run-unstamped", "run-a", "run-b", "run-v0", "run-c" },
        .{ "run-a", "run-b", "run-v0", "run-owned", "run-peer", "run-unstamped", "run-c" },
        .{ "run-c", "run-unstamped", "run-peer", "run-owned", "run-v0", "run-b", "run-a" },
    };
    for (orders, sorted) |order, ids| {
        var paged: protocol.List = .{ .order = order, .limit = 1 };
        for (ids) |id| {
            const next = (try service.list(scratch, io, reader, paged)).ok;
            try std.testing.expectEqualStrings(id, next.items[0].runId);
            paged.cursor = next.nextCursor;
        }
        try std.testing.expect(paged.cursor == null);
    }

    for ([_][]const u8{ "run-owned", "run-peer", "run-v0", "run-unstamped" }) |id| {
        _ = try source.emitDurableUnfenced(allocator, .{ .run_id = id, .source_id = "fixture", .event_type = "ready", .payload = .null });
    }
    var scoped_watch = (try watching.open(allocator, restricted, .{ .follow = false })).stream;
    defer scoped_watch.deinit();
    try std.testing.expectEqualStrings("run-owned", (try scoped_watch.next(.none)).event.runId);
    try std.testing.expectEqual(.done, try scoped_watch.next(.none));

    const schedules: triggers.SqlStore = .{ .writer = &writer, .clock = .{ .context = &clock, .now = Fixture.now } };
    try schedules.initialize();
    const names = [_][]const u8{ "owning-trigger", "foreign-trigger", "claimed-trigger" };
    for (names, 1..) |id, index| {
        const declaration = try protocol.objectFrom(scratch, .{
            .id = id,
            .flowId = "fixture",
            .input = .{ .probe = true },
            .cron = "* * * * *",
            .enabled = true,
        });
        const registration = (try schedules.register(scratch, declaration)).admitted;
        const occurrence: i64 = @as(i64, @intCast(index)) * 60_000;
        var claim = try schedules.claimFire(allocator, .{ .trigger_id = id, .occurrence = occurrence, .expected_revision = registration.revision });
        defer claim.deinit();
        if (index != 3) try schedules.recordResult(.{ .trigger_id = id, .result = .{
            .occurrence = occurrence,
            .outcome = .launched,
            .reservation_id = claim.claim.fire.reservation_id,
            .run_id = if (index == 1) "run-owned" else "run-peer",
        } });
    }
    try schedules.heartbeat("fixture", 198);
    const limit = (try protocol.objectFrom(scratch, .{ .limit = 1 })).object;
    const options = (try trigger_list.list(scratch, io, reader, schedules, catalog.service(), .triggers, limit)).page.object;
    try std.testing.expectEqualStrings("triggers", options.get("_tag").?.string);
    try std.testing.expectEqualStrings("1", options.get("nextCursor").?.string);
    const first_trigger = options.get("items").?.array.items[0].object;
    try std.testing.expectEqualStrings("claimed-trigger", first_trigger.get("triggerId").?.string);
    try std.testing.expect(first_trigger.get("activeRunId") == null);
    try std.testing.expectEqual(@as(i64, 198), first_trigger.get("schedulerLastTickMs").?.integer);
    const next_five = first_trigger.get("nextOccurrencesMs").?.array.items;
    try std.testing.expectEqual(@as(usize, 5), next_five.len);
    for (next_five, 1..) |next, index| try std.testing.expectEqual(@as(i64, @intCast(index * 60_000)), next.integer);
    const hidden_triggers = (try trigger_list.list(scratch, io, restricted, schedules, catalog.service(), .triggers, limit)).page.object;
    try std.testing.expectEqual(@as(usize, 0), hidden_triggers.get("items").?.array.items.len);
    const newest_fire = (try trigger_list.list(scratch, io, reader, schedules, catalog.service(), .fires, limit)).page.object;
    const reserved = newest_fire.get("items").?.array.items[0].object;
    try std.testing.expect(reserved.get("outcome").? == .null);
    try std.testing.expect(reserved.get("runId") == null);

    const Seed = struct {
        fn run(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute(
                "WITH RECURSIVE rows(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM rows WHERE n<128) " ++
                    "INSERT INTO flows_trigger_fires (trigger_id,occurrence_at_ms,outcome,run_id) " ++
                    "SELECT 'foreign-trigger',180000+n,'launched','run-peer' FROM rows",
                &.{},
                null,
            );
        }
    };
    try writer.write(.{ .context = null, .run = Seed.run });
    const admitted_fires = (try trigger_list.list(scratch, io, restricted, schedules, catalog.service(), .fires, limit)).page.object;
    const admitted_items = admitted_fires.get("items").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), admitted_items.len);
    try std.testing.expectEqualStrings("run-owned", admitted_items[0].object.get("runId").?.string);
    try std.testing.expect(admitted_fires.get("nextCursor") == null);

    var initial = control_schema.set;
    initial.migrations = initial.migrations[0..3];
    var installed = try migrations.run(allocator, &writer, &.{initial});
    defer installed.deinit();
    try std.testing.expectEqual(@as(usize, 3), installed.entries.len);
    try std.testing.expectEqual(@as(i32, 6001), installed.entries[0].id);
    const Legacy = struct {
        visible: bool = false,

        fn add(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("INSERT INTO control_runs (run_id,created_seq) VALUES ('legacy-archive',9)", &.{}, null);
            _ = try tx.execute("INSERT INTO control_tokens VALUES('Plan','','legacy','legacy','{}',1,NULL)", &.{}, null);
            _ = try tx.execute("INSERT INTO control_signal_commands(command_id,run_id,payload_json) VALUES('signal-legacy','legacy-archive','{\"name\":\"legacy\",\"payload\":null}')", &.{}, null);
        }

        fn observe(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
            const observed: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            if (observed.visible or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1)
                return error.Schema;
            observed.visible = true;
        }
    };
    try writer.write(.{ .context = null, .run = Legacy.add });
    var upgraded = try migrations.run(allocator, &writer, &.{control_schema.set});
    defer upgraded.deinit();
    try std.testing.expectEqual(@as(usize, 8), upgraded.entries.len);
    try std.testing.expectEqualStrings("control_launch_fence", upgraded.entries[7].name);
    var old_tables: Legacy = .{};
    try writer.query(
        "SELECT 1 FROM control_runs,control_tokens,control_signal_commands WHERE control_runs.run_id='legacy-archive' " ++
            "AND control_tokens.target_id='legacy' AND control_signal_commands.command_id='signal-legacy' " ++
            "AND principal_id IS NULL AND principal_kind IS NULL AND launch_pending=0 AND handing_nonce IS NULL " ++
            "AND resolved=1 AND decision_json IS NULL AND principal_json IS NULL AND rejection IS NULL " ++
            "AND NOT EXISTS(SELECT 1 FROM sqlite_master WHERE name='control_grants')",
        &.{},
        .{ .context = &old_tables, .row = Legacy.observe },
    );
    try std.testing.expect(old_tables.visible);
    var repeated_migrations = try migrations.run(allocator, &writer, &.{control_schema.set});
    defer repeated_migrations.deinit();
    try std.testing.expectEqual(@as(usize, 0), repeated_migrations.entries.len);

    const Archive = struct {
        fn seed(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const card =
                \\{"planId":"initial","flowId":"initial","digest":"digest-fixture","inputSummary":"Review input",
                \\ "envelope":{"capabilities":[],"flows":[],"budget":{"deadline":1500,"onExceeded":"park"}},
                \\ "deployClass":false,"nodes":[],"extra":"internal fixture",
                \\ "approval":{"target":{"_tag":"Plan","planId":"initial","digest":"digest-fixture",
                \\ "envelope":{"capabilities":[],"flows":[],"budget":{"deadline":1500,"onExceeded":"park"}}},
                \\ "scope":"once","idempotencyKey":"request-fixture"}}
            ;
            _ = try tx.execute(
                "INSERT INTO control_plans " ++
                    "SELECT 'z-first',json_set(?1,'$.planId','z-first','$.approval.target.planId','z-first','$.flowId','review'), '{\"input\":1}', 'pending'",
                &.{.{ .text = card }},
                null,
            );
            _ = try tx.execute(
                "WITH RECURSIVE rows(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM rows WHERE n<201) " ++
                    "INSERT INTO control_plans SELECT 'other-'||n,json_set(?1,'$.planId','other-'||n,'$.approval.target.planId','other-'||n,'$.flowId','skip'), 'null','pending' FROM rows",
                &.{.{ .text = card }},
                null,
            );
            _ = try tx.execute(
                "INSERT INTO control_plans " ++
                    "SELECT 'a-second',json_set(?1,'$.planId','a-second','$.approval.target.planId','a-second','$.flowId','review'), 'null', 'pending'",
                &.{.{ .text = card }},
                null,
            );
            _ = try tx.execute("INSERT INTO control_plans VALUES ('corrupt','{}','null','denied')", &.{}, null);
        }
    };
    try writer.write(.{ .context = null, .run = Archive.seed });
    const archive: plan_list.SqliteSource = .{ .writer = &writer };
    const by_flow = (try protocol.objectFrom(scratch, .{ .limit = 1, .filters = .{ .flowId = "review", .decision = "pending" } })).object;
    const first_card = (try plan_list.list(scratch, io, reader, archive.service(), by_flow)).page.object;
    const summary = first_card.get("items").?.array.items[0].object;
    const card = summary.get("card").?.object;
    try std.testing.expectEqualStrings("z-first", card.get("planId").?.string);
    try std.testing.expectEqualStrings("request-fixture", card.get("approval").?.object.get("idempotencyKey").?.string);
    try std.testing.expectEqual(@as(i64, 1), summary.get("input").?.object.get("input").?.integer);
    try std.testing.expect(card.get("extra") == null);
    const continuation = (try protocol.objectFrom(scratch, .{
        .limit = 1,
        .cursor = first_card.get("nextCursor").?.string,
        .filters = .{ .flowId = "review", .decision = "pending" },
    })).object;
    const last_card = (try plan_list.list(scratch, io, reader, archive.service(), continuation)).page.object;
    const last_summary = last_card.get("items").?.array.items[0].object;
    try std.testing.expectEqualStrings("a-second", last_summary.get("card").?.object.get("planId").?.string);
    try std.testing.expect(last_summary.get("input").? == .null);
    try std.testing.expect(last_card.get("nextCursor") == null);
    const denied = (try protocol.objectFrom(scratch, .{ .filters = .{ .decision = "denied" } })).object;
    try std.testing.expect((try plan_list.list(scratch, io, reader, archive.service(), denied)).fail == .PersistenceError);
    const secret_plan = (try plan_list.list(scratch, io, restricted, archive.service(), denied)).page.object;
    try std.testing.expectEqual(@as(usize, 0), secret_plan.get("items").?.array.items.len);

    const Decisions = struct {
        fn seed(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            for ([_][]const u8{
                "INSERT INTO control_tokens SELECT 'Plan','',plan_id,plan_id,json_extract(card_json,'$.approval.target'),0,NULL,NULL " ++
                    "FROM control_plans WHERE plan_id IN ('z-first','a-second')",
                "CREATE TRIGGER fail_approval BEFORE INSERT ON flows_journal_events WHEN NEW.event_type='control.approval.approved' " ++
                    "BEGIN SELECT RAISE(ABORT,'fixture'); END",
            }) |statement| _ = try tx.execute(statement, &.{}, null);
        }

        fn repair(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            _ = try tx.execute("DROP TRIGGER fail_approval", &.{}, null);
        }
    };
    var consensus: journal.NativeConsensus = .{ .digest = .standard };
    var decision_history: journal.SqliteStore = .{ .writer = &writer, .consensus = consensus.service() };
    try decision_history.initialize();
    defer decision_history.deinit() catch |err| std.log.err("decision fixture history close failed: {t}", .{err});
    try writer.write(.{ .context = null, .run = Decisions.seed });
    const decisions: approval.SqliteService = .{
        .history = &decision_history,
        .policy = .local,
        .digest = .standard,
        .clock = store.clock,
        .redactor = .structural,
    };
    const port = decisions.service();
    const local: protocol.Principal = .{ .actor = .{ .id = "local", .kind = "operator" }, .stamped_at = 0 };
    const submitted = card.get("approval").?;
    const remote = try approval.Input.decode(scratch, submitted, reader.principal, .approved);
    try std.testing.expect((try port.decide(port.context, scratch, io, remote)).fail == .Unauthorized);
    const trusted = try approval.Input.decode(scratch, submitted, local, .approved);
    try std.testing.expect((try port.decide(port.context, scratch, io, trusted)).fail == .PersistenceError);
    const after_rollback = (try plan_list.list(scratch, io, reader, archive.service(), by_flow)).page.object.get("items").?.array.items[0].object;
    try std.testing.expectEqualStrings("z-first", after_rollback.get("card").?.object.get("planId").?.string);
    try writer.write(.{ .context = null, .run = Decisions.repair });

    const accepted = (try port.decide(port.context, scratch, io, trusted)).receipt.object;
    try std.testing.expectEqualStrings("Accepted", accepted.get("_tag").?.string);
    const MatchingReceipt = struct {
        found: bool = false,
        fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
            const receipt: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            if (receipt.found or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1)
                return error.Schema;
            receipt.found = true;
        }
    };
    var matching: MatchingReceipt = .{};
    try writer.query("SELECT 1 FROM control_mutations WHERE mutation_key=?1 AND fingerprint=?2", &.{
        .{ .text = "approved:actor:0829c72cd461579d030ed810aa336096662df97ca838cbc236e14f19b90445dd:request-fixture" },
        .{ .text = "control-mutation:v2:e45c18e0ff2c096c741cafb2aa55ed8c8f88fdb20fc7b9574884a89df2419e81" },
    }, .{ .context = &matching, .row = MatchingReceipt.read });
    try std.testing.expect(matching.found);
    const repeated = (try port.decide(port.context, scratch, io, trusted)).receipt.object;
    try std.testing.expectEqualStrings("AlreadyApplied", repeated.get("_tag").?.string);
    try std.testing.expectEqualStrings("request-fixture", repeated.get("receiptId").?.string);
    const other = try protocol.objectFrom(scratch, .{ .target = trusted.target, .scope = "run", .idempotencyKey = trusted.key });
    const conflicting = try approval.Input.decode(scratch, other, local, .approved);
    try std.testing.expectEqualStrings("Conflict", (try port.decide(port.context, scratch, io, conflicting)).receipt.object.get("_tag").?.string);
    const renewed = try protocol.objectFrom(scratch, .{ .target = trusted.target, .scope = "once", .idempotencyKey = "another-fixture" });
    const renewed_input = try approval.Input.decode(scratch, renewed, local, .approved);
    try std.testing.expect((try port.decide(port.context, scratch, io, renewed_input)).fail == .AlreadyResolved);

    const denial = last_summary.get("card").?.object.get("approval").?;
    const denied_input = try approval.Input.decode(scratch, denial, local, .denied);
    try std.testing.expectEqualStrings("Accepted", (try port.decide(port.context, scratch, io, denied_input)).receipt.object.get("_tag").?.string);
    const log: journal.Journal = .{ .io = io, .store = decision_history.service(), .digest = .standard, .redactor = .structural };
    for ([_][]const u8{ "plan:z-first", "plan:a-second", "audit:approval" }, [_][]const u8{
        "control.approval.approved",
        "control.approval.denied",
        "control.approval.refused",
    }) |partition, event| {
        var page = try log.entries(allocator, .{ .run_id = partition, .limit = 10 });
        defer page.deinit();
        try std.testing.expectEqual(@as(usize, 1), page.entries.len);
        try std.testing.expectEqualStrings(event, page.entries[0].event_type);
    }
    const ordering = archive.watchInventory();
    const first_archived = try ordering.page(ordering.context, scratch, io, .{ .after = null, .through = null, .limit = 1 });
    try std.testing.expectEqualStrings("z-first", first_archived.ids[0]);
    try std.testing.expectEqualStrings("1", first_archived.next.?);
    try @import("plan_write_conformance.zig").verify(allocator, io, &decision_history, port);
    const original_end = try ordering.page(ordering.context, scratch, io, .{
        .after = first_archived.through,
        .through = first_archived.through,
        .limit = 1,
    });
    try std.testing.expectEqual(@as(usize, 0), original_end.ids.len);
    const newly_added = try ordering.page(ordering.context, scratch, io, .{ .after = first_archived.through, .through = null, .limit = 1 });
    try std.testing.expectEqualStrings("plan-1", newly_added.ids[0]);
    try @import("resume_conformance.zig").verify(allocator, io, store, &decision_history);
    try @import("launch_conformance.zig").verify(allocator, io, store, &decision_history, port);
    const archive_watch: watch.Service = .{ .source = log, .catalog = catalog.service(), .plans = ordering };
    var global = (try archive_watch.open(allocator, reader, .{ .follow = false })).stream;
    defer global.deinit();
    try std.testing.expectEqualStrings("plan:z-first", (try global.next(.none)).event.runId);
    try std.testing.expectEqualStrings("plan:a-second", (try global.next(.none)).event.runId);
    try std.testing.expectEqualStrings("plan:plan-1", (try global.next(.none)).event.runId);
    try @import("steer_conformance.zig").verify(allocator, io, store, &decision_history);
    try @import("signal_conformance.zig").verify(allocator, io, store, &decision_history);
    try @import("signal_delivery_conformance.zig").verify(allocator, io, store, &decision_history);
    try @import("node_approval_conformance.zig").verify(allocator, io, store, &decision_history);
    try @import("credential_store_conformance.zig").verify(allocator, io, decision_history.writer);
    const launched = (try service.list(scratch, io, reader, .{ .filters = .{ .runId = "run-1" } })).ok.items[0];
    try std.testing.expectEqualStrings("launch-fixture", launched.planId.?);
    _ = try @import("../crypto.zig").parseDigest(launched.planDigest.?);
    try std.testing.expectEqualStrings("execution-fixture", launched.executionDigest.?);
    try std.testing.expectEqualStrings("operator", launched.launchedBy.?.kind);
}
