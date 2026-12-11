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
const SqlCatalog = @import("sql_catalog.zig").SqlCatalog;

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
}
