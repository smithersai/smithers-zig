//! Real SQL coverage of activation-independent child settlement evidence.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const runs = @import("../run_store_upstream.zig");
const physical = @import("../journal_upstream_store.zig");
const journal = @import("../journal/model.zig");
const edges = @import("edges.zig");
const migrations = @import("migrations.zig");
const waits = @import("waits.zig");
const wake = @import("wake_bus.zig");
const delivery = @import("wake_delivery.zig");
const parent = @import("wake_parent_delivery.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const actor: runs.OwnerId = .{ .host_id = "parent-wake-fixture", .pid = 15, .nonce = "live" };
const parent_id = "parent-waits";
const child_id = "child-settles";
const tip_id = "child-second-round";
const unavailable_id = "parent-quarantined";
const address: waits.DeferredAddress = .{ .execution_id = parent_id, .flow_name = "Fixture", .deferred_name = parent.parent_prefix ++ tip_id };

pub fn runSqlite(allocator: Allocator, io: Io, library: []const u8) !void {
    var dynamic = try sqlite.Library.open(library);
    defer dynamic.close();
    var connection = try sqlite.Connection.open(&dynamic, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("parent wake fixture SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    _ = try writer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    try verify(&writer);
}

pub fn runPostgres(allocator: Allocator, io: Io, library: []const u8, socket_dir: []const u8, port: u16) !void {
    var dynamic = try postgres.Library.open(library);
    defer dynamic.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA parent_wake_fixture", &.{}, null);
    }
    options.schema = "parent_wake_fixture";
    var connection = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    try verify(&writer);
}

fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    var installed = try migrations.run(allocator, writer, .{});
    defer installed.deinit();
    const clock: runs.Clock = .{ .context = null, .now_ms = now };
    const runs_store: runs.Store = .{
        .writer = writer,
        .clock = clock,
        .consensus = .sql,
        .transitions = .{ .context = null, .record = lease },
    };
    const waits_store: waits.Store = .{ .writer = writer, .digest = .standard, .clock = clock };
    const links: edges.Store = .{ .writer = writer };
    var fixture: Fixture = .{
        .waits = waits_store,
        .events = .{ .writer = writer, .consensus = .sql },
    };
    var bus = wake.Service.noop;
    bus.context = &fixture;
    bus.notify = Fixture.notify;
    const svc: parent.Service = .{
        .edges = links,
        .runs = runs_store,
        .waits = waits_store,
        .journal = .{
            .store = fixture.events,
            .services = .{ .clock = .{ .context = null, .now = journalNow }, .redactor = .structural, .digest = .standard },
            .source_id = "parent-wake-fixture",
        },
        .publisher = .{
            .bus = bus,
            .coordinator = .{ .context = &fixture, .request = Fixture.schedule },
            .host = .{ .context = &fixture, .request = Fixture.host },
        },
    };

    try seed(runs_store, parent_id, .{}, .suspended, "event");
    try seed(runs_store, unavailable_id, .{}, .suspended, "quarantine");
    try seed(runs_store, child_id, .{ .lineage_id = child_id, .round_ordinal = 0 }, .completed, null);
    try seed(runs_store, tip_id, .{ .lineage_id = child_id, .round_ordinal = 1, .parent_run_id = child_id }, .pending, null);
    try testing.expectEqual(.idle, try svc.deliver(allocator, io, parent_id, child_id, .settlement));
    _ = try links.recordRunParent(allocator, child_id, parent_id, null);
    _ = try links.recordRunParent(allocator, child_id, unavailable_id, null);
    try testing.expectEqual(.idle, try svc.deliver(allocator, io, parent_id, child_id, .settlement));
    try transition(runs_store, tip_id, .completed);

    // The host receives the first durable ask. The failed coordinator call
    // leaves the completion available to polling or a fresh repair pass.
    fixture.refuse = true;
    try testing.expectError(error.WakeDeliveryFailed, svc.deliver(allocator, io, parent_id, child_id, .settlement));
    try testing.expectEqual(@as(usize, 1), fixture.host_asks);
    try testing.expectEqual(@as(usize, 0), fixture.broadcasts);
    try checkLedger(allocator, &fixture);
    fixture.refuse = false;
    try testing.expectEqual(.idle, try svc.deliver(allocator, io, parent_id, child_id, .settlement));
    try testing.expectEqual(.idle, try svc.deliver(allocator, io, unavailable_id, child_id, .settlement));

    const repaired = try svc.repairParent(allocator, io, parent_id);
    try testing.expectEqual(@as(usize, 1), repaired.linked);
    try testing.expectEqual(@as(usize, 0), repaired.recorded);
    try testing.expectEqual(@as(usize, 1), repaired.redelivered);
    try testing.expectEqual(@as(usize, 1), fixture.host_asks);
    try testing.expectEqual(@as(usize, 1), fixture.broadcasts);
    try testing.expectEqual(@as(usize, 2), fixture.schedule_attempts);
    try checkLedger(allocator, &fixture);

    var sweep: parent.Sweeper = .{ .allocator = allocator, .service = svc, .limit = 1 };
    defer sweep.deinit();
    const first = try sweep.turn(io);
    try testing.expectEqual(@as(usize, 1), first.parents);
    try testing.expectEqualStrings(unavailable_id, sweep.next.?);
    try testing.expectEqual(@as(usize, 2), fixture.schedule_attempts);
    const second = try sweep.turn(io);
    try testing.expectEqual(@as(usize, 1), second.parents);
    try testing.expectEqualStrings(parent_id, sweep.next.?);
    try testing.expectEqual(@as(usize, 3), fixture.schedule_attempts);
    try testing.expectEqual(@as(usize, 0), (try sweep.turn(io)).parents);
    try testing.expectEqual(null, sweep.next);
    try checkLedger(allocator, &fixture);

    var consumed = try waits_store.apply(allocator, .{ .consume_deferred = .{ .address = address, .at_ms = 1_051 } });
    defer consumed.deinit();
    try testing.expect(consumed.value.consume_deferred);
    try testing.expectEqual(@as(usize, 0), (try svc.repairParent(allocator, io, parent_id)).redelivered);
    try testing.expectEqual(@as(usize, 3), fixture.schedule_attempts);
}

const Fixture = struct {
    waits: waits.Store,
    events: physical.Store,
    refuse: bool = false,
    host_asks: usize = 0,
    broadcasts: usize = 0,
    schedule_attempts: usize = 0,

    fn host(ctx: ?*anyopaque, _: Io, run: []const u8, reason: delivery.EngineReason) delivery.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(ctx.?));
        if (!std.mem.eql(u8, run, parent_id) or reason != .parent) return error.WakeDeliveryFailed;
        fixture.host_asks += 1;
    }

    fn schedule(ctx: ?*anyopaque, _: Io, run: []const u8, mode: delivery.Coordinator.Mode) delivery.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(ctx.?));
        if (!std.mem.eql(u8, run, parent_id) or mode != .local) return error.WakeDeliveryFailed;
        fixture.schedule_attempts += 1;
        checkLedger(fixture.waits.writer.allocator, fixture) catch return error.WakeDeliveryFailed;
        if (fixture.refuse) return error.WakeDeliveryFailed;
    }

    fn notify(ctx: ?*anyopaque, _: Io, run: []const u8) void {
        const fixture: *Fixture = @ptrCast(@alignCast(ctx.?));
        if (std.mem.eql(u8, run, parent_id)) fixture.broadcasts += 1;
    }
};

fn checkLedger(allocator: Allocator, fixture: *Fixture) !void {
    var receipt = try fixture.waits.deferred(allocator, address);
    defer receipt.deinit();
    const value = receipt.value orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("{\"_tag\":\"Success\",\"value\":null}", value.exit_json);
    try testing.expectEqual(null, value.consumed_at_ms);
    var page = try fixture.events.entries(allocator, .{ .run_id = parent_id, .limit = 8 }, null);
    defer page.deinit();
    try testing.expectEqual(@as(usize, 2), page.entries.len);
    try testing.expectEqualStrings("flows.engine.deferred-completed", page.entries[0].event_type);
    try testing.expectEqualStrings("parent-wake-fixture:parent-completed:" ++ address.deferred_name, page.entries[0].source_id);
    try testing.expectEqual(@as(u64, 0), page.entries[0].source_seq);
    try testing.expectEqualStrings("flows.engine.run-decision", page.entries[1].event_type);
    const scanned = try std.json.parseFromSlice(std.json.Value, allocator, page.entries[1].payload_json, .{});
    defer scanned.deinit();
    try testing.expectEqualStrings("wake-scheduled", scanned.value.object.get("decision").?.string);
    try testing.expectEqualStrings("parent", scanned.value.object.get("reason").?.string);
}

fn seed(store: runs.Store, id: []const u8, options: runs.CreateOptions, status: runs.RunStatus, reason: ?[]const u8) !void {
    const allocator = store.writer.allocator;
    const io = store.writer.io;
    try testing.expectEqual(.created, try store.apply(id, .{ .create_with_options = .{ .state_json = "{\"flowName\":\"Fixture\"}", .options = options } }));
    if (status != .pending) try transition(store, id, status);
    if (reason) |waiting| {
        const sql = if (store.writer.client.dialect == .sqlite)
            "UPDATE flows_runs SET waiting_reason=?1 WHERE run_id=?2"
        else
            "UPDATE flows_runs SET waiting_reason=$1 WHERE run_id=$2";
        _ = try store.writer.client.execute(allocator, io, sql, &.{ .{ .text = waiting }, .{ .text = id } }, null);
    }
}

fn transition(store: runs.Store, id: []const u8, status: runs.RunStatus) !void {
    var start = try store.get(store.writer.allocator, id);
    defer start.deinit();
    const acquired = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = start.row.snapshot, .claimant = actor, .now_ms = 1_001 } } });
    try testing.expectEqual(.activated, acquired.claim_and_own);
    _ = try store.apply(id, .{ .transition_owned = .{ .owner = actor, .to = status } });
}

fn now(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 1_050;
}

fn journalNow(_: ?*anyopaque, _: Io) journal.JournalError!journal.TimestampMs {
    return 1_050;
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn lease(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}
