//! Physical SQLite/PostgreSQL parked pages and retryable dispatch hints.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const runs = @import("../run_store_upstream.zig");
const waits = @import("waits.zig");
const migrations = @import("migrations.zig");
const native = @import("wake_parked.zig");
const waiting = @import("wake_parked_sql.zig");
const hosted = @import("wake_hosted.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const owner: runs.OwnerId = .{ .host_id = "wake-fixture", .pid = 73, .nonce = "owner" };
const orphan: waits.ClockAddress = .{ .flow_name = "Fixture", .execution_id = "wake-e-orphan", .clock_name = "sleep" };

pub fn runSqlite(allocator: Allocator, io: Io, library: []const u8) !void {
    var dynamic = try sqlite.Library.open(library);
    defer dynamic.close();
    var connection = try sqlite.Connection.open(&dynamic, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("parked wake fixture SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    _ = try writer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    try migrateAndVerify(&writer);
}

pub fn runPostgres(allocator: Allocator, io: Io, library: []const u8, socket_dir: []const u8, port: u16) !void {
    var dynamic = try postgres.Library.open(library);
    defer dynamic.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA wake_parked_fixture", &.{}, null);
    }
    options.schema = "wake_parked_fixture";
    var connection = try postgres.Connection.open(&dynamic, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    try migrateAndVerify(&writer);
}

fn migrateAndVerify(writer: *db.DurableWriter) !void {
    var migrated = try migrations.run(writer.allocator, writer, .{});
    defer migrated.deinit();
    try verify(writer);
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const io = writer.io;
    var fixture: Fixture = .{ .waits = undefined };
    const clock: runs.Clock = .{ .context = &fixture, .now_ms = Fixture.now };
    const run_store: runs.Store = .{
        .writer = writer,
        .consensus = .sql,
        .clock = clock,
        .transitions = .{ .context = null, .record = lease },
    };
    fixture.waits = .{ .writer = writer, .clock = clock, .digest = .standard };
    const store: waiting.Store = .{ .writer = writer };
    try seed(run_store, fixture.waits, "wake-a-release", "released", null, .suspended, "Fixture");
    try seed(run_store, fixture.waits, "wake-b-release", "released", null, .suspended, "Fixture");
    try seed(run_store, fixture.waits, "wake-c-cancel", "event", null, .suspended, "Fixture");
    try seed(run_store, fixture.waits, "wake-d-ready", "timer", 800, .suspended, "Fixture");
    try seed(run_store, fixture.waits, "wake-e-orphan", "timer", 800, .suspended, "Fixture");
    try seed(run_store, fixture.waits, "wake-f-future", "timer", 1_200, .suspended, "Fixture");
    try seed(run_store, fixture.waits, "wake-g-unregistered", "timer", 800, .suspended, "Unavailable");
    try seed(run_store, fixture.waits, "wake-h-event", "event", null, .suspended, "Fixture");
    try seed(run_store, fixture.waits, "wake-i-settled", "released", null, .completed, "Fixture");
    try seed(run_store, fixture.waits, "wake-j-pending", "released", null, .pending, "Fixture");
    try seed(run_store, fixture.waits, "wake-k-quarantine", "quarantine", null, .suspended, "Fixture");

    _ = try run_store.apply("wake-c-cancel", .{ .request_cancel = 900 });
    var ready = try fixture.waits.apply(allocator, .{ .complete_deferred = .{
        .address = .{ .execution_id = "wake-d-ready", .flow_name = "Fixture", .deferred_name = "ready" },
        .completed_at_ms = 900,
        .exit_json = "{\"_id\":\"Exit\",\"_tag\":\"Success\"}",
    } });
    defer ready.deinit();
    try testing.expect(ready.value.complete_deferred == .completed);
    try checkHosted(run_store, fixture.waits);

    const selector = if (writer.client.dialect == .sqlite) "?" else "$";
    const relation = if (writer.client.dialect == .sqlite)
        "INSERT INTO flows_run_parents (child_id,parent_id,seq) VALUES (?1,?2,9)"
    else
        "INSERT INTO flows_run_parents (child_id,parent_id,seq) VALUES ($1,$2,9)";
    _ = try writer.client.execute(allocator, io, relation, &.{ .{ .text = "wake-f-future" }, .{ .text = "wake-e-orphan" } }, null);
    var eligible = try store.page(allocator, .{ .reason = "timer", .due_before_ms = 800, .has_children = true }, .{
        .after_run_id = "wake-d-ready",
        .limit = 1,
    });
    defer eligible.deinit();
    try testing.expectEqual(@as(usize, 1), eligible.rows.len);
    try testing.expectEqualStrings("wake-e-orphan", eligible.rows[0].run_id);
    try testing.expectEqualStrings("wake-e-orphan", eligible.next_after_run_id.?);
    try testing.expectEqual(@as(i64, 800), eligible.rows[0].wake_at_ms.?);
    try testing.expectEqualStrings("question", eligible.rows[0].request.?.object.get("type").?.string);

    // The SQL row admits a text reason but the native sweep bounds it. The
    // cursor still advances even though none of this page's rows decode.
    const reason_update = try std.fmt.allocPrint(allocator, "UPDATE flows_runs SET waiting_reason={s}1 WHERE run_id={s}2", .{ selector, selector });
    defer allocator.free(reason_update);
    const oversized: [4097]u8 = @splat('x');
    _ = try writer.client.execute(allocator, io, reason_update, &.{ .{ .text = &oversized }, .{ .text = "wake-h-event" } }, null);
    var refused = try store.page(allocator, .{}, .{ .after_run_id = "wake-g-unregistered", .limit = 1 });
    defer refused.deinit();
    try testing.expectEqual(@as(usize, 0), refused.rows.len);
    try testing.expectEqual(@as(usize, 1), refused.skipped);
    try testing.expectEqualStrings("wake-h-event", refused.next_after_run_id.?);

    var sweep: native.Sweeper = .{
        .allocator = allocator,
        .parked = store,
        .runs = run_store,
        .waits = fixture.waits,
        .clock = clock,
        .host = .{ .context = &fixture, .schedule = Fixture.schedule, .registered = Fixture.registered, .fire_due_clocks = Fixture.fire },
        .observer = .{ .context = &fixture, .report = Fixture.diagnostic },
        .limit = 1,
    };
    defer sweep.deinit();

    fixture.refuse = true;
    try sweep.tick(io);
    try testing.expectEqual(@as(usize, 1), fixture.failed_pages);
    try testing.expectEqual(null, sweep.cursors[@backingInt(native.Lane.released)]);
    try testing.expectEqual(@as(usize, 1), fixture.cancels);
    try testing.expectEqual(@as(usize, 1), fixture.timers);

    fixture.refuse = false;
    try sweep.tick(io);
    try testing.expectEqual(@as(usize, 1), fixture.released);
    try testing.expectEqual(@as(usize, 1), fixture.fires);
    try testing.expectEqualStrings("wake-a-release", sweep.cursors[@backingInt(native.Lane.released)].?);
    var clock_row = try fixture.waits.clockRow(allocator, orphan);
    defer clock_row.deinit();
    try testing.expectEqual(@as(i64, 1_000), clock_row.value.?.completed_at_ms.?);

    try sweep.tick(io);
    try testing.expectEqual(@as(usize, 2), fixture.released);
    try testing.expectEqual(@as(usize, 1), fixture.fires);
    try testing.expectEqual(@as(usize, 2), fixture.cancels);
    try sweep.turn(io, .released);
    try testing.expectEqualStrings("wake-j-pending", sweep.cursors[@backingInt(native.Lane.released)].?);
    try testing.expectEqual(@as(usize, 2), fixture.released);
    try sweep.turn(io, .released);
    try testing.expectEqual(null, sweep.cursors[@backingInt(native.Lane.released)]);
    try sweep.turn(io, .timer);
    try testing.expectEqual(null, sweep.cursors[@backingInt(native.Lane.timer)]);
    try sweep.turn(io, .timer);
    try sweep.turn(io, .timer);
    try testing.expectEqual(@as(usize, 1), fixture.reopened_clocks);
    try testing.expectEqual(@as(usize, 1), fixture.fires);
    try testing.expectEqual(@as(usize, 1), fixture.failed_pages);
}

const Fixture = struct {
    waits: waits.Store,
    refuse: bool = false,
    released: usize = 0,
    cancels: usize = 0,
    timers: usize = 0,
    fires: usize = 0,
    reopened_clocks: usize = 0,
    failed_pages: usize = 0,

    fn now(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
        return 1_000;
    }

    fn registered(_: ?*anyopaque, _: Io, flow: []const u8) native.Error!bool {
        return std.mem.eql(u8, flow, "Fixture");
    }

    fn schedule(context: ?*anyopaque, _: Io, request: native.Request) native.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        switch (request.lane) {
            .released => {
                if (request.mode != .resumed) return error.WakeDeliveryFailed;
                if (fixture.refuse) return error.WakeDeliveryFailed;
                if (!std.mem.eql(u8, request.run_id, "wake-a-release") and !std.mem.eql(u8, request.run_id, "wake-b-release")) return error.WakeDeliveryFailed;
                fixture.released += 1;
            },
            .cancel_requested => {
                if (!std.mem.eql(u8, request.run_id, "wake-c-cancel") or request.mode != .immediate) return error.WakeDeliveryFailed;
                fixture.cancels += 1;
            },
            .timer => {
                if (request.mode != .resumed) return error.WakeDeliveryFailed;
                if (std.mem.eql(u8, request.run_id, "wake-d-ready")) {
                    fixture.timers += 1;
                    return;
                }
                if (!std.mem.eql(u8, request.run_id, orphan.execution_id)) return error.WakeDeliveryFailed;
                fixture.reopened_clocks += 1;
            },
        }
    }

    fn fire(context: ?*anyopaque, allocator: Allocator, _: Io, flow: []const u8, run: []const u8) native.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (!std.mem.eql(u8, flow, orphan.flow_name) or !std.mem.eql(u8, run, orphan.execution_id)) return error.WakeDeliveryFailed;
        var result = try fixture.waits.apply(allocator, .{ .fire_due_clock = orphan });
        defer result.deinit();
        if (result.value.fire_due_clock != .fired or result.value.fire_due_clock.fired.ready != .completed) return error.WakeDeliveryFailed;
        fixture.fires += 1;
    }

    fn diagnostic(context: ?*anyopaque, event: native.Observer.Diagnostic) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (event.issue == .failed_page) fixture.failed_pages += 1;
    }
};

fn seed(store: runs.Store, wait_store: waits.Store, run: []const u8, reason: []const u8, due: ?i64, status: runs.RunStatus, flow: []const u8) !void {
    const allocator = store.writer.allocator;
    const io = store.writer.io;
    const state = try std.json.Stringify.valueAlloc(allocator, .{ .flowName = flow }, .{});
    defer allocator.free(state);
    try testing.expectEqual(.created, try store.apply(run, .{ .create = state }));
    if (status != .pending) {
        var start = try store.get(allocator, run);
        defer start.deinit();
        const acquired = try store.apply(run, .{ .claim_and_own = .{ .claim = .{ .expected = start.row.snapshot, .claimant = owner, .now_ms = 700 } } });
        try testing.expectEqual(.activated, acquired.claim_and_own);
        if (std.mem.eql(u8, run, orphan.execution_id) or std.mem.eql(u8, run, "wake-f-future")) {
            var scheduled = try wait_store.apply(allocator, .{ .schedule_clock = .{ .owner = owner, .row = .{
                .address = .{ .flow_name = flow, .execution_id = run, .clock_name = orphan.clock_name },
                .deferred_name = "orphan-result",
                .due_at_ms = due.?,
            } } });
            defer scheduled.deinit();
            try testing.expect(scheduled.value.schedule_clock == .scheduled);
        }
        _ = try store.apply(run, .{ .transition_owned = .{ .owner = owner, .to = status } });
    }
    const sql = if (store.writer.client.dialect == .sqlite)
        "UPDATE flows_runs SET waiting_reason=?1,waiting_wake_at_ms=?2,waiting_request=?3 WHERE run_id=?4"
    else
        "UPDATE flows_runs SET waiting_reason=$1,waiting_wake_at_ms=$2,waiting_request=$3 WHERE run_id=$4";
    _ = try store.writer.client.execute(allocator, io, sql, &.{
        .{ .text = reason },
        if (due) |ms| .{ .integer = ms } else .null,
        .{ .text = "{\"type\":\"question\"}" },
        .{ .text = run },
    }, null);
}

fn checkHosted(store: runs.Store, wait_store: waits.Store) !void {
    const allocator = store.writer.allocator;
    const io = store.writer.io;
    const port: hosted.Reader = .{ .runs = store, .waits = wait_store, .clock = store.clock };
    for ([_][]const u8{ "wake-missing", "wake-i-settled", "wake-h-event", "wake-k-quarantine" }) |id| {
        try testing.expectEqual(null, try port.nextWake(allocator, io, id));
    }
    for ([_][]const u8{ "wake-a-release", "wake-c-cancel", "wake-d-ready", "wake-e-orphan", "wake-j-pending" }) |id| {
        try testing.expectEqual(@as(?i64, 1_000), try port.nextWake(allocator, io, id));
    }
    try testing.expectEqual(@as(?i64, 1_200), try port.nextWake(allocator, io, "wake-f-future"));

    const claimed_id = "wake-l-claimed";
    _ = try store.apply(claimed_id, .{ .create = "{\"flowName\":\"Fixture\"}" });
    const claim = try store.apply(claimed_id, .{ .claim = .{ .expected = .{}, .claimant = owner, .now_ms = 700 } });
    try testing.expect(claim.claim == .claimed);
    try testing.expectEqual(@as(?i64, 30_700), try port.nextWake(allocator, io, claimed_id));

    const active_id = "wake-m-running";
    _ = try store.apply(active_id, .{ .create = "{\"flowName\":\"Fixture\"}" });
    const active = try store.apply(active_id, .{ .claim_and_own = .{ .claim = .{ .expected = .{}, .claimant = owner, .now_ms = 750 } } });
    try testing.expectEqual(.activated, active.claim_and_own);
    try testing.expectEqual(@as(?i64, 30_750), try port.nextWake(allocator, io, active_id));
}

fn lease(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}
