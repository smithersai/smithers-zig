//! Persistent watchdog, stale delivery and retention fixtures.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const storage = @import("../engine_store.zig");
const execution = @import("execution_object.zig");
const transport = @import("execution_transport.zig");
const native = @import("alarm_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const object_key = "fixture/run";
const namespace = "EXECUTION";
const intent: execution.Intent = .{ .flow = "fixture/Flow", .executionId = "run", .payload = .null };
const lease_ms = 10_000;
const trusted = true;

pub fn sqliteConformance(allocator: Allocator, io: Io, syslib: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var root: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &root);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/alarms.sqlite", .{root[0..len]}, 0);
    defer allocator.free(path);
    var library = try sqlite.Library.open(syslib);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, path, .{});
    defer first.close() catch |err| std.log.err("closing alarm fixture: {t}", .{err});
    var second = try sqlite.Connection.open(&library, io, path, .{});
    defer second.close() catch |err| std.log.err("closing alarm restart fixture: {t}", .{err});
    const observer: db.WriteObserver = .{ .context = null, .event = Fixture.observe };
    var writer: db.DurableWriter = .{ .client = first.service(), .allocator = allocator, .io = io, .observer = observer };
    var peer_writer: db.DurableWriter = .{ .client = second.service(), .allocator = allocator, .io = io, .observer = observer };
    const queue: native.SqliteQueue = .{ .writer = &writer, .namespace = namespace };
    const reopened: native.SqliteQueue = .{ .writer = &peer_writer, .namespace = namespace };
    const isolated: native.SqliteQueue = .{ .writer = &peer_writer, .namespace = "OTHER" };
    try queue.initialize();
    try reopened.initialize();
    const state = try queue.stateFor(.standard, object_key);
    const peer_state = try reopened.stateFor(.standard, object_key);
    try std.testing.expectError(error.InvalidExecutionId, state.service().load(allocator, io, "wrong-address"));
    var clock: i64 = 100;
    var host: Fixture = .{ .clock = &clock, .reject_admission = true };
    var peer: Fixture = .{ .clock = &clock };
    var object = host.object(state.service(), allocator, io);
    var peer_object = peer.object(peer_state.service(), allocator, io);
    const binding = Fixture.binding(&object);
    const peer_binding = Fixture.binding(&peer_object);

    // Lost admission still leaves an intent and start-grace alarm, visible
    // to a newly constructed host and independent database connection.
    try std.testing.expectError(error.AdmissionFailed, binding.start(allocator, io, &trusted, intent));
    try std.testing.expect((try isolated.next(allocator, io)) == null);
    var start = (try reopened.next(allocator, io)).?;
    defer start.deinit(allocator);
    try std.testing.expectEqualStrings(object_key, start.ticket.object_key);
    try std.testing.expectEqual(@as(i64, 5100), start.ticket.position.due_at);
    try std.testing.expectError(error.Unauthorized, peer_binding.alarmScheduled(io, null, start.ticket));
    var wrong = start.ticket;
    wrong.namespace = "OTHER";
    try std.testing.expectError(error.Forbidden, peer_binding.alarmScheduled(io, &trusted, wrong));
    wrong = start.ticket;
    wrong.object_key = "fixture/different";
    try std.testing.expectError(error.Forbidden, peer_binding.alarmScheduled(io, &trusted, wrong));
    try std.testing.expect((try peer_binding.alarmScheduled(io, &trusted, start.ticket)) == null);
    try std.testing.expectEqual(@as(u32, 0), peer.drives);

    // An interruption preserves the watchdog and suppresses peer delivery
    // while the lost invocation could still be alive.
    clock = 5100;
    peer.mode = .interrupted;
    try std.testing.expectError(error.Canceled, peer_binding.alarmScheduled(io, &trusted, start.ticket));
    try std.testing.expect((try binding.alarmScheduled(io, &trusted, start.ticket)) == null);
    try std.testing.expectEqual(@as(?i64, 6100), (try object.inspect()).alarm_at);
    var recovery = (try queue.next(allocator, io)).?;
    defer recovery.deinit(allocator);
    try std.testing.expectEqual(@as(i64, 15100), recovery.ticket.position.due_at);
    clock = 6100;
    try std.testing.expect((try binding.alarmScheduled(io, &trusted, recovery.ticket)) == null);
    try std.testing.expectError(error.Busy, binding.alarm(io, &trusted));

    // Reopening at lease expiry takes the next attempt. A wake received
    // while the drive runs survives its final parked result.
    clock = 15100;
    host.mode = .wake_then_park;
    host.wake_peer = peer_binding;
    var result = (try binding.alarmScheduled(io, &trusted, recovery.ticket)).?;
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(?i64, clock), result.outcome.Parked.wakeAtMs);
    try std.testing.expectEqual(@as(u32, 2), host.attempt);
    try std.testing.expect((try peer_binding.alarmScheduled(io, &trusted, recovery.ticket)) == null);
    peer.mode = .parked;
    var reposted = (try reopened.next(allocator, io)).?;
    defer reposted.deinit(allocator);
    try std.testing.expectEqual(clock, reposted.ticket.position.due_at);
    var parked = (try peer_binding.alarmScheduled(io, &trusted, reposted.ticket)).?;
    defer parked.deinit(allocator);
    try std.testing.expectEqual(@as(?i64, null), parked.outcome.Parked.wakeAtMs);
    try std.testing.expect((try queue.next(allocator, io)) == null);

    // Faulting the durable alarm write leaves both the record and queue as
    // they were. A new wake after rollback moves both forward.
    try sql(
        &writer,
        "CREATE TRIGGER no_wake BEFORE UPDATE OF due_at ON smithers_native_execution_objects " ++
            "WHEN NEW.due_at=20000 BEGIN SELECT RAISE(ABORT,'synthetic alarm write failure'); END",
    );
    clock = 20000;
    try std.testing.expectError(error.StoreUnavailable, binding.wake(io, &trusted));
    try std.testing.expectEqual(@as(?i64, null), (try peer_object.inspect()).alarm_at);
    try std.testing.expect((try reopened.next(allocator, io)) == null);
    clock += 1;
    try std.testing.expect(try binding.wake(io, &trusted));
    var completing = (try queue.next(allocator, io)).?;
    defer completing.deinit(allocator);
    host.mode = .settled;
    host.fail_report = true;
    var retry = (try binding.alarmScheduled(io, &trusted, completing.ticket)).?;
    defer retry.deinit(allocator);
    try std.testing.expectEqual(execution.Failure.report_failed, retry.outcome.Retrying.failure);
    try std.testing.expectEqual(@as(u32, 1), host.reports);

    var reporting = (try reopened.next(allocator, io)).?;
    defer reporting.deinit(allocator);
    clock = reporting.ticket.position.due_at;
    try std.testing.expectEqual(@as(i64, 21001), clock);
    var reported = (try peer_binding.alarmScheduled(io, &trusted, reporting.ticket)).?;
    defer reported.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), peer.reports);
    try std.testing.expectEqual(@as(u32, 2), peer.drives);
    const forget = reported.outcome.Settled.forgetAtMs;
    try std.testing.expectEqual(clock + 50, forget);

    var forgetting = (try reopened.next(allocator, io)).?;
    defer forgetting.deinit(allocator);
    clock = forget;
    var forgotten = (try peer_binding.alarmScheduled(io, &trusted, forgetting.ticket)).?;
    defer forgotten.deinit(allocator);
    try std.testing.expectEqual(.Forgotten, std.meta.activeTag(forgotten.outcome));
    try std.testing.expect((try queue.next(allocator, io)) == null);
    try std.testing.expect(!(try object.inspect()).has_intent);

    // A previous incarnation that returns after a new alarm has completed
    // cannot overwrite the replacement's parked result.
    try peer_binding.start(allocator, io, &trusted, intent);
    var superseded = (try queue.next(allocator, io)).?;
    defer superseded.deinit(allocator);
    host.mode = .superseded;
    host.recovery_queue = reopened;
    try std.testing.expectError(error.RevisionConflict, binding.alarmScheduled(io, &trusted, superseded.ticket));
    try std.testing.expectEqual(@as(u32, 2), peer.attempt);
    try std.testing.expect((try queue.next(allocator, io)) == null);
    try std.testing.expectEqual(@as(?i64, null), (try object.inspect()).alarm_at);
}

const Statement = struct {
    text: []const u8,
    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const query: *const Statement = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = try tx.execute(query.text, &.{}, null);
    }
};

fn sql(writer: *db.DurableWriter, text: []const u8) db.DatabaseError!void {
    var query: Statement = .{ .text = text };
    try writer.write(.{ .context = &query, .run = Statement.execute });
}

const Fixture = struct {
    clock: *i64,
    mode: enum { interrupted, wake_then_park, parked, settled, superseded } = .parked,
    wake_peer: ?transport.Binding = null,
    recovery_queue: ?native.SqliteQueue = null,
    reject_admission: bool = false,
    fail_report: bool = false,
    attempt: u32 = 0,
    drives: u32 = 0,
    reports: u32 = 0,

    fn object(fixture: *Fixture, store: storage.Store, allocator: Allocator, io: Io) execution.ExecutionObject {
        return .{
            .allocator = allocator,
            .io = io,
            .store = store,
            .digest = .standard,
            .key = object_key,
            .clock = .{ .context = fixture, .now_ms = now },
            .runtime = .{ .context = fixture, .drive = drive },
            .router = .{ .context = null, .start = noStart, .wake = noWake },
            .admission = .{ .context = fixture, .accept = admit },
            .settlement = .{ .context = fixture, .report = report },
            .retention_ms = 50,
            .alarm_lease_ms = lease_ms,
            .drive_budget_ms = 5000,
        };
    }

    fn binding(object_ptr: *execution.ExecutionObject) transport.Binding {
        return .{
            .object = object_ptr,
            .target = .{ .namespace = namespace, .execution_id = intent.executionId },
            .authorization = .{ .context = null, .check = authorize },
        };
    }

    fn now(context: ?*anyopaque, _: Io) i64 {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return -1));
        return fixture.clock.*;
    }

    fn authorize(_: ?*anyopaque, _: Io, target: transport.Target, action: transport.Action, proof: transport.Proof) (Allocator.Error || Io.Cancelable || error{AuthorizationUnavailable})!transport.Decision {
        const expected: transport.Proof = &trusted;
        if (proof != expected) return .unauthenticated;
        if (!std.mem.eql(u8, target.namespace, namespace) or !std.mem.eql(u8, target.execution_id, intent.executionId)) return .denied;
        return switch (action) {
            .start, .alarm, .wake => .authorized,
            else => .denied,
        };
    }

    fn admit(context: ?*anyopaque, _: Io, _: execution.Intent) (Allocator.Error || Io.Cancelable || error{AdmissionFailed})!void {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.AdmissionFailed));
        if (fixture.reject_admission) return error.AdmissionFailed;
    }

    fn drive(context: ?*anyopaque, allocator: Allocator, io: Io, request: execution.DriveRequest) execution.DriveError!execution.Drive {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.DriveFailed));
        if (request.deadline_at_ms != fixture.clock.* + lease_ms) return error.DriveFailed;
        fixture.drives += 1;
        fixture.attempt = request.attempt;
        switch (fixture.mode) {
            .interrupted => return error.Canceled,
            .settled => return .{ .next = .settled },
            .wake_then_park => {
                const peer = fixture.wake_peer orelse return error.DriveFailed;
                const woke = peer.wake(io, &trusted) catch return error.DriveFailed;
                if (!woke) return error.DriveFailed;
            },
            .superseded => {
                const queue = fixture.recovery_queue orelse return error.DriveFailed;
                const peer = fixture.wake_peer orelse return error.DriveFailed;
                fixture.clock.* += lease_ms;
                var queued = (queue.next(allocator, io) catch return error.DriveFailed) orelse return error.DriveFailed;
                defer queued.deinit(allocator);
                var recovered = (peer.alarmScheduled(io, &trusted, queued.ticket) catch return error.DriveFailed) orelse return error.DriveFailed;
                defer recovered.deinit(peer.object.allocator);
                if (recovered.outcome != .Parked) return error.DriveFailed;
                return .{ .next = .yielded };
            },
            .parked => {},
        }
        return .{ .next = .{ .parked = null } };
    }

    fn report(context: ?*anyopaque, _: Io, id: []const u8) execution.DriveError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.ReportFailed));
        fixture.reports += 1;
        if (fixture.fail_report or !std.mem.eql(u8, id, intent.executionId)) return error.ReportFailed;
    }

    fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
    fn noStart(_: ?*anyopaque, _: Io, _: execution.Intent) execution.DriveError!void {
        return error.RouteFailed;
    }
    fn noWake(_: ?*anyopaque, _: Io, _: []const u8) execution.DriveError!void {
        return error.RouteFailed;
    }
};
