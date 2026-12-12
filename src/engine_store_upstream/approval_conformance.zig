//! HumanTask SQL settlement on isolated connections using the pinned schema.
const std = @import("std");
const approval = @import("approval.zig");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const deferred = @import("../durable_deferred.zig");
const human = @import("../human_task.zig");
const journal = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const runs = @import("../run_store_upstream.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Io = std.Io;
const testing = std.testing;
const Error = db.DatabaseError;
const flow = "Approval 🧪";
const waiting_state = "{\"version\":1,\"flowName\":\"Approval 🧪\",\"payload\":{}}";
const exit = "{ \"_id\":\"Exit\", \"_tag\":\"Success\", \"value\":\"private-fixture-answer\" }";
const metadata = "{ \"fixture\": \"private-fixture-metadata\" }";
const next_exit = "{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":false}";
const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

pub fn run(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var fixture: Fixture = .{ .stamp = 701 };
    var events = fixture.events(writer);
    const store = fixture.store(writer, &events);
    const address: deferred.Address = .{ .flow_name = flow, .execution_id = "approval-live", .deferred_name = "WaitFor/release#1" };
    const token = try address.encode(allocator);
    defer allocator.free(token);
    const request = command(address, token, exit);
    try refused(store, request);
    try fixture.create(writer, address.execution_id, waiting_state);
    try park(writer, address.execution_id, "pending", "approval", token);
    try refused(store, request);
    try park(writer, address.execution_id, "suspended", "other", token);
    try refused(store, request);

    var foreign = address;
    foreign.flow_name = "other";
    const foreign_token = try foreign.encode(allocator);
    defer allocator.free(foreign_token);
    try park(writer, address.execution_id, "suspended", "approval", foreign_token);
    try refused(store, command(foreign, foreign_token, exit));
    try refused(store, command(address, foreign_token, exit));

    var next = address;
    next.deferred_name = "WaitFor/release#2";
    const next_token = try next.encode(allocator);
    defer allocator.free(next_token);
    try park(writer, address.execution_id, "suspended", "approval", token);
    try refused(store, command(next, token, exit));
    try refused(store, command(address, "bad token", exit));
    try testing.expectEqual(@as(usize, 0), fixture.samples);
    try empty(store.waits, request.address);

    var numeric_flow = address;
    numeric_flow.execution_id = "approval-numeric-flow";
    numeric_flow.flow_name = "42";
    const numeric_token = try numeric_flow.encode(allocator);
    defer allocator.free(numeric_token);
    try fixture.create(writer, numeric_flow.execution_id, "{\"flowName\":42}");
    try park(writer, numeric_flow.execution_id, "suspended", "approval", numeric_token);
    const numeric_request = command(numeric_flow, numeric_token, exit);
    try refused(store, numeric_request);
    try empty(store.waits, numeric_request.address);

    var failing = store;
    failing.waits.events = .{ .context = null, .record = failEvent };
    try testing.expectError(error.SinkFailed, failing.deferredDoneIfWaiting(allocator, request));
    try empty(store.waits, request.address);
    try testing.expectEqual(@as(usize, 0), try factCount(events.store, address.execution_id));

    var rollback: Hold = .{ .store = store, .request = request, .finish = .rollback };
    try testing.expectError(error.Canceled, rollback.run());
    try testing.expect(rollback.staged);
    try empty(store.waits, request.address);
    try testing.expectEqual(@as(usize, 0), try factCount(events.store, address.execution_id));

    var winner = try store.deferredDoneIfWaiting(allocator, request);
    defer winner.deinit();
    try testing.expect(winner.value == .completed);
    const saved = winner.value.completed;
    try testing.expectEqualStrings(exit, saved.row.exit_json);
    try testing.expectEqualStrings(metadata, saved.row.metadata_json.?);
    try testing.expectEqual(@as(i64, 701), saved.row.completed_at_ms);
    fixture.stamp = 999;
    var replay = try store.deferredDoneIfWaiting(allocator, command(address, token, next_exit));
    defer replay.deinit();
    try testing.expect(replay.value == .existing);
    try testing.expectEqualDeep(saved, replay.value.existing);
    var page = try events.store.entries(allocator, .{ .run_id = address.execution_id, .limit = 8 }, null);
    defer page.deinit();
    try testing.expectEqual(@as(usize, 1), page.entries.len);
    try testing.expectEqualStrings("fixture-approval:deferred:[\"Approval 🧪\",\"approval-live\",\"WaitFor/release#1\"]", page.entries[0].source_id);
    try testing.expect(std.mem.indexOf(u8, page.entries[0].payload_json, "private-fixture") == null);
    try testing.expect(std.mem.indexOf(u8, page.entries[0].payload_json, &saved.digest.exit) != null);

    try park(writer, address.execution_id, "suspended", "approval", next_token);
    try refused(store, request);
    var stale = try human.answer(allocator, writer.io, store.answerPort(), token, .null);
    defer stale.deinit(allocator);
    try testing.expect(stale == .invalid and stale.invalid.code == .answer_not_open);
    const values = try std.json.parseFromSlice(std.json.Value, allocator, "{\"z\":9007199254740993,\"a\":false}", .{});
    defer values.deinit();
    var accepted = try human.answer(allocator, writer.io, store.answerPort(), next_token, values.value);
    defer accepted.deinit(allocator);
    try testing.expect(accepted == .recorded);
    const next_request = command(next, next_token, next_exit);
    var stored = try store.waits.deferred(allocator, next_request.address);
    defer stored.deinit();
    try testing.expectEqualStrings("{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":{\"z\":9007199254740992,\"a\":false}}", stored.value.?.exit_json);
    try testing.expect(stored.value.?.metadata_json == null);
    try testing.expectEqual(@as(usize, 2), try factCount(events.store, address.execution_id));
    try expectParked(writer, address.execution_id, next_token);
}

/// Both SQLite connections use a fresh file in the caller's private fixture directory.
pub fn runSqliteContention(allocator: Allocator, io: Io, library: *const sqlite.Library, path: [:0]const u8) !void {
    var first = try sqlite.Connection.open(library, io, path, .{ .no_follow = true });
    defer first.close() catch |err| std.log.err("approval fixture connection: {s}", .{@errorName(err)});
    var second = try sqlite.Connection.open(library, io, path, .{ .no_follow = true, .create = false });
    defer second.close() catch |err| std.log.err("approval fixture peer: {s}", .{@errorName(err)});
    var retry: Retry = .{ .io = io };
    var primary: db.DurableWriter = .{ .client = first.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = ignore } };
    var peer: db.DurableWriter = .{
        .client = second.service(),
        .allocator = allocator,
        .io = io,
        .observer = .{ .context = &retry, .event = Retry.observe },
        .retry = .{ .max_attempts = 256, .delay_ms = 5, .max_delay_ms = 10 },
    };
    _ = try primary.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    _ = try peer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
    var migration = try @import("migrations.zig").run(allocator, &primary, .{});
    defer migration.deinit();
    try compete(&primary, &peer, .{ .sqlite = &retry });
}

pub fn runPostgresContention(primary: *db.DurableWriter, peer: *db.DurableWriter, inspector: db.SqlClient) !void {
    try compete(primary, peer, .{ .postgres = inspector });
    try staleWhileRowLocked(primary, peer, inspector);
}

const Fixture = struct {
    stamp: i64,
    samples: usize = 0,

    fn events(fixture: *Fixture, writer: *db.DurableWriter) waits.Journal {
        return .{
            .store = .{ .writer = writer, .consensus = .sql },
            .source_id = "fixture-approval",
            .services = .{ .clock = .{ .context = fixture, .now = journalTime }, .redactor = .structural, .digest = .standard },
        };
    }

    fn store(fixture: *Fixture, writer: *db.DurableWriter, event: *const waits.Journal) approval.Store {
        return .{ .waits = .{
            .writer = writer,
            .clock = .{ .context = fixture, .now_ms = now },
            .events = event.sink(),
            .digest = .standard,
        } };
    }

    fn create(fixture: *Fixture, writer: *db.DurableWriter, execution: []const u8, state: []const u8) !void {
        const run_store: runs.Store = .{
            .writer = writer,
            .clock = .{ .context = fixture, .now_ms = createTime },
            .consensus = .sql,
            .transitions = .{ .context = null, .record = ignoreLease },
        };
        try testing.expectEqual(.created, try run_store.apply(execution, .{ .create = state }));
    }

    fn now(context: ?*anyopaque, io: Io) runs.RunStoreError!i64 {
        try io.checkCancel();
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PersistenceFailed));
        fixture.samples += 1;
        return fixture.stamp;
    }

    fn createTime(context: ?*anyopaque, io: Io) runs.RunStoreError!i64 {
        try io.checkCancel();
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.PersistenceFailed));
        return fixture.stamp;
    }

    fn journalTime(context: ?*anyopaque, io: Io) journal.JournalError!u64 {
        try io.checkCancel();
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.SinkFailed));
        return @intCast(fixture.stamp);
    }
};

fn command(address: deferred.Address, token: []const u8, encoded: []const u8) approval.Request {
    return .{ .address = .{
        .flow_name = address.flow_name,
        .execution_id = address.execution_id,
        .deferred_name = address.deferred_name,
    }, .token = token, .exit_json = encoded, .metadata_json = metadata };
}

fn park(writer: *db.DurableWriter, execution: []const u8, status: []const u8, reason: []const u8, token: []const u8) Error!void {
    const sql = switch (writer.client.dialect) {
        .sqlite => "UPDATE flows_runs SET status=?2,waiting_reason=?3,waiting_token=?4 WHERE run_id=?1",
        .postgres => "UPDATE flows_runs SET status=$2,waiting_reason=$3,waiting_token=$4 WHERE run_id=$1",
    };
    if (try writer.client.execute(writer.allocator, writer.io, sql, &.{ .{ .text = execution }, .{ .text = status }, .{ .text = reason }, .{ .text = token } }, null) != 1) return error.Schema;
}

fn expectParked(writer: *db.DurableWriter, execution: []const u8, token: []const u8) !void {
    const sql = switch (writer.client.dialect) {
        .sqlite => "SELECT count(*) FROM flows_runs WHERE run_id=?1 AND status='suspended' AND waiting_reason='approval' AND waiting_token=?2",
        .postgres => "SELECT count(*) FROM flows_runs WHERE run_id=$1 AND status='suspended' AND waiting_reason='approval' AND waiting_token=$2",
    };
    var count: ?i64 = null;
    try writer.query(sql, &.{ .{ .text = execution }, .{ .text = token } }, .{ .context = &count, .row = integer });
    try testing.expectEqual(@as(?i64, 1), count);
}

fn refused(store: approval.Store, request: approval.Request) !void {
    var result = try store.deferredDoneIfWaiting(store.waits.writer.allocator, request);
    defer result.deinit();
    try testing.expect(result.value == .not_waiting);
}

fn empty(store: waits.Store, address: waits.DeferredAddress) !void {
    var row = try store.deferred(store.writer.allocator, address);
    defer row.deinit();
    try testing.expect(row.value == null);
}

fn factCount(store: native_journal.Store, execution: []const u8) !usize {
    var page = try store.entries(store.writer.allocator, .{ .run_id = execution, .limit = 8 }, null);
    defer page.deinit();
    return page.entries.len;
}

fn failEvent(_: ?*anyopaque, _: *Tx, _: waits.Fact) waits.Error!void {
    return error.SinkFailed;
}

fn ignore(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}
fn ignoreLease(_: ?*anyopaque, _: *Tx, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) Error!void {}

const Retry = struct {
    io: Io,
    waiting: Io.Event = .unset,

    fn observe(context: ?*anyopaque, event: db.WriteObserver.Event, err: Error) void {
        const retry: *Retry = @ptrCast(@alignCast(context orelse return));
        if (event == .retry and err == error.Busy) retry.waiting.set(retry.io);
    }
};

const Hold = struct {
    store: approval.Store,
    request: approval.Request,
    finish: enum { await_release, rollback } = .await_release,
    completed: Io.Event = .unset,
    release: Io.Event = .unset,
    staged: bool = false,
    pid: ?i64 = null,

    fn run(hold: *Hold) Error!void {
        return hold.store.waits.writer.write(.{ .context = hold, .run = settle });
    }

    fn settle(context: ?*anyopaque, tx: *Tx) Error!void {
        const hold: *Hold = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const scoped = hold.store.inTransaction(tx) catch return error.InvalidTransaction;
        var staged = scoped.deferredDoneIfWaiting(tx.writer.allocator, hold.request) catch return error.InvalidTransaction;
        defer staged.deinit();
        var row = scoped.waits.deferred(tx.writer.allocator, hold.request.address) catch return error.InvalidTransaction;
        defer row.deinit();
        if (staged.value != .completed or row.value == null) return error.Schema;
        hold.staged = true;
        if (hold.finish == .rollback) return error.Canceled;
        if (tx.writer.client.dialect == .postgres) {
            _ = try tx.execute("SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &hold.pid, .row = integer });
            if (hold.pid == null) return error.Schema;
        }
        hold.completed.set(tx.writer.io);
        hold.release.waitTimeout(tx.writer.io, timeout) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => return error.DatabaseIo,
        };
    }
};

fn compete(primary: *db.DurableWriter, peer: *db.DurableWriter, probe: union(enum) { sqlite: *Retry, postgres: db.SqlClient }) !void {
    const io = primary.io;
    const allocator = primary.allocator;
    var first: Fixture = .{ .stamp = 742 };
    var second: Fixture = .{ .stamp = 743 };
    var events = first.events(primary);
    var peer_events = second.events(peer);
    const winner = first.store(primary, &events);
    const loser = second.store(peer, &peer_events);
    const address: deferred.Address = .{ .flow_name = flow, .execution_id = "approval-competing", .deferred_name = "WaitFor/race#1" };
    const token = try address.encode(allocator);
    defer allocator.free(token);
    try first.create(primary, address.execution_id, waiting_state);
    try park(primary, address.execution_id, "suspended", "approval", token);
    var hold: Hold = .{ .store = winner, .request = command(address, token, exit) };
    var active = try io.concurrent(Hold.run, .{&hold});
    defer finish(active.cancel(io));
    try hold.completed.waitTimeout(io, timeout);
    var pending = try io.concurrent(approval.Store.deferredDoneIfWaiting, .{ loser, allocator, command(address, token, next_exit) });
    var settled = false;
    defer if (!settled) drop(pending.cancel(io));
    switch (probe) {
        .sqlite => |retry| try retry.waiting.waitTimeout(io, timeout),
        .postgres => |inspector| try blocked(primary, inspector, hold.pid.?),
    }
    hold.release.set(io);
    try active.await(io);
    const receipt = pending.await(io);
    settled = true;
    var repeated = try receipt;
    defer repeated.deinit();
    try testing.expect(repeated.value == .existing);
    try testing.expectEqualStrings(exit, repeated.value.existing.row.exit_json);
    try testing.expectEqualStrings(metadata, repeated.value.existing.row.metadata_json.?);
    try testing.expectEqual(@as(i64, 742), repeated.value.existing.row.completed_at_ms);
    try testing.expectEqual(@as(usize, 1), try factCount(events.store, address.execution_id));
}

fn staleWhileRowLocked(primary: *db.DurableWriter, peer: *db.DurableWriter, inspector: db.SqlClient) !void {
    const io = primary.io;
    const allocator = primary.allocator;
    var fixture: Fixture = .{ .stamp = 744 };
    var events = fixture.events(peer);
    const store = fixture.store(peer, &events);
    const address: deferred.Address = .{ .flow_name = flow, .execution_id = "approval-row-lock", .deferred_name = "WaitFor/race#1" };
    const token = try address.encode(allocator);
    defer allocator.free(token);
    var next = address;
    next.deferred_name = "WaitFor/race#2";
    const next_token = try next.encode(allocator);
    defer allocator.free(next_token);
    try fixture.create(primary, address.execution_id, waiting_state);
    try park(primary, address.execution_id, "suspended", "approval", token);
    var pid: ?i64 = null;
    _ = try primary.client.execute(allocator, io, "SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &pid, .row = integer });
    var hold: HeldReplacement = .{ .writer = primary, .execution = address.execution_id, .token = next_token };
    var active = try io.concurrent(HeldReplacement.run, .{&hold});
    defer finish(active.cancel(io));
    try hold.updated.waitTimeout(io, timeout);
    const input = command(address, token, exit);
    var pending = try io.concurrent(approval.Store.deferredDoneIfWaiting, .{ store, allocator, input });
    var settled = false;
    defer if (!settled) drop(pending.cancel(io));
    try blocked(primary, inspector, pid orelse return error.Schema);
    hold.release.set(io);
    try active.await(io);
    const receipt = pending.await(io);
    settled = true;
    var result = try receipt;
    defer result.deinit();
    try testing.expect(result.value == .not_waiting);
    try empty(store.waits, input.address);
    try testing.expectEqual(@as(usize, 0), fixture.samples);
    try testing.expectEqual(@as(usize, 0), try factCount(events.store, address.execution_id));
    try expectParked(peer, address.execution_id, next_token);
}

// A standalone driver call takes the row lock without the native writer's advisory lock.
const HeldReplacement = struct {
    writer: *db.DurableWriter,
    execution: []const u8,
    token: []const u8,
    updated: Io.Event = .unset,
    release: Io.Event = .unset,

    fn run(hold: *HeldReplacement) Error!void {
        _ = try hold.writer.client.execute(hold.writer.allocator, hold.writer.io, "UPDATE flows_runs SET waiting_token=$2 WHERE run_id=$1 RETURNING 1", &.{ .{ .text = hold.execution }, .{ .text = hold.token } }, .{ .context = hold, .row = wait });
    }

    fn wait(context: ?*anyopaque, fields: []const db.Field) Error!void {
        const hold: *HeldReplacement = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
        const io = hold.writer.io;
        hold.updated.set(io);
        hold.release.waitTimeout(io, timeout) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => return error.DatabaseIo,
        };
    }
};

fn blocked(writer: *db.DurableWriter, inspector: db.SqlClient, pid: i64) !void {
    const io = writer.io;
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(4) });
    while (true) {
        var found: ?i64 = null;
        _ = try inspector.execute(writer.allocator, io, "SELECT count(*) FROM pg_catalog.pg_stat_activity a WHERE $1::integer=ANY(pg_catalog.pg_blocking_pids(a.pid))", &.{.{ .integer = pid }}, .{ .context = &found, .row = integer });
        if (found == 1) return;
        if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.CompetingWriterDidNotWait;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
}

fn integer(context: ?*anyopaque, fields: []const db.Field) Error!void {
    const result: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (result.* != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
    result.* = fields[0].value.integer;
}

fn drop(result: approval.Error!waits.Owned(approval.Outcome)) void {
    if (result) |owned| {
        var receipt = owned;
        receipt.deinit();
    } else |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("approval fixture pending: {s}", .{@errorName(err)}),
    }
}

fn finish(result: Error!void) void {
    result catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("approval fixture active: {s}", .{@errorName(err)}),
    };
}
