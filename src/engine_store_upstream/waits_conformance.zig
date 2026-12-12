//! Operational wait semantics against the migrated SQLite and PostgreSQL schema.
const std = @import("std");
const db = @import("../database.zig");
const native = @import("waits.zig");
const runs = @import("../run_store_upstream.zig");
const journal = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const crypto = @import("../crypto.zig");
const sleep = @import("../flow_sleep.zig");
const sleep_sql = @import("../flow_sleep_sql.zig");
const wait_for = @import("../flow_wait_for.zig");
const wait_for_sql = @import("../flow_wait_for_sql.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Error = db.DatabaseError;
const testing = std.testing;
const owner: runs.OwnerId = .{ .host_id = "fixture-host", .pid = 34, .nonce = "live-waits" };
const remote: runs.OwnerId = .{ .host_id = "other-host", .pid = 35, .nonce = "other-waits" };
const execution = "wait-🧪";
const deferred: native.DeferredAddress = .{ .flow_name = "Fixture", .execution_id = execution, .deferred_name = "WaitFor/fixture" };
const timer: native.ClockAddress = .{ .flow_name = "Fixture", .execution_id = execution, .clock_name = "nap" };

pub fn run(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var time: i64 = 1000;
    const clock: runs.Clock = .{ .context = &time, .now_ms = now };
    const run_store: runs.Store = .{
        .writer = writer,
        .clock = clock,
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignoreLease },
    };
    try running(run_store, execution);
    try running(run_store, "terminal-waits");
    const sink: native.Journal = .{
        .store = .{ .writer = writer, .consensus = .sql },
        .source_id = "fixture-waits",
        .services = .{ .clock = .{ .context = &time, .now = nowJournal }, .redactor = .structural, .digest = .standard },
    };
    const store: native.Store = .{ .writer = writer, .digest = .standard, .clock = clock, .events = sink.sink() };
    try checkDeferred(allocator, store, sink.store);
    try checkClocks(allocator, store, run_store, &time, sink.store);
    try checkSleep(allocator, store, run_store, &time, sink.store);
    try checkWaitFor(allocator, store, run_store, &time, sink.store);
    var state: Scoped = .{ .store = store, .allocator = allocator };
    try testing.expectError(error.Canceled, writer.write(.{ .context = &state, .run = Scoped.attempt }));
    try testing.expect(state.saw_row);
    var after = try store.deferred(allocator, Scoped.address);
    defer after.deinit();
    try testing.expect(after.value == null);
    try testing.expectEqual(@as(usize, 0), try countFact(allocator, sink.store, "wait-rollback", "flows.engine.deferred-completed"));
}

fn checkWaitFor(allocator: Allocator, store: native.Store, run_store: runs.Store, time: *i64, sink: native_journal.Store) !void {
    const id = "authored-event";
    try testing.expectEqual(.created, try run_store.apply(id, .{ .create = "{\"flowName\":\"Fixture\"}" }));
    const owned_run = try run_store.apply(id, .{ .claim_and_own = .{ .claim = .{
        .expected = .{},
        .claimant = owner,
        .now_ms = 1200,
    } } });
    try testing.expect(owned_run.claim_and_own == .activated);
    time.* = 1200;
    const io = store.writer.io;
    const invocation: wait_for.Invocation = .{ .flow = "Fixture", .execution = id };
    var binding: wait_for_sql.Store = .{ .waits = store, .owner = owner };
    var waiting = try wait_for.drive(allocator, io, binding.port(), invocation, .{ .name = "review" });
    defer waiting.deinit(allocator);
    try testing.expectEqualStrings("event", waiting.waiting.reason);
    const token = waiting.waiting.token;
    const address: native.DeferredAddress = .{ .flow_name = "Fixture", .execution_id = id, .deferred_name = "WaitFor/review" };
    var completion = try store.apply(allocator, .{ .complete_deferred = .{
        .address = address,
        .exit_json = "{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":null}",
        .completed_at_ms = 1201,
    } });
    defer completion.deinit();
    try testing.expect(completion.value.complete_deferred == .completed);
    time.* = 1202;
    binding.owner = remote;
    try testing.expectError(error.FenceLost, wait_for.drive(allocator, io, binding.port(), invocation, .{ .token = token }));
    binding.owner = owner;
    var settled = try wait_for.drive(allocator, io, binding.port(), invocation, .{ .token = token });
    defer settled.deinit(allocator);
    try testing.expect(settled.settled.value.success.? == .null);
    time.* = 1203;
    var replay = try wait_for.drive(allocator, io, binding.port(), invocation, .{ .name = "review" });
    defer replay.deinit(allocator);
    try testing.expect(replay.settled.value.success.? == .null);
    var seen = try store.deferred(allocator, address);
    defer seen.deinit();
    try testing.expectEqual(@as(?i64, 1202), seen.value.?.consumed_at_ms);
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, id, "flows.engine.deferred-consumed"));

    var invalid_address = address;
    invalid_address.deferred_name = "WaitFor/invalid";
    var invalid = try store.apply(allocator, .{ .complete_deferred = .{
        .address = invalid_address,
        .exit_json = "{\"_id\":\"Exit\",\"_tag\":\"Success\"}",
        .completed_at_ms = 1203,
    } });
    defer invalid.deinit();
    try testing.expectError(error.InvalidWaitState, wait_for.drive(allocator, io, binding.port(), invocation, .{ .name = "invalid" }));
    var unseen = try store.deferred(allocator, invalid_address);
    defer unseen.deinit();
    try testing.expectEqual(@as(?i64, null), unseen.value.?.consumed_at_ms);
}

fn checkSleep(allocator: Allocator, store: native.Store, run_store: runs.Store, time: *i64, sink: native_journal.Store) !void {
    const id = "authored-sleep";
    try testing.expectEqual(.created, try run_store.apply(id, .{ .create = "{\"flowName\":\"Fixture\"}" }));
    const owned_run = try run_store.apply(id, .{ .claim_and_own = .{ .claim = .{
        .expected = .{},
        .claimant = owner,
        .now_ms = 1100,
    } } });
    try testing.expect(owned_run.claim_and_own == .activated);
    const io = store.writer.io;
    const clock: sleep.Clock = .{ .context = time, .now_ms = nowSleep };
    var invocation: sleep.Invocation = .{ .flow = "Fixture", .execution = id, .key = "first" };
    var timers: sleep_sql.Store = .{ .waits = store, .owner = remote };
    time.* = 1100;
    try testing.expectError(error.FenceLost, sleep.drive(allocator, io, clock, timers.timer(), invocation, .{ .millis = 0.25 }));
    timers.owner = owner;
    invocation.flow = "Other";
    try testing.expectError(error.FenceLost, sleep.drive(allocator, io, clock, timers.timer(), invocation, .{ .millis = 0.25 }));
    invocation.flow = "Fixture";
    const first = try sleep.drive(allocator, io, clock, timers.timer(), invocation, .{ .millis = 10.25 });
    try testing.expectEqual(@as(i64, 1111), first.waiting.wake_at_ms);
    time.* = 1110;
    const replay = try sleep.drive(allocator, io, clock, timers.timer(), invocation, .{ .millis = 10.25 });
    try testing.expectEqualDeep(first, replay);
    time.* = 1111;
    try testing.expectEqual(.finished, try sleep.drive(allocator, io, clock, timers.timer(), invocation, .{ .millis = 10.25 }));
    time.* = 1112;
    try testing.expectEqual(.finished, try sleep.drive(allocator, io, clock, timers.timer(), invocation, .{ .millis = 10.25 }));
    var receipt = try store.deferred(allocator, .{
        .execution_id = id,
        .flow_name = "Fixture",
        .deferred_name = "DurableClock/Sleep/first",
    });
    defer receipt.deinit();
    try testing.expectEqualStrings("{\"_id\":\"Exit\",\"_tag\":\"Success\"}", receipt.value.?.exit_json);
    try testing.expectEqual(@as(?i64, 1111), receipt.value.?.consumed_at_ms);
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, id, "flows.engine.deferred-completed"));
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, id, "flows.engine.deferred-consumed"));
    invocation.key = "second";
    const second = try sleep.drive(allocator, io, clock, timers.timer(), invocation, .{ .millis = 10.25 });
    try testing.expectEqual(@as(i64, 1123), second.waiting.wake_at_ms);
}

fn checkDeferred(allocator: Allocator, store: native.Store, sink: native_journal.Store) !void {
    const unknown: native.DeferredAddress = .{ .flow_name = "Fixture", .execution_id = "wait-unknown", .deferred_name = "foo" };
    var missing = try store.apply(allocator, .{ .complete_deferred = .{ .address = unknown, .exit_json = "true", .completed_at_ms = 1000 } });
    defer missing.deinit();
    try testing.expect(missing.value.complete_deferred == .not_found);
    try testing.expectError(error.InvalidWait, store.apply(allocator, .{ .complete_deferred = .{ .address = deferred, .exit_json = "{", .completed_at_ms = 1000 } }));
    const failed = "{ \"_id\": \"Exit\", \"_tag\": \"Failure\", \"cause\": {\"failures\":[{\"_tag\":\"Fail\",\"error\":\"fixture\"},{\"_tag\":\"Die\",\"defect\":42},{\"_tag\":\"Interrupt\",\"fiberId\":9},{\"_tag\":\"Ignored\"}]}}";
    const metadata = "{ \"fixtureKey\": \"secret-fixture-only\" }";
    var first = try store.apply(allocator, .{ .complete_deferred = .{ .address = deferred, .exit_json = failed, .metadata_json = metadata, .completed_at_ms = 1001 } });
    defer first.deinit();
    try testing.expect(first.value.complete_deferred == .completed);
    const winning = first.value.complete_deferred.completed;
    try testing.expectEqualStrings(failed, winning.row.exit_json);
    try testing.expectEqualStrings(metadata, winning.row.metadata_json.?);
    try testing.expectEqual(try crypto.Digest.standard.digest(failed), winning.digest.exit);
    try testing.expectEqual(try crypto.Digest.standard.digest(metadata), winning.digest.metadata.?);
    var parsed = try winning.row.decodeExit(allocator);
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 3), parsed.value.failure.len);
    try testing.expectEqualStrings("fixture", parsed.value.failure[0].fail.?.string);
    try testing.expectEqual(@as(i64, 42), parsed.value.failure[1].die.?.integer);
    try testing.expectEqual(@as(i64, 9), parsed.value.failure[2].interrupt.?.integer);

    var ready = try store.completedDeferreds(allocator, .{ .flow_name = "Fixture", .execution_id = execution });
    defer ready.deinit();
    try testing.expectEqual(@as(usize, 1), ready.value.rows.len);
    try testing.expectEqualStrings(deferred.deferred_name, ready.value.rows[0].deferred_name);
    try testing.expect(try store.hasDueWake(execution, 0));
    var replay = try store.apply(allocator, .{ .complete_deferred = .{ .address = deferred, .exit_json = "false", .completed_at_ms = 9000 } });
    defer replay.deinit();
    try testing.expect(replay.value.complete_deferred == .existing);
    try testing.expectEqualDeep(winning, replay.value.complete_deferred.existing);
    var consumed = try store.apply(allocator, .{ .consume_deferred = .{ .address = deferred, .at_ms = 1100 } });
    defer consumed.deinit();
    try testing.expect(consumed.value.consume_deferred);
    var ignored = try store.apply(allocator, .{ .consume_deferred = .{ .address = deferred, .at_ms = 1101 } });
    defer ignored.deinit();
    try testing.expect(!ignored.value.consume_deferred);
    var stored = try store.deferred(allocator, deferred);
    defer stored.deinit();
    try testing.expectEqual(@as(?i64, 1100), stored.value.?.consumed_at_ms);
    try testing.expectEqualStrings(failed, stored.value.?.exit_json);
    try testing.expect(!try store.hasDueWake(execution, 0));
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, execution, "flows.engine.deferred-completed"));
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, execution, "flows.engine.deferred-consumed"));
    var page = try sink.entries(allocator, .{ .run_id = execution, .limit = 8 }, null);
    defer page.deinit();
    try testing.expectEqualStrings("fixture-waits:deferred:[\"Fixture\",\"wait-🧪\",\"WaitFor/fixture\"]", page.entries[0].source_id);
    try testing.expect(std.mem.indexOf(u8, page.entries[0].payload_json, "secret-fixture-only") == null);
    try testing.expect(std.mem.indexOf(u8, page.entries[0].payload_json, &winning.digest.exit) != null);
}

fn checkClocks(allocator: Allocator, store: native.Store, run_store: runs.Store, time: *i64, sink: native_journal.Store) !void {
    try testing.expectError(error.FenceLost, store.apply(allocator, .{ .schedule_after = .{
        .address = timer,
        .deferred_name = "DurableClock/nap",
        .delay_ms = 50,
        .owner = remote,
    } }));
    var scheduled = try store.apply(allocator, .{ .schedule_after = .{
        .address = timer,
        .deferred_name = "DurableClock/nap",
        .delay_ms = 50,
        .owner = owner,
    } });
    defer scheduled.deinit();
    try testing.expectEqual(@as(i64, 1050), scheduled.value.schedule_clock.scheduled.due_at_ms);
    var repeated = try store.apply(allocator, .{ .schedule_after = .{
        .address = timer,
        .deferred_name = "losing-name",
        .delay_ms = 1000,
        .owner = remote,
    } });
    defer repeated.deinit();
    try testing.expectEqualDeep(scheduled.value.schedule_clock.scheduled, repeated.value.schedule_clock.existing);

    const old: native.ClockAddress = .{ .flow_name = "Fixture", .execution_id = "terminal-waits", .clock_name = "old" };
    var older = try store.apply(allocator, .{ .schedule_clock = .{ .row = .{
        .address = old,
        .deferred_name = "old-deferred",
        .due_at_ms = 1010,
    }, .owner = owner } });
    defer older.deinit();
    const released = try run_store.apply(old.execution_id, .{ .release = .{ .owner = owner, .to = .completed } });
    try testing.expect(released.release == .transitioned);

    var early = try store.dueClocks(allocator, 1049);
    defer early.deinit();
    try testing.expectEqual(@as(usize, 1), early.value.rows.len);
    try testing.expectEqualStrings("old", early.value.rows[0].address.clock_name);
    var pending = try store.pendingClocks(allocator, .{ .flow_name = "Fixture" });
    defer pending.deinit();
    try testing.expectEqual(@as(usize, 1), pending.value.rows.len);
    try testing.expectEqualStrings("nap", pending.value.rows[0].address.clock_name);
    try testing.expect(!try store.hasDueWake(execution, 1049));
    try testing.expect(try store.hasDueWake(execution, 1050));
    try testing.expect(try store.hasDueWake(old.execution_id, 1010));
    var capped = store;
    capped.limits.max_rows = 1;
    try testing.expectError(error.WaitLimitExceeded, capped.dueClocks(allocator, 1050));

    var not_due = try store.apply(allocator, .{ .fire_due_clock = timer });
    defer not_due.deinit();
    try testing.expect(not_due.value.fire_due_clock == .not_due);
    time.* = 1050;
    var emit = store.events.?;
    var faulted = store;
    faulted.events = .{ .context = &emit, .record = failClockPublication };
    try testing.expectError(error.SinkFailed, faulted.apply(allocator, .{ .fire_due_clock = timer }));
    var rolled_back = try store.clockRow(allocator, timer);
    defer rolled_back.deinit();
    try testing.expect(rolled_back.value.?.completed_at_ms == null);
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, execution, "flows.engine.deferred-completed"));
    var first = try store.apply(allocator, .{ .fire_due_clock = timer });
    defer first.deinit();
    try testing.expect(first.value.fire_due_clock == .fired);
    const fired = first.value.fire_due_clock.fired;
    try testing.expect(fired.ready == .completed and fired.clock == .completed);
    try testing.expectEqual(@as(?i64, 1050), fired.clock.completed.completed_at_ms);
    try testing.expectEqualStrings("{\"_id\":\"Exit\",\"_tag\":\"Success\"}", fired.ready.completed.row.exit_json);
    var result = try fired.ready.completed.row.decodeExit(allocator);
    defer result.deinit();
    try testing.expect(result.value == .success and result.value.success == null);
    var replay = try store.apply(allocator, .{ .fire_due_clock = timer });
    defer replay.deinit();
    try testing.expect(replay.value.fire_due_clock.fired.ready == .existing and replay.value.fire_due_clock.fired.clock == .already_completed);
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, execution, "flows.engine.clock-scheduled"));
    try testing.expectEqual(@as(usize, 1), try countFact(allocator, sink, execution, "flows.engine.clock-completed"));
    try testing.expectEqual(@as(usize, 2), try countFact(allocator, sink, execution, "flows.engine.deferred-completed"));

    var closed = try store.apply(allocator, .{ .complete_run_clocks = .{ .execution_id = old.execution_id, .at_ms = 1100 } });
    defer closed.deinit();
    try testing.expectEqual(@as(usize, 1), closed.value.complete_run_clocks.len);
    try testing.expectEqualStrings("old", closed.value.complete_run_clocks[0].address.clock_name);
    try testing.expect(!try store.hasDueWake(old.execution_id, 2010));
    var stopped = try store.clockRow(allocator, old);
    defer stopped.deinit();
    try testing.expectEqual(@as(?i64, 1100), stopped.value.?.completed_at_ms);

    const rollback_exe = "wait-rollback";
    try running(run_store, rollback_exe);
    var rejected = store;
    rejected.events = .{ .context = null, .record = failPublication };
    try testing.expectError(error.SinkFailed, rejected.apply(allocator, .{ .complete_deferred = .{
        .address = Scoped.address,
        .exit_json = "null",
        .completed_at_ms = 1050,
    } }));
    var absent = try store.deferred(allocator, Scoped.address);
    defer absent.deinit();
    try testing.expect(absent.value == null);
}

const Scoped = struct {
    store: native.Store,
    allocator: Allocator,
    saw_row: bool = false,

    const address: native.DeferredAddress = .{ .flow_name = "Fixture", .execution_id = "wait-rollback", .deferred_name = "waiting" };

    fn attempt(context: ?*anyopaque, tx: *Tx) Error!void {
        const scoped: *Scoped = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const store = scoped.store.inTransaction(tx) catch return error.InvalidTransaction;
        var completed = store.apply(scoped.allocator, .{ .complete_deferred = .{ .address = address, .exit_json = "null", .completed_at_ms = 1051 } }) catch return error.InvalidTransaction;
        defer completed.deinit();
        var read = store.deferred(scoped.allocator, address) catch return error.InvalidTransaction;
        defer read.deinit();
        if (completed.value.complete_deferred != .completed or read.value == null) return error.Schema;
        scoped.saw_row = true;
        return error.Canceled;
    }
};

fn running(store: runs.Store, execution_id: []const u8) !void {
    try testing.expectEqual(.created, try store.apply(execution_id, .{ .create = "{}" }));
    const opened = try store.apply(execution_id, .{ .claim_and_own = .{ .claim = .{
        .expected = .{},
        .claimant = owner,
        .now_ms = 1000,
    } } });
    try testing.expect(opened.claim_and_own == .activated);
}

fn countFact(allocator: Allocator, sink: native_journal.Store, execution_id: []const u8, tag: []const u8) !usize {
    var page = try sink.entries(allocator, .{ .run_id = execution_id, .limit = 16 }, null);
    defer page.deinit();
    var count: usize = 0;
    for (page.entries) |entry| {
        if (std.mem.eql(u8, entry.event_type, tag)) count += 1;
    }
    return count;
}

fn failPublication(_: ?*anyopaque, _: *Tx, _: native.Fact) native.Error!void {
    return error.SinkFailed;
}

fn failClockPublication(context: ?*anyopaque, tx: *Tx, fact: native.Fact) native.Error!void {
    if (fact == .clock_completed) return error.SinkFailed;
    const original: *const native.EventSink = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    return original.record(original.context, tx, fact);
}

fn now(context: ?*anyopaque, io: std.Io) runs.RunStoreError!i64 {
    try io.checkCancel();
    const millis: *const i64 = @ptrCast(@alignCast(context orelse return error.InvalidRun));
    return millis.*;
}

fn nowJournal(context: ?*anyopaque, io: std.Io) journal.JournalError!u64 {
    return @intCast(now(context, io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.InvalidEvent,
    });
}

fn nowSleep(context: ?*anyopaque, io: std.Io) sleep.Clock.Error!i64 {
    return now(context, io) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        else => error.InvalidClock,
    };
}

fn ignoreLease(_: ?*anyopaque, _: *Tx, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: runs.OwnerId, _: ?i64) Error!void {}
