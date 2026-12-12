//! Authored HumanTask turns on the pinned SQLite and PostgreSQL schema.
const std = @import("std");
const approval = @import("approval.zig");
const native = @import("human_turn.zig");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const human = @import("../human_task.zig");
const runtime = @import("../human_task_runtime.zig");
const journal = @import("../journal.zig");
const provenance = @import("provenance.zig");
const runs = @import("../run_store_upstream.zig");
const sealed = @import("sealed_rejection.zig");
const waits = @import("waits.zig");

const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const flow = "Turn fixture";
const state = "{\"version\":1,\"flowName\":\"Turn fixture\",\"payload\":{\"fixture\":true}}";
const actor: runs.OwnerId = .{ .host_id = "turn-fixture", .pid = 45, .nonce = "initial" };
const reopened: runs.OwnerId = .{ .host_id = "turn-fixture", .pid = 46, .nonce = "reopened" };
const initial_time = 9_000;

pub fn verify(writer: *db.DurableWriter) !void {
    var harness: Harness = .{};
    try checkReask(&harness, writer, writer, "turn-reask");
    try checkRace(&harness, writer);
    try checkRollback(&harness, writer);
}

pub fn verifyReopen(primary: *db.DurableWriter, peer: *db.DurableWriter) !void {
    var harness: Harness = .{};
    try checkReask(&harness, primary, peer, "turn-reopened");
}

pub fn verifySqliteFile(allocator: Allocator, io: Io, library: *const sqlite.Library, path: [:0]const u8) !void {
    {
        var first = try sqlite.Connection.open(library, io, path, .{ .no_follow = true });
        defer first.close() catch |err| std.log.err("turn fixture SQLite close: {s}", .{@errorName(err)});
        var second = try sqlite.Connection.open(library, io, path, .{ .no_follow = true, .create = false });
        defer second.close() catch |err| std.log.err("turn fixture second SQLite close: {s}", .{@errorName(err)});
        var primary: db.DurableWriter = .{ .client = first.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
        var peer: db.DurableWriter = .{ .client = second.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
        _ = try primary.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
        _ = try peer.client.execute(allocator, io, "PRAGMA foreign_keys=ON", &.{}, null);
        var migrated = try @import("migrations.zig").run(allocator, &primary, .{});
        defer migrated.deinit();
        try verifyReopen(&primary, &peer);
    }
    var restored = try sqlite.Connection.open(library, io, path, .{ .no_follow = true, .create = false });
    defer restored.close() catch |err| std.log.err("turn fixture reopen close: {s}", .{@errorName(err)});
    var reader: db.DurableWriter = .{ .client = restored.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    var fresh: Harness = .{};
    try expectTerminal(fresh.store(&reader), "turn-reopened", .completed, "\"value\":true");
    try expectJournal(fresh.store(&reader), "turn-reopened", "flows.engine.attempt-finished", 1);
}

fn checkReask(harness: *Harness, primary: *db.DurableWriter, peer: *db.DurableWriter, id: []const u8) !void {
    const allocator = primary.allocator;
    const first = harness.store(primary);
    const second = harness.store(peer);
    const initial = drive(id, actor, null, null);
    try create(first.runs, id);
    try claim(first.runs, id, actor);
    var started = try first.drive(allocator, primary.io, initial);
    defer started.deinit();
    try testing.expect(started.outcome == .waiting);
    const original = started.outcome.waiting;
    try expectPark(second, id, original, initial_time);

    const guessed = try (@import("../durable_deferred.zig").Address{
        .flow_name = flow,
        .execution_id = id,
        .deferred_name = "WaitFor/release#2",
    }).encode(allocator);
    defer allocator.free(guessed);
    try answer(harness, peer, guessed, .{ .bool = true }, false);
    try answer(harness, peer, original.token, .{ .string = "maybe" }, true);
    try claim(second.runs, id, reopened);
    try testing.expectError(error.FenceLost, first.drive(allocator, primary.io, initial));
    const redrive = drive(id, reopened, null, null);
    var pending = try second.drive(allocator, peer.io, redrive);
    defer pending.deinit();
    try testing.expect(pending.outcome == .waiting);
    try testing.expectEqualStrings(guessed, pending.outcome.waiting.token);
    try expectPark(first, id, pending.outcome.waiting, initial_time);
    try answer(harness, primary, original.token, .{ .bool = true }, false);
    try expectJournal(first, id, "flows.engine.attempt-finished", 1);
    try expectJournal(first, id, "flows.engine.run-decision", 3);

    try answer(harness, primary, guessed, .{ .bool = true }, true);
    try claim(first.runs, id, actor);
    const complete = drive(id, actor, null, harness.terminal());
    var done = try first.drive(allocator, primary.io, complete);
    defer done.deinit();
    try testing.expect(done.outcome == .answered and done.outcome.answered.bool);
    try expectTerminal(second, id, .completed, "\"value\":true");
    try answer(harness, peer, guessed, .{ .bool = false }, false);
    try testing.expectError(error.FenceLost, second.drive(allocator, peer.io, complete));
    try expectJournal(second, id, "flows.engine.attempt-finished", 1);
    try expectJournal(second, id, "flows.engine.run-decision", 5);
}

fn checkRace(harness: *Harness, writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const store = harness.store(writer);
    const id = "turn-race";
    const deadline: i64 = harness.time + 25;
    try create(store.runs, id);
    try claim(store.runs, id, actor);
    const timed = drive(id, actor, 25, null);
    var waiting = try store.drive(allocator, writer.io, timed);
    defer waiting.deinit();
    try testing.expect(waiting.outcome == .waiting);
    try answer(harness, writer, waiting.outcome.waiting.token, .{ .bool = true }, true);
    harness.time = deadline;
    var journal_sink = harness.waitEvents(writer);
    const wait_store = harness.waitsStore(writer, &journal_sink);
    const timer: waits.ClockAddress = .{ .flow_name = flow, .execution_id = id, .clock_name = "HumanTask/release/timeout" };
    var fire = try wait_store.apply(allocator, .{ .fire_due_clock = timer });
    defer fire.deinit();
    try testing.expect(fire.value.fire_due_clock == .fired);
    try claim(store.runs, id, reopened);

    const reserve: waits.ClockAddress = .{ .flow_name = flow, .execution_id = id, .clock_name = "fixture-reserve" };
    var reserved = try wait_store.apply(allocator, .{ .schedule_clock = .{ .owner = reopened, .row = .{
        .address = reserve,
        .deferred_name = "DurableClock/fixture-reserve",
        .due_at_ms = deadline + 100,
    } } });
    defer reserved.deinit();
    try testing.expect(reserved.value.schedule_clock == .scheduled);

    const before = harness.calls;
    harness.first = .timeout;
    const resumed = drive(id, reopened, 25, null);
    var chosen = try store.drive(allocator, writer.io, resumed);
    defer chosen.deinit();
    try testing.expect(chosen.outcome == .failed and chosen.outcome.failed.code == .timeout);
    try expectNoWait(writer, id);
    try testing.expectEqual(before + 1, harness.calls);
    try testing.expectEqual(@as(?i64, deadline), harness.tie_due);
    var raw = try wait_store.deferred(allocator, .{ .flow_name = flow, .execution_id = id, .deferred_name = "raceAll/HumanTask/release#1" });
    defer raw.deinit();
    try testing.expectEqualStrings("{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":{\"_tag\":\"timeout\"}}", raw.value.?.exit_json);

    harness.first = .answered;
    const complete = drive(id, reopened, 25, harness.terminal());
    harness.fail_facts = true;
    try testing.expectError(error.DatabaseIo, store.drive(allocator, writer.io, complete));
    harness.fail_facts = false;
    var still_running = try store.runs.get(allocator, id);
    defer still_running.deinit();
    try testing.expect(still_running.row.snapshot.status == .running and still_running.row.snapshot.owner.?.eql(reopened));
    var still_armed = try wait_store.clockRow(allocator, reserve);
    defer still_armed.deinit();
    try testing.expect(still_armed.value.?.completed_at_ms == null);
    var replayed = try store.drive(allocator, writer.io, complete);
    defer replayed.deinit();
    try testing.expect(replayed.outcome == .failed and replayed.outcome.failed.code == .timeout);
    try testing.expectEqual(before + 1, harness.calls);
    try expectTerminal(store, id, .failed, "\"code\":\"timeout\"");
    var closed = try wait_store.clockRow(allocator, reserve);
    defer closed.deinit();
    try testing.expectEqual(@as(?i64, deadline), closed.value.?.completed_at_ms);
}

fn checkRollback(harness: *Harness, writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const id = "turn-rollback";
    const store = harness.store(writer);
    try create(store.runs, id);
    try claim(store.runs, id, actor);
    const input = drive(id, actor, 25, null);
    harness.fail_facts = true;
    try testing.expectError(error.DatabaseIo, store.drive(allocator, writer.io, input));
    harness.fail_facts = false;
    try expectUnchanged(store, writer, id);
    var outer: Rollback = .{ .store = store, .input = input };
    try testing.expectError(error.Canceled, writer.write(.{ .context = &outer, .run = Rollback.apply }));
    try expectUnchanged(store, writer, id);

    var sink = harness.waitEvents(writer);
    const wait_store = harness.waitsStore(writer, &sink);
    var absent = try wait_store.clockRow(allocator, .{ .flow_name = flow, .execution_id = id, .clock_name = "HumanTask/release/timeout" });
    defer absent.deinit();
    try testing.expect(absent.value == null);
    _ = try store.runs.apply(id, .{ .request_cancel = harness.time });
    try testing.expectError(error.CancelRequested, store.drive(allocator, writer.io, input));
    try expectUnchanged(store, writer, id);
}

const Rollback = struct {
    store: native.Store,
    input: native.Drive,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Rollback = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        var staged = op.store.driveInTransaction(tx, tx.writer.allocator, tx.writer.io, op.input) catch return error.InvalidStatement;
        defer staged.deinit();
        if (staged.outcome != .waiting) return error.InvalidStatement;
        return error.Canceled;
    }
};

const Harness = struct {
    time: i64 = initial_time,
    calls: usize = 0,
    tie_due: ?i64 = null,
    first: @import("human_attempt.zig").Branch = .answered,
    fail_facts: bool = false,

    fn store(harness: *Harness, writer: *db.DurableWriter) native.Store {
        const sink = harness.waitEvents(writer);
        const clock: runs.Clock = .{ .context = harness, .now_ms = now };
        return .{
            .runs = .{ .writer = writer, .consensus = .sql, .clock = clock, .transitions = .none },
            .dispatcher = .{ .store = .{ .journal_store = sink.store, .source_id = sink.source_id, .services = sink.services, .clock = clock, .consensus = .sql }, .coordinates = .{ .context = null, .resolve = coordinates } },
            .facts = .{ .context = harness, .project = fact },
            .arbiter = .{ .context = harness, .choose = choose },
        };
    }

    fn waitEvents(harness: *Harness, writer: *db.DurableWriter) waits.Journal {
        return .{ .store = .{ .writer = writer, .consensus = .sql }, .source_id = "human-turn-fixture", .services = .{
            .clock = .{ .context = harness, .now = journalTime },
            .redactor = .structural,
            .digest = .standard,
        } };
    }

    fn waitsStore(harness: *Harness, writer: *db.DurableWriter, sink: *const waits.Journal) waits.Store {
        return .{ .writer = writer, .digest = .standard, .clock = .{ .context = harness, .now_ms = now }, .events = sink.sink() };
    }

    fn terminal(harness: *Harness) native.Terminal {
        return .{ .context = harness, .encode = encode, .after_transition = noChildren };
    }

    fn choose(context: ?*anyopaque, io: Io, evidence: native.BothReady) runtime.Port.Error!@import("human_attempt.zig").Branch {
        try io.checkCancel();
        const fixture: *Harness = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
        if (!std.mem.eql(u8, evidence.race_deferred, "raceAll/HumanTask/release#1")) return error.InvalidRunState;
        fixture.calls += 1;
        fixture.tie_due = evidence.due_at_ms;
        return fixture.first;
    }

    fn coordinates(_: ?*anyopaque, _: *Tx, _: Allocator, _: runtime.Rejection) @import("human_attempt.zig").Error!sealed.Coordinates {
        return .{ .ordinal = 13, .durable_attempt = 7, .site = "turn/fixture" };
    }

    fn fact(context: ?*anyopaque, _: *Tx, allocator: Allocator, row: runs.Row, baseline: provenance.Baseline) DbError!std.json.Value {
        const fixture: *const Harness = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fixture.fail_facts) return error.DatabaseIo;
        return provenance.object(allocator, &.{
            .{ "version", .{ .integer = 1 } }, .{ "baseline", .{ .string = @tagName(baseline) } },
            .{ "observation", try provenance.object(allocator, &.{
                .{ "executionId", .{ .string = row.run_id } }, .{ "status", .{ .string = @tagName(row.snapshot.status) } },
            }) },
        });
    }

    fn encode(_: ?*anyopaque, allocator: Allocator, io: Io, result: native.Completion) native.Error!native.EncodedCompletion {
        try io.checkCancel();
        const exit = switch (result) {
            .answered => |value| try provenance.object(allocator, &.{ .{ "_tag", .{ .string = "Success" } }, .{ "value", value } }),
            .failed => |failure| try failureExit(allocator, failure),
        };
        return .{ .status = if (result == .answered) .completed else .failed, .result = try provenance.object(allocator, &.{
            .{ "_tag", .{ .string = "Complete" } }, .{ "exit", exit },
        }) };
    }

    fn failureExit(allocator: Allocator, failure: human.HumanTaskFailed) native.Error!std.json.Value {
        var values = try std.json.Array.initCapacity(allocator, 1);
        var rejections = try std.json.Array.initCapacity(allocator, failure.rejections.len);
        for (failure.rejections) |rejection| try rejections.append(.{ .string = rejection });
        try values.append(try provenance.object(allocator, &.{
            .{ "_tag", .{ .string = "Fail" } },
            .{ "error", try provenance.object(allocator, &.{
                .{ "_tag", .{ .string = human.HumanTaskFailed.tag } }, .{ "code", .{ .string = @tagName(failure.code) } },
                .{ "task", .{ .string = failure.task } },              .{ "attempts", .{ .integer = @intCast(failure.attempts) } },
                .{ "rejections", .{ .array = rejections } },           .{ "message", .{ .string = failure.message } },
            }) },
        }));
        return provenance.object(allocator, &.{ .{ "_tag", .{ .string = "Failure" } }, .{ "cause", .{ .array = values } } });
    }

    fn noChildren(_: ?*anyopaque, _: *Tx, _: Allocator, _: []const u8) native.Error!void {}

    fn now(context: ?*anyopaque, io: Io) runs.RunStoreError!i64 {
        try io.checkCancel();
        const harness: *const Harness = @ptrCast(@alignCast(context orelse return error.PersistenceFailed));
        return harness.time;
    }

    fn journalTime(context: ?*anyopaque, io: Io) journal.JournalError!u64 {
        return @intCast(now(context, io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.SinkFailed,
        });
    }
};

fn drive(id: []const u8, owner: runs.OwnerId, timeout: ?f64, terminal: ?native.Terminal) native.Drive {
    return .{ .owner = owner, .terminal = terminal, .invocation = .{ .flow = flow, .execution = id, .task = .{
        .name = "release",
        .prompt = "Release?",
        .request = .{ .kind = .confirm },
        .max_attempts = 3,
        .timeout_ms = timeout,
    } } };
}

fn create(store: runs.Store, id: []const u8) !void {
    try testing.expectEqual(.created, try store.apply(id, .{ .create = state }));
}

fn claim(store: runs.Store, id: []const u8, owner: runs.OwnerId) !void {
    var current = try store.get(store.writer.allocator, id);
    defer current.deinit();
    const now = try store.clock.now_ms(store.clock.context, store.writer.io);
    const result = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = current.row.snapshot, .claimant = owner, .now_ms = now } } });
    try testing.expect(result.claim_and_own == .activated);
}

fn answer(harness: *Harness, writer: *db.DurableWriter, token: []const u8, value: std.json.Value, allowed: bool) !void {
    var events = harness.waitEvents(writer);
    const store: approval.Store = .{ .waits = harness.waitsStore(writer, &events) };
    var result = try human.answer(writer.allocator, writer.io, store.answerPort(), token, value);
    defer result.deinit(writer.allocator);
    if (allowed) return testing.expect(result == .recorded);
    try testing.expect(result == .invalid and result.invalid.code == .answer_not_open);
}

fn expectPark(store: native.Store, id: []const u8, waiting: runtime.Waiting, stamp: i64) !void {
    const writer = store.runs.writer;
    var row = try store.runs.get(writer.allocator, id);
    defer row.deinit();
    try testing.expect(row.row.snapshot.status == .suspended and row.row.snapshot.owner == null);
    const snapshot = try std.json.parseFromSlice(std.json.Value, writer.allocator, row.row.state_json, .{});
    defer snapshot.deinit();
    try testing.expectEqualStrings("Suspended", snapshot.value.object.get("result").?.object.get("_tag").?.string);
    const parked = snapshot.value.object.get("parked").?.object;
    try testing.expectEqual(stamp, parked.get("atMs").?.integer);
    try testing.expectEqualStrings("approval", parked.get("kind").?.string);
    const sql = switch (writer.client.dialect) {
        .sqlite => "SELECT count(*) FROM flows_runs WHERE run_id=?1 AND waiting_token=?2 AND waiting_request=?3 AND waiting_reason='approval' AND waiting_wake_at_ms IS NULL",
        .postgres => "SELECT count(*) FROM flows_runs WHERE run_id=$1 AND waiting_token=$2 AND waiting_request=$3 AND waiting_reason='approval' AND waiting_wake_at_ms IS NULL",
    };
    try count(writer, sql, &.{ .{ .text = id }, .{ .text = waiting.token }, .{ .text = waiting.request } }, 1);
}

fn expectTerminal(store: native.Store, id: []const u8, status: runs.RunStatus, fragment: []const u8) !void {
    const writer = store.runs.writer;
    var row = try store.runs.get(writer.allocator, id);
    defer row.deinit();
    try testing.expectEqual(status, row.row.snapshot.status);
    try testing.expect(row.row.snapshot.owner == null);
    try testing.expect(std.mem.indexOf(u8, row.row.state_json, fragment) != null);
    try expectNoWait(writer, id);
}

fn expectUnchanged(store: native.Store, writer: *db.DurableWriter, id: []const u8) !void {
    var row = try store.runs.get(writer.allocator, id);
    defer row.deinit();
    try testing.expect(row.row.snapshot.status == .running and row.row.snapshot.owner.?.eql(actor));
    try expectNoWait(writer, id);
    try expectJournal(store, id, "flows.engine.run-decision", 0);
    try expectJournal(store, id, "flows.engine.clock-scheduled", 0);
}

fn expectNoWait(writer: *db.DurableWriter, id: []const u8) !void {
    const sql = switch (writer.client.dialect) {
        .sqlite => "SELECT count(*) FROM flows_runs WHERE run_id=?1 AND (waiting_reason IS NOT NULL OR waiting_token IS NOT NULL OR waiting_request IS NOT NULL)",
        .postgres => "SELECT count(*) FROM flows_runs WHERE run_id=$1 AND (waiting_reason IS NOT NULL OR waiting_token IS NOT NULL OR waiting_request IS NOT NULL)",
    };
    try count(writer, sql, &.{.{ .text = id }}, 0);
}

fn expectJournal(store: native.Store, id: []const u8, tag: []const u8, expected: usize) !void {
    var page = try store.dispatcher.store.journal_store.entries(store.runs.writer.allocator, .{ .run_id = id, .limit = 32 }, null);
    defer page.deinit();
    var seen: usize = 0;
    for (page.entries) |event| if (std.mem.eql(u8, tag, event.event_type)) {
        seen += 1;
        if (std.mem.eql(u8, tag, "flows.engine.run-decision")) {
            if (std.mem.indexOf(u8, event.payload_json, "\"decision\":\"resumed\"") != null) {
                try testing.expect(std.mem.indexOf(u8, event.payload_json, "\"status\":\"running\"") != null);
                try testing.expect(std.mem.indexOf(u8, event.payload_json, "\"parked\"") == null);
            } else {
                try testing.expect(std.mem.indexOf(u8, event.payload_json, "\"decision\":\"transitioned\"") != null);
            }
            try testing.expect(std.mem.indexOf(u8, event.payload_json, "\"executionFact\"") != null);
        }
    };
    try testing.expectEqual(expected, seen);
}

fn count(writer: *db.DurableWriter, sql: []const u8, args: []const db.Value, want: i64) !void {
    var found: ?i64 = null;
    try writer.query(sql, args, .{ .context = &found, .row = integer });
    try testing.expectEqual(@as(?i64, want), found);
}

fn integer(context: ?*anyopaque, values: []const db.Field) DbError!void {
    const out: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (out.* != null or values.len != 1 or values[0].value != .integer) return error.Schema;
    out.* = values[0].value.integer;
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: DbError) void {}
