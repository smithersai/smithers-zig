//! Pinned action coordinates, result replay and durable evidence in both SQL dialects.
const std = @import("std");
const approval = @import("approval.zig");
const native = @import("sealed_rejection.zig");
const db = @import("../database.zig");
const human = @import("../human_task.zig");
const attempt = @import("human_attempt.zig");
const runtime = @import("../human_task_runtime.zig");
const journal = @import("../journal.zig");
const native_journal = @import("../journal_upstream_store.zig");
const runs = @import("../run_store_upstream.zig");
const waits = @import("waits.zig");

const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const owner: runs.OwnerId = .{ .host_id = "sealed-fixture", .pid = 15, .nonce = "first" };
const foreign: runs.OwnerId = .{ .host_id = "sealed-fixture", .pid = 15, .nonce = "stale" };
const flow = "Sealed fixture";
const state = "{\"version\":1,\"flowName\":\"Sealed fixture\",\"payload\":{}}";
const time: i64 = 7_100;
const run = "sealed-rejection-run";
const bridge_run = "sealed-rejection-bridge";
const expected_key = "key1_919dcab772df1d2ade0f278c680b3f7e851642a9eaf692da66e608ddee55ccb7";
const expected_digest = "35c4c7bec9691a3154deba7047005edf730b5dcb6547f82d811bf4cafd630544";
const expected_outcome = "{\"task\":\"ship🚀\",\"attempt\":2,\"reason\":\"fixture-private-text\"}";
const coordinates: native.Coordinates = .{ .ordinal = 17, .durable_attempt = 3, .site = "graph/🌀" };

pub fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    const store: native.Store = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .source_id = "fixture-sealed",
        .services = .{ .clock = .{ .context = null, .now = journalTime }, .redactor = .structural, .digest = .standard },
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
    };
    const run_store: runs.Store = .{ .writer = writer, .clock = store.clock, .consensus = .sql, .transitions = .none };
    try testing.expectEqual(.created, try run_store.apply(run, .{ .create = state }));
    try claim(run_store, run);
    const rejection = input(run);
    const identity = try native.identity(allocator, .standard, rejection, coordinates);
    try testing.expectEqualStrings(expected_key, &identity.invocation_key);
    try testing.expectEqualStrings(expected_digest, &identity.step_key_digest);

    var work: Work = .{ .store = store, .rejection = rejection, .actor = foreign };
    try testing.expectError(error.FenceLost, work.execute());
    work.actor = owner;
    work.finish = .rollback;
    try testing.expectError(error.Canceled, work.execute());
    try expectAttempts(writer, run, 0);
    try expectJournal(store.journal_store, run, 0);

    work.finish = .absorb_failure;
    work.store.services.redactor = .{ .context = null, .apply_fn = refuseFinish };
    try work.execute();
    try testing.expectEqual(@as(?native.Error, error.InvalidEvent), work.failure);
    try expectAttempts(writer, run, 0);
    try expectJournal(store.journal_store, run, 0);

    work.store = store;
    work.finish = .commit;
    try work.execute();
    var first = work.take();
    defer first.deinit();
    try testing.expectEqual(.recorded, first.value.disposition);
    try testing.expectEqualDeep(identity, first.value.identity);
    try testing.expectEqualStrings(expected_outcome, first.value.outcome_json);
    try testing.expectEqual(@as(u53, 3), first.value.durable_attempt);
    try testing.expectEqual(time, first.value.started_at_ms);
    try testing.expectEqual(time, first.value.finished_at_ms);
    try expectAttempts(writer, run, 1);
    try expectLifecycle(store.journal_store, run);

    try work.execute();
    var replay = work.take();
    defer replay.deinit();
    try testing.expectEqual(.replayed, replay.value.disposition);
    try testing.expectEqual(first.value.outcome_digest, replay.value.outcome_digest);
    try testing.expectEqualStrings(first.value.outcome_json, replay.value.outcome_json);
    work.rejection.reason = "changed explanation";
    try testing.expectError(error.RejectionConflict, work.execute());
    try expectAttempts(writer, run, 1);
    try expectLifecycle(store.journal_store, run);

    work.rejection = rejection;
    work.coords.durable_attempt = 4;
    try seedRunning(writer, run, &identity.step_key_digest, work.coords.durable_attempt, "{\"tier\":\"sealed\"}");
    try testing.expectError(error.AttemptAdmissionRejected, work.execute());
    try expectAttempts(writer, run, 2);
    try expectLifecycle(store.journal_store, run);

    try checkImported(store, run_store);
    try checkAdoption(store, run_store);
    try checkDispatcher(store, run_store);
}

const Work = struct {
    store: native.Store,
    rejection: runtime.Rejection,
    actor: runs.OwnerId = owner,
    coords: native.Coordinates = coordinates,
    finish: enum { commit, rollback, absorb_failure } = .commit,
    result: ?waits.Owned(native.Receipt) = null,
    failure: ?native.Error = null,

    fn execute(work: *Work) native.Error!void {
        work.failure = null;
        errdefer if (work.result) |*result| {
            result.deinit();
            work.result = null;
        };
        work.store.journal_store.writer.write(.{ .context = work, .run = apply }) catch |err| {
            if (err == error.InvalidStatement) if (work.failure) |cause| return cause;
            return err;
        };
    }

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const work: *Work = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (work.result) |*result| result.deinit();
        work.result = null;
        work.result = work.store.recordInTransaction(tx, tx.writer.allocator, work.actor, work.rejection, work.coords) catch |err| {
            work.failure = err;
            return if (work.finish == .absorb_failure) {} else error.InvalidStatement;
        };
        if (work.finish == .rollback) return error.Canceled;
    }

    fn take(work: *Work) waits.Owned(native.Receipt) {
        const result = work.result.?;
        work.result = null;
        return result;
    }
};

fn input(id: []const u8) runtime.Rejection {
    return .{
        .address = .{ .flow_name = flow, .execution_id = id, .deferred_name = "WaitFor/ship🚀#2" },
        .step = "HumanTask/ship🚀#2/rejected",
        .task = "ship🚀",
        .attempt = 2,
        .reason = "fixture-private-text",
    };
}

fn checkImported(store: native.Store, run_store: runs.Store) !void {
    const writer = run_store.writer;
    const id = "sealed-rejection-imported";
    const rejection = input(id);
    try testing.expectEqual(.created, try run_store.apply(id, .{ .create = state }));
    try claim(run_store, id);
    const key = try native.identity(writer.allocator, .standard, rejection, coordinates);
    const original = "{ \"reason\":\"fixture-private-text\", \"attempt\":2, \"task\":\"ship🚀\" }";
    const sql = switch (writer.client.dialect) {
        .sqlite => "INSERT INTO flows_attempts (run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json)" ++
            " VALUES(?1,?2,?3,'succeeded',70,71,?4,'{\"tier\":\"sealed\"}')",
        .postgres => "INSERT INTO flows_attempts (run_id,step_key_digest,attempt,state,started_at_ms,finished_at_ms,outcome_json,meta_json)" ++
            " VALUES($1,$2,$3,'succeeded',70,71,$4,'{\"tier\":\"sealed\"}')",
    };
    _ = try writer.client.execute(writer.allocator, writer.io, sql, &.{
        .{ .text = id }, .{ .text = &key.step_key_digest }, .{ .integer = coordinates.durable_attempt }, .{ .text = original },
    }, null);
    var replay: Work = .{ .store = store, .rejection = rejection };
    try replay.execute();
    var receipt = replay.take();
    defer receipt.deinit();
    try testing.expectEqual(.replayed, receipt.value.disposition);
    try testing.expectEqual(@as(i64, 70), receipt.value.started_at_ms);
    try testing.expectEqual(@as(i64, 71), receipt.value.finished_at_ms);
    try testing.expectEqualStrings(original, receipt.value.outcome_json);
    var events = try store.journal_store.entries(writer.allocator, .{ .run_id = id, .limit = 16 }, null);
    defer events.deinit();
    try testing.expectEqual(@as(usize, 1), events.entries.len);
    try testing.expectEqualStrings("flows.engine.attempt-finished", events.entries[0].event_type);
}

fn checkAdoption(store: native.Store, run_store: runs.Store) !void {
    const writer = run_store.writer;
    const id = "sealed-rejection-adopted";
    const rejection = input(id);
    try testing.expectEqual(.created, try run_store.apply(id, .{ .create = state }));
    try claim(run_store, id);
    const key = try native.identity(writer.allocator, .standard, rejection, coordinates);
    try seedRunning(writer, id, &key.step_key_digest, coordinates.durable_attempt, "{\"tier\":\"sealed\",\"admittedBy\":{\"hostId\":\"sealed-fixture\",\"pid\":15,\"nonce\":\"stale\"}}");
    var work: Work = .{ .store = store, .rejection = rejection, .finish = .absorb_failure };
    work.store.services.redactor = .{ .context = null, .apply_fn = refuseFinish };
    try work.execute();
    try testing.expectEqual(@as(?native.Error, error.InvalidEvent), work.failure);
    try expectAttempts(writer, id, 1);
    try expectJournal(store.journal_store, id, 0);
    work.store = store;
    work.finish = .commit;
    try work.execute();
    var received = work.take();
    defer received.deinit();
    try testing.expectEqual(.adopted, received.value.disposition);
    try testing.expectEqual(@as(i64, 7_000), received.value.started_at_ms);
    try testing.expectEqual(time, received.value.finished_at_ms);
    try testing.expectEqualStrings(expected_outcome, received.value.outcome_json);
    try expectAttempts(writer, id, 1);
    try expectJournal(store.journal_store, id, 3);
}

fn checkDispatcher(store: native.Store, run_store: runs.Store) !void {
    const writer = run_store.writer;
    const allocator = writer.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const rejection = input(bridge_run);
    const token = try rejection.address.encode(scratch);
    const task: human.Task = .{ .name = rejection.task, .prompt = "Release?", .request = .{ .kind = .confirm } };
    const prepared = (try task.prepare(scratch, time)).ready;
    const attempted: runtime.Attempt = .{ .address = rejection.address, .number = rejection.attempt, .waiting = .{ .token = token, .request = try prepared.question(scratch, rejection.attempt) }, .deadline = null };
    const clock = store.clock;
    try testing.expectEqual(.created, try run_store.apply(bridge_run, .{ .create = state }));
    try claim(run_store, bridge_run);
    var fact_sink: waits.Journal = .{ .store = store.journal_store, .source_id = "fixture-sealed-wait", .services = store.services };
    const wait_store: waits.Store = .{ .writer = writer, .digest = .standard, .clock = clock, .events = fact_sink.sink() };
    var resolver: Resolver = .{};
    const dispatcher: native.Dispatcher = .{ .store = store, .coordinates = .{ .context = &resolver, .resolve = Resolver.resolve } };
    var driver: Driver = .{ .runs = run_store, .store = .{ .waits = wait_store, .consensus = .sql, .rejections = dispatcher.recorder() }, .invocation = attempted, .rejection = rejection };
    try testing.expectError(error.InvalidStatement, writer.write(.{ .context = &driver, .run = Driver.apply }));
    try testing.expectEqual(@as(usize, 0), resolver.calls);
    driver.park = true;
    try writer.write(.{ .context = &driver, .run = Driver.apply });
    const port: approval.Store = .{ .waits = wait_store };
    var answer = try human.answer(allocator, writer.io, port.answerPort(), token, .{ .string = "undecided" });
    defer answer.deinit(allocator);
    try testing.expect(answer == .recorded);
    try claim(run_store, bridge_run);
    driver.park = false;
    try writer.write(.{ .context = &driver, .run = Driver.apply });
    try writer.write(.{ .context = &driver, .run = Driver.apply });
    try testing.expectEqual(@as(usize, 2), resolver.calls);
    try expectAttempts(writer, bridge_run, 1);
    var cursor = try store.journal_store.entries(allocator, .{ .run_id = bridge_run, .limit = 16 }, null);
    defer cursor.deinit();
    const hashed = try native.identity(allocator, .standard, rejection, Resolver.fixture_coordinates);
    const source = try std.fmt.allocPrint(scratch, "fixture-sealed:attempt:{s}:5:finished", .{&hashed.step_key_digest});
    var found = false;
    for (cursor.entries) |event| if (std.mem.eql(u8, event.source_id, source)) {
        try testing.expectEqualStrings("flows.engine.attempt-finished", event.event_type);
        found = true;
    };
    try testing.expect(found);
}

const Driver = struct {
    runs: runs.Store,
    store: attempt.Store,
    invocation: runtime.Attempt,
    rejection: runtime.Rejection,
    park: bool = false,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const driver: *Driver = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const allocator = tx.writer.allocator;
        if (!driver.park) return driver.store.recordRejectionInTransaction(tx, allocator, owner, driver.invocation, driver.rejection) catch return error.InvalidStatement;
        var pending = driver.store.prepareParkInTransaction(tx, allocator, owner, driver.invocation) catch return error.InvalidStatement;
        defer pending.deinit();
        if (pending.value != .waiting) return error.InvalidStatement;
        const changed = driver.runs.applyInTransaction(tx, bridge_run, .{ .transition_owned = .{ .owner = owner, .to = .suspended } }) catch return error.InvalidStatement;
        if (changed.transition_owned != .transitioned) return error.InvalidStatement;
    }
};

const Resolver = struct {
    calls: usize = 0,
    const fixture_coordinates: native.Coordinates = .{ .ordinal = 43, .durable_attempt = 5 };

    fn resolve(context: ?*anyopaque, _: *Tx, _: Allocator, _: runtime.Rejection) attempt.Error!native.Coordinates {
        const resolver: *Resolver = @ptrCast(@alignCast(context orelse return error.InvalidAttempt));
        resolver.calls += 1;
        return fixture_coordinates;
    }
};

fn claim(store: runs.Store, id: []const u8) !void {
    var present = try store.get(store.writer.allocator, id);
    defer present.deinit();
    const result = try store.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = present.row.snapshot, .claimant = owner, .now_ms = time } } });
    try testing.expect(result.claim_and_own == .activated);
}

fn expectAttempts(writer: *db.DurableWriter, id: []const u8, expected: i64) !void {
    const query = switch (writer.client.dialect) {
        .sqlite => "SELECT count(*) FROM flows_attempts WHERE run_id=?1",
        .postgres => "SELECT count(*) FROM flows_attempts WHERE run_id=$1",
    };
    var count: ?i64 = null;
    try writer.query(query, &.{.{ .text = id }}, .{ .context = &count, .row = integer });
    try testing.expectEqual(@as(?i64, expected), count);
}

fn expectJournal(store: native_journal.Store, id: []const u8, count: usize) !void {
    var page = try store.entries(store.writer.allocator, .{ .run_id = id, .limit = 16 }, null);
    defer page.deinit();
    try testing.expectEqual(count, page.entries.len);
}

fn expectLifecycle(store: native_journal.Store, id: []const u8) !void {
    var page = try store.entries(store.writer.allocator, .{ .run_id = id, .limit = 16 }, null);
    defer page.deinit();
    try testing.expectEqual(@as(usize, 3), page.entries.len);
    const expected = [_][]const u8{ "flows.engine.attempt-started", "flows.engine.snapshot-identified", "flows.engine.attempt-finished" };
    const suffix = [_][]const u8{ ":3:started", ":3:snapshot", ":3:finished" };
    for (page.entries, expected, suffix) |event, event_type, address_suffix| {
        try testing.expectEqualStrings(event_type, event.event_type);
        try testing.expectEqual(@as(usize, 0), event.source_seq);
        try testing.expect(std.mem.startsWith(u8, event.source_id, "fixture-sealed:attempt:" ++ expected_digest));
        try testing.expect(std.mem.endsWith(u8, event.source_id, address_suffix));
        try testing.expect(std.mem.indexOf(u8, event.payload_json, "fixture-private-text") == null);
        try testing.expect(std.mem.indexOf(u8, event.payload_json, "\"attempt\":3") != null);
        try testing.expect(std.mem.indexOf(u8, event.meta_json, expected_digest) != null);
    }
    try testing.expect(std.mem.indexOf(u8, page.entries[1].payload_json, "\"carried\":true") != null);
}

fn seedRunning(writer: *db.DurableWriter, id: []const u8, digest: []const u8, number: u53, meta: []const u8) !void {
    const query = switch (writer.client.dialect) {
        .sqlite => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,meta_json) VALUES(?1,?2,?3,'running',?4,?5)",
        .postgres => "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,meta_json) VALUES($1,$2,$3,'running',$4,$5)",
    };
    _ = try writer.client.execute(writer.allocator, writer.io, query, &.{
        .{ .text = id }, .{ .text = digest }, .{ .integer = number }, .{ .integer = 7_000 }, .{ .text = meta },
    }, null);
}

fn integer(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const count: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer or count.* != null) return error.Schema;
    count.* = fields[0].value.integer;
}

fn refuseFinish(_: ?*anyopaque, allocator: Allocator, value: std.json.Value, budget: usize) journal.JournalError!std.json.Value {
    if (value == .object and value.object.contains("state")) return error.ProjectionFailed;
    return @import("../journal/redaction.zig").Redactor.structural.apply(allocator, value, budget);
}

fn now(_: ?*anyopaque, io: Io) runs.RunStoreError!i64 {
    try io.checkCancel();
    return time;
}

fn journalTime(_: ?*anyopaque, io: Io) journal.JournalError!u64 {
    try io.checkCancel();
    return time;
}
