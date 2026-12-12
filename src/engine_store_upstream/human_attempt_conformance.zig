//! Synthetic HumanTask attempts on the migrated SQLite and PostgreSQL schema.
const std = @import("std");
const approval = @import("approval.zig");
const native = @import("human_attempt.zig");
const db = @import("../database.zig");
const deferred = @import("../durable_deferred.zig");
const human = @import("../human_task.zig");
const runtime = @import("../human_task_runtime.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const waits = @import("waits.zig");

const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const flow = "Attempt fixture";
const state = "{\"version\":1,\"flowName\":\"Attempt fixture\",\"payload\":{}}";
const actor: runs.OwnerId = .{ .host_id = "attempt-fixture", .pid = 11, .nonce = "actor" };
const stranger: runs.OwnerId = .{ .host_id = "attempt-fixture", .pid = 12, .nonce = "stranger" };

pub fn run(writer: *db.DurableWriter) !void {
    var time: i64 = 5_000;
    const clock: runs.Clock = .{ .context = &time, .now_ms = observed };
    var records: waits.Journal = .{
        .store = .{ .writer = writer, .consensus = .sql },
        .source_id = "attempt-fixture",
        .services = .{ .clock = .{ .context = &time, .now = journalTime }, .redactor = .structural, .digest = .standard },
    };
    const wait_store: waits.Store = .{ .writer = writer, .digest = .standard, .clock = clock, .events = records.sink() };
    const fixture: Fixture = .{
        .writer = writer,
        .runs = .{ .writer = writer, .clock = clock, .consensus = .sql, .transitions = .none },
        .approval = .{ .waits = wait_store },
        .store = .{ .waits = wait_store, .consensus = .sql, .rejections = .{ .context = null, .record = sealedRecord } },
    };
    _ = try writer.client.execute(writer.allocator, writer.io, "CREATE TABLE fixture_sealed_rejections (execution TEXT NOT NULL,step TEXT NOT NULL,task TEXT NOT NULL,attempt INTEGER NOT NULL,reason TEXT NOT NULL,PRIMARY KEY(execution,step))", &.{}, null);
    try checkPlain(fixture);
    try checkTimed(fixture, &time);
    try checkZero(fixture);
}

fn checkPlain(fixture: Fixture) !void {
    const allocator = fixture.writer.allocator;
    var first = try Input.init(allocator, "attempt-plain", 1, null);
    defer first.deinit();
    try fixture.create(first.attempt.address.execution_id);
    try fixture.answer(first.token, .{ .bool = false }, false);
    try testing.expectError(error.FenceLost, fixture.invoke(first.attempt, stranger, .inspect));
    try testing.expectError(error.Canceled, fixture.invoke(first.attempt, actor, .rollback_park));
    try fixture.answer(first.token, .{ .bool = false }, false);
    var parked = try fixture.invoke(first.attempt, actor, .park);
    defer parked.deinit();
    try testing.expect(parked.value == .waiting and parked.value.waiting == null);
    try fixture.expectWaiting(first.attempt, "suspended");
    try testing.expectError(error.FenceLost, fixture.invoke(first.attempt, actor, .inspect));
    try fixture.answer(first.token, .{ .bool = false }, true);
    try fixture.claim(first.attempt.address.execution_id);
    var ready = try fixture.invoke(first.attempt, actor, .inspect);
    defer ready.deinit();
    try testing.expect(ready.value == .answered and ready.value.answered.source == .answer);
    try testing.expectEqualStrings("{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":false}", ready.value.answered.exit_json);
    var original = try fixture.store.waits.deferred(allocator, first.attempt.address);
    defer original.deinit();
    try testing.expectEqual(@as(?i64, 5_000), original.value.?.consumed_at_ms);
    var replay = try fixture.invoke(first.attempt, actor, .park);
    defer replay.deinit();
    try testing.expectEqualDeep(ready.value, replay.value);
}

fn checkTimed(fixture: Fixture, time: *i64) !void {
    const allocator = fixture.writer.allocator;
    var first = try Input.init(allocator, "attempt-timed", 1, 25);
    defer first.deinit();
    var second = try Input.init(allocator, "attempt-timed", 2, 25);
    defer second.deinit();
    const id = first.attempt.address.execution_id;
    const clock: waits.ClockAddress = .{ .flow_name = flow, .execution_id = id, .clock_name = first.attempt.deadline.?.clock_name };
    try fixture.create(id);
    try fixture.answer(first.token, .{ .string = "maybe" }, false);
    try testing.expectError(error.BranchUnavailable, fixture.invoke(first.attempt, actor, .{ .select = .timeout }));
    var no_timer = try fixture.store.waits.clockRow(allocator, clock);
    defer no_timer.deinit();
    try testing.expect(no_timer.value == null);
    var parked = try fixture.invoke(first.attempt, actor, .park);
    defer parked.deinit();
    try testing.expect(parked.value == .waiting and parked.value.waiting == 5_025);
    try fixture.expectWaiting(first.attempt, "suspended");
    try fixture.answer(second.token, .{ .bool = true }, false);
    try fixture.answer(first.token, .{ .string = "maybe" }, true);
    time.* = 5_025;
    var fire = try fixture.store.waits.apply(allocator, .{ .fire_due_clock = clock });
    defer fire.deinit();
    try testing.expect(fire.value.fire_due_clock == .fired);
    try fixture.claim(id);
    var ready = try fixture.invoke(first.attempt, actor, .inspect);
    defer ready.deinit();
    try testing.expect(ready.value == .ready and ready.value.ready.clock_ready and ready.value.ready.answer_exit_json != null);
    try testing.expectEqual(@as(?i64, 5_025), ready.value.ready.due_at_ms);
    var chosen = try fixture.invoke(first.attempt, actor, .{ .select = .answered });
    defer chosen.deinit();
    try testing.expect(chosen.value == .answered and chosen.value.answered.source == .race);
    try testing.expectEqualStrings("{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":{\"_tag\":\"answered\",\"value\":\"maybe\"}}", chosen.value.answered.exit_json);
    var replay = try fixture.invoke(first.attempt, actor, .{ .select = .timeout });
    defer replay.deinit();
    try testing.expectEqualDeep(chosen.value, replay.value);

    const rejection: runtime.Rejection = .{ .address = first.attempt.address, .step = "HumanTask/release#1/rejected", .task = "release", .attempt = 1, .reason = "requires a boolean" };
    var recorded = try fixture.invoke(first.attempt, actor, .{ .reject = rejection });
    defer recorded.deinit();
    var repeated = try fixture.invoke(first.attempt, actor, .{ .reject = rejection });
    defer repeated.deinit();
    var conflict = rejection;
    conflict.reason = "divergent fixture";
    try testing.expectError(error.RejectionConflict, fixture.invoke(first.attempt, actor, .{ .reject = conflict }));
    conflict = rejection;
    conflict.step = "HumanTask/release#2/rejected";
    try testing.expectError(error.InvalidAttempt, fixture.invoke(first.attempt, actor, .{ .reject = conflict }));

    time.* = 5_100;
    var next = try fixture.invoke(second.attempt, actor, .park);
    defer next.deinit();
    try testing.expect(next.value == .ready and next.value.ready.clock_ready and next.value.ready.answer_exit_json == null);
    try testing.expectEqual(@as(?i64, 5_025), next.value.ready.due_at_ms);
    var timed_out = try fixture.invoke(second.attempt, actor, .{ .select = .timeout });
    defer timed_out.deinit();
    try testing.expect(timed_out.value == .timeout and timed_out.value.timeout.source == .race);
    try testing.expectEqualStrings("{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":{\"_tag\":\"timeout\"}}", timed_out.value.timeout.exit_json);
    try fixture.answer(second.token, .{ .bool = true }, false);
}

fn checkZero(fixture: Fixture) !void {
    const allocator = fixture.writer.allocator;
    var input = try Input.init(allocator, "attempt-zero", 1, 0);
    defer input.deinit();
    const id = input.attempt.address.execution_id;
    try fixture.create(id);
    var ready = try fixture.invoke(input.attempt, actor, .park);
    defer ready.deinit();
    try testing.expect(ready.value == .ready and ready.value.ready.clock_ready and ready.value.ready.answer_exit_json == null);
    try testing.expectError(error.BranchUnavailable, fixture.invoke(input.attempt, actor, .{ .select = .answered }));
    var decided = try fixture.invoke(input.attempt, actor, .{ .select = .timeout });
    defer decided.deinit();
    try testing.expect(decided.value == .timeout);
    var clock = try fixture.store.waits.clockRow(allocator, .{ .flow_name = flow, .execution_id = id, .clock_name = input.attempt.deadline.?.clock_name });
    defer clock.deinit();
    try testing.expect(clock.value == null);
    try fixture.answer(input.token, .null, false);
}

const Input = struct {
    arena: *std.heap.ArenaAllocator,
    attempt: runtime.Attempt,
    token: []const u8,

    fn init(allocator: Allocator, id: []const u8, number: u16, delay: ?f64) !Input {
        const arena = try allocator.create(std.heap.ArenaAllocator);
        arena.* = .init(allocator);
        errdefer {
            arena.deinit();
            allocator.destroy(arena);
        }
        const scratch = arena.allocator();
        const address: deferred.Address = .{ .flow_name = flow, .execution_id = id, .deferred_name = try human.deferredName(scratch, "release", number) };
        const token = try address.encode(scratch);
        const task: human.Task = .{ .name = "release", .prompt = "Release?", .request = .{ .kind = .confirm }, .max_attempts = 3, .timeout_ms = delay };
        const prepared = (try task.prepare(scratch, 5_000)).ready;
        return .{ .arena = arena, .token = token, .attempt = .{
            .address = address,
            .number = number,
            .waiting = .{ .token = token, .request = try prepared.question(scratch, number) },
            .deadline = if (delay) |duration| .{
                .duration_ms = duration,
                .clock_name = "HumanTask/release/timeout",
                .clock_deferred = "DurableClock/HumanTask/release/timeout",
                .race_deferred = try std.fmt.allocPrint(scratch, "raceAll/HumanTask/release#{d}", .{number}),
            } else null,
        } };
    }

    fn deinit(input: *Input) void {
        const allocator = input.arena.child_allocator;
        input.arena.deinit();
        allocator.destroy(input.arena);
    }
};

const Command = union(enum) { inspect, park, rollback_park, select: native.Branch, reject: runtime.Rejection };
const Fixture = struct {
    writer: *db.DurableWriter,
    store: native.Store,
    approval: approval.Store,
    runs: runs.Store,

    fn create(fixture: Fixture, id: []const u8) !void {
        try testing.expectEqual(.created, try fixture.runs.apply(id, .{ .create = state }));
        try fixture.claim(id);
    }

    fn claim(fixture: Fixture, id: []const u8) !void {
        var found = try fixture.runs.get(fixture.writer.allocator, id);
        defer found.deinit();
        const current = found.row.snapshot;
        const stamp = try fixture.runs.clock.now_ms(fixture.runs.clock.context, fixture.writer.io);
        const outcome = try fixture.runs.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = current, .claimant = actor, .now_ms = stamp } } });
        try testing.expect(outcome.claim_and_own == .activated);
    }

    fn answer(fixture: Fixture, token: []const u8, value: std.json.Value, allow: bool) !void {
        const allocator = fixture.writer.allocator;
        var result = try human.answer(allocator, fixture.writer.io, fixture.approval.answerPort(), token, value);
        defer result.deinit(allocator);
        if (allow) return testing.expect(result == .recorded);
        try testing.expect(result == .invalid and result.invalid.code == .answer_not_open);
    }

    fn expectWaiting(fixture: Fixture, attempt: runtime.Attempt, status: []const u8) !void {
        const query = switch (fixture.writer.client.dialect) {
            .sqlite => "SELECT 1 FROM flows_runs WHERE run_id=?1 AND status=?2 AND waiting_reason='approval' AND waiting_token=?3 AND waiting_request=?4 AND waiting_wake_at_ms IS NULL",
            .postgres => "SELECT 1 FROM flows_runs WHERE run_id=$1 AND status=$2 AND waiting_reason='approval' AND waiting_token=$3 AND waiting_request=$4 AND waiting_wake_at_ms IS NULL",
        };
        var seen = false;
        try fixture.writer.query(query, &.{
            .{ .text = attempt.address.execution_id }, .{ .text = status }, .{ .text = attempt.waiting.token }, .{ .text = attempt.waiting.request },
        }, .{ .context = &seen, .row = one });
        try testing.expect(seen);
    }

    fn invoke(fixture: Fixture, attempt: runtime.Attempt, owner: runs.OwnerId, command: Command) !waits.Owned(native.Observation) {
        var operation: Invocation = .{ .fixture = fixture, .attempt = attempt, .owner = owner, .command = command };
        errdefer if (operation.result) |*result| result.deinit();
        fixture.writer.write(.{ .context = &operation, .run = Invocation.apply }) catch |err| {
            if (err == error.InvalidStatement) if (operation.refusal) |cause| return cause;
            return err;
        };
        return operation.result orelse error.InvalidTransaction;
    }
};

const Invocation = struct {
    fixture: Fixture,
    attempt: runtime.Attempt,
    owner: runs.OwnerId,
    command: Command,
    result: ?waits.Owned(native.Observation) = null,
    refusal: ?native.Error = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Invocation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const store = op.fixture.store;
        const allocator = tx.writer.allocator;
        const result = switch (op.command) {
            .inspect => store.inspectInTransaction(tx, allocator, op.owner, op.attempt),
            .park, .rollback_park => store.prepareParkInTransaction(tx, allocator, op.owner, op.attempt),
            .select => |branch| store.selectRaceInTransaction(tx, allocator, op.owner, op.attempt, branch),
            .reject => |rejection| result: {
                store.recordRejectionInTransaction(tx, allocator, op.owner, op.attempt, rejection) catch |err| break :result err;
                break :result store.inspectInTransaction(tx, allocator, op.owner, op.attempt);
            },
        };
        op.result = result catch |err| {
            op.refusal = err;
            return error.InvalidStatement;
        };
        if (op.command == .rollback_park) return error.Canceled;
        if (op.command == .park and op.result.?.value == .waiting) {
            const changed = op.fixture.runs.applyInTransaction(tx, op.attempt.address.execution_id, .{ .transition_owned = .{
                .owner = op.owner,
                .to = .suspended,
                .state_json = state,
            } }) catch return error.InvalidTransaction;
            if (changed.transition_owned != .transitioned) return error.InvalidTransaction;
        }
    }
};

fn sealedRecord(_: ?*anyopaque, tx: *Tx, _: Allocator, _: runs.OwnerId, rejection: runtime.Rejection) native.Error!void {
    const insert = switch (tx.writer.client.dialect) {
        .sqlite => "INSERT INTO fixture_sealed_rejections(execution,step,task,attempt,reason) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(execution,step) DO NOTHING",
        .postgres => "INSERT INTO fixture_sealed_rejections(execution,step,task,attempt,reason) VALUES($1,$2,$3,$4,$5) ON CONFLICT(execution,step) DO NOTHING",
    };
    const same = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT 1 FROM fixture_sealed_rejections WHERE execution=?1 AND step=?2 AND task=?3 AND attempt=?4 AND reason=?5",
        .postgres => "SELECT 1 FROM fixture_sealed_rejections WHERE execution=$1 AND step=$2 AND task=$3 AND attempt=$4 AND reason=$5",
    };
    const values: []const db.Value = &.{
        .{ .text = rejection.address.execution_id }, .{ .text = rejection.step },   .{ .text = rejection.task },
        .{ .integer = rejection.attempt },           .{ .text = rejection.reason },
    };
    _ = try tx.execute(insert, values, null);
    var matched = false;
    _ = try tx.execute(same, values, .{ .context = &matched, .row = one });
    if (!matched) return error.RejectionConflict;
}

fn one(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const seen: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (seen.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    seen.* = true;
}

fn observed(context: ?*anyopaque, io: Io) runs.RunStoreError!i64 {
    try io.checkCancel();
    const time: *const i64 = @ptrCast(@alignCast(context orelse return error.PersistenceFailed));
    return time.*;
}

fn journalTime(context: ?*anyopaque, io: Io) journal.JournalError!u64 {
    return @intCast(observed(context, io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.SinkFailed,
    });
}
