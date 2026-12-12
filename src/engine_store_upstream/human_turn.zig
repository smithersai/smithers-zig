//! An owned SQL drive of the authored HumanTask runtime.
const std = @import("std");
const canonical = @import("../canonical.zig");
const db = @import("../database.zig");
const effect = @import("../effect_exit.zig");
const human = @import("../human_task.zig");
const runtime = @import("../human_task_runtime.zig");
const journal = @import("../journal.zig");
const owner_lock = @import("../owned_flow_wait.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const attempt = @import("human_attempt.zig");
const provenance = @import("provenance.zig");
const sealed = @import("sealed_rejection.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const DbError = db.DatabaseError;
const Io = std.Io;
const Json = std.json.Value;
const Port = runtime.Port;
const Tx = db.Transaction;

pub const Error = runtime.Error || attempt.Error || runs.TransactionError || error{ CancelRequested, RunQuarantined };

/// Evidence for a genuine tie in eligibility. The private answer is kept in
/// the deferred table. Only the dispatcher knows which contender resolved.
pub const BothReady = struct {
    flow: []const u8,
    execution: []const u8,
    answer_deferred: []const u8,
    race_deferred: []const u8,
    clock_deferred: []const u8,
    due_at_ms: ?i64,
};

pub const Arbiter = struct {
    context: ?*anyopaque,
    /// Runs while the presence of both candidates is protected by the writer.
    /// A transaction retry can request the same decision again.
    choose: *const fn (?*anyopaque, Io, BothReady) Port.Error!attempt.Branch,
};

pub const Completion = union(enum) { answered: Json, failed: human.HumanTaskFailed };
pub const EncodedCompletion = struct {
    status: enum { completed, failed },
    result: Json,
    failure: ?Json = null,
    failure_sites: ?Json = null,
    defect: ?Json = null,
};

/// A HumanTask can be an ordinary action or the last action of a flow. Only
/// the flow's dispatcher may encode a complete round and apply its child policy.
pub const Terminal = struct {
    context: ?*anyopaque,
    encode: *const fn (?*anyopaque, Allocator, Io, Completion) Error!EncodedCompletion,
    /// Applies the flow driver's durable child policy using the supplied scope.
    after_transition: *const fn (?*anyopaque, *Tx, Allocator, []const u8) Error!void,
};

pub const Drive = struct {
    owner: runs.OwnerId,
    invocation: runtime.Invocation,
    terminal: ?Terminal = null,
};

pub const Store = struct {
    runs: runs.Store,
    dispatcher: sealed.Dispatcher,
    facts: provenance.Facts,
    arbiter: Arbiter,

    /// The caller has already acquired the run. A waiting result has committed
    /// the park and released that lease. A normal action leaves ownership alone.
    pub fn drive(store: Store, allocator: Allocator, io: Io, input: Drive) Error!runtime.Result {
        return store.run(null, allocator, io, input);
    }

    /// A waiting result from this variant is staged until the caller commits.
    pub fn driveInTransaction(store: Store, tx: *Tx, allocator: Allocator, io: Io, input: Drive) Error!runtime.Result {
        if (tx.writer != store.runs.writer) return error.InvalidTransaction;
        return store.run(tx, allocator, io, input);
    }

    fn run(store: Store, scope: ?*Tx, allocator: Allocator, io: Io, input: Drive) Error!runtime.Result {
        try io.checkCancel();
        const writer = store.runs.writer;
        if (writer.client.read_only or writer != store.dispatcher.store.journal_store.writer) return error.InvalidTransaction;
        if (!run_model.validOwner(input.owner) or !run_model.identifier(input.invocation.execution) or
            journal.isCompanionRunId(input.invocation.execution) or !owner_lock.validAddressPart(input.invocation.flow, 16 * 1024)) return error.InvalidRunState;
        var op: Operation = .{ .store = store, .allocator = allocator, .io = io, .input = input };
        errdefer op.clear();
        const body: db.Body = .{ .context = &op, .run = Operation.apply };
        const committed = if (scope) |tx| tx.savepoint(body) else writer.write(body);
        committed catch |err| {
            if (err == error.InvalidStatement) if (op.refusal) |cause| return cause;
            return err;
        };
        return op.result orelse error.InvalidTransaction;
    }
};

const Operation = struct {
    store: Store,
    allocator: Allocator,
    io: Io,
    input: Drive,
    result: ?runtime.Result = null,
    refusal: ?Error = null,

    fn clear(op: *Operation) void {
        if (op.result) |*result| result.deinit();
        op.result = null;
    }

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.clear();
        op.refusal = null;
        op.result = op.write(tx) catch |err| switch (err) {
            error.OutOfMemory,
            error.Canceled,
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |cause| return cause,
            else => |cause| {
                op.refusal = cause;
                return error.InvalidStatement;
            },
        };
    }

    fn write(op: *const Operation, tx: *Tx) Error!runtime.Result {
        const invocation = op.input.invocation;
        const store = op.store;
        const owner = op.input.owner;
        const lock: owner_lock.Scope = .{ .execution = invocation.execution, .flow = invocation.flow, .owner = owner };
        if (!try lock.matches(tx) or !try store.runs.consensus.vtable.guard(store.runs.consensus.context, tx, invocation.execution, owner)) return error.FenceLost;
        var arena: std.heap.ArenaAllocator = .init(op.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var before = try store.runs.getInTransaction(tx, scratch, invocation.execution);
        defer before.deinit();
        if (before.row.cancel_requested_at_ms != null) return error.CancelRequested;
        const parked = try waitingStatus(tx, invocation.execution);
        var state = try parse(scratch, before.row.state_json, store.runs.max_state_bytes);
        defer state.deinit();
        try validState(state.value, invocation.flow);

        var dispatcher = store.dispatcher;
        dispatcher.store.clock = store.runs.clock;
        dispatcher.store.consensus = store.runs.consensus;
        var facts: waits.Journal = .{
            .store = dispatcher.store.journal_store,
            .source_id = dispatcher.store.source_id,
            .services = dispatcher.store.services,
        };
        const wait_store: waits.Store = .{
            .writer = tx.writer,
            .digest = dispatcher.store.services.digest,
            .clock = store.runs.clock,
            .events = facts.sink(),
        };
        const fields = &state.value.object;
        const previous = fields.get("result") orelse .null;
        if (parked or (previous == .object and textEquals(previous.object.get("_tag"), "Suspended"))) {
            stripSettlement(fields);
            try op.transition(tx, scratch, state.value, .running, wait_store, null, null);
        }
        var bridge: TurnPort = .{
            .store = .{ .waits = wait_store, .consensus = store.runs.consensus, .rejections = dispatcher.recorder() },
            .arbiter = store.arbiter,
            .tx = tx,
            .owner = owner,
        };
        const clock = store.runs.clock;
        const authored_clock: human.Clock = .{ .context = @constCast(&clock), .now_ms = turnTime };
        var outcome = runtime.drive(op.allocator, op.io, authored_clock, bridge.port(), invocation) catch |err| return bridge.failure orelse err;
        errdefer outcome.deinit();
        switch (outcome.outcome) {
            .waiting => {
                stripSettlement(fields);
                try fields.put(state.arena.allocator(), "result", try provenance.object(scratch, &.{.{ "_tag", .{ .string = "Suspended" } }}));
                try fields.put(state.arena.allocator(), "parked", try provenance.object(scratch, &.{
                    .{ "atMs", .{ .integer = try now(clock, tx.writer.io) } }, .{ "kind", .{ .string = "approval" } },
                }));
                try op.transition(tx, scratch, state.value, .suspended, wait_store, null, null);
            },
            .answered, .failed => if (op.input.terminal) |terminal| {
                const completion: Completion = switch (outcome.outcome) {
                    .answered => |value| .{ .answered = value },
                    .failed => |failure| .{ .failed = failure },
                    .waiting => return error.InvalidRunState,
                };
                const encoded = try terminal.encode(terminal.context, scratch, op.io, completion);
                try validCompletion(completion, encoded);
                stripSettlement(fields);
                const allocator = state.arena.allocator();
                try fields.put(allocator, "result", encoded.result);
                if (encoded.failure) |failure| try fields.put(allocator, "failure", failure);
                if (encoded.failure_sites) |sites| try fields.put(allocator, "failureSites", sites);
                const status: runs.RunStatus = if (encoded.status == .completed) .completed else .failed;
                try op.transition(tx, scratch, state.value, status, wait_store, terminal, encoded);
            },
        }
        return outcome;
    }

    fn transition(op: *const Operation, tx: *Tx, scratch: Allocator, json: Json, status: runs.RunStatus, wait_store: waits.Store, terminal: ?Terminal, completion: ?EncodedCompletion) Error!void {
        const store = op.store;
        const id = op.input.invocation.execution;
        const owner = op.input.owner;
        const encoded = canonical.serializeWith(scratch, json, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRunState,
        };
        const state = switch (encoded) {
            .ok => |bytes| bytes,
            .refused => return error.InvalidRunState,
        };
        const changed = try store.runs.applyInTransaction(tx, id, .{ .transition_owned = .{
            .owner = owner,
            .to = status,
            .state_json = state,
            .guard = .{ .cancel_requested = .absent },
        } });
        switch (changed.transition_owned) {
            .transitioned => {},
            .guard_failed => return error.CancelRequested,
            .not_found, .fence_lost => return error.FenceLost,
        }
        if (status != .suspended) try clearWaiting(tx, id);
        if (terminal) |settled| {
            try settled.after_transition(settled.context, tx, scratch, id);
            const scoped = try wait_store.inTransaction(tx);
            var closed = try scoped.apply(scratch, .{ .complete_run_clocks = .{ .execution_id = id, .at_ms = try now(store.runs.clock, tx.writer.io) } });
            closed.deinit();
        }
        // The run CAS authorizes the pinned unfenced decision in this scope.
        // Park and terminal transitions have already released the lease.
        var after = try store.runs.getInTransaction(tx, scratch, id);
        defer after.deinit();
        var committed_state = try parse(scratch, state, store.runs.max_state_bytes);
        defer committed_state.deinit();
        var payload = try provenance.object(scratch, &.{
            .{ "decision", .{ .string = if (status == .running) "resumed" else "transitioned" } },
            .{ "status", .{ .string = @tagName(status) } },
            .{ "state", committed_state.value },
            .{ "executionFact", try store.facts.project(store.facts.context, tx, scratch, after.row, .legacy) },
        });
        if (status != .running) try payload.object.put(scratch, "owner", try provenance.object(scratch, &.{
            .{ "hostId", .{ .string = owner.host_id } }, .{ "pid", .{ .integer = @intCast(owner.pid) } }, .{ "nonce", .{ .string = owner.nonce } },
        }));
        if (completion) |record| {
            if (record.failure) |failure| try payload.object.put(scratch, "failure", failure);
            if (record.defect) |defect| try payload.object.put(scratch, "defect", defect);
        }
        const physical = store.dispatcher.store;
        _ = try physical.journal_store.appendInTransaction(tx, scratch, .{
            .run_id = id,
            .source_id = physical.source_id,
            .event_type = provenance.run_decision,
            .payload = payload,
            .meta = try provenance.object(scratch, &.{.{ "lineageId", .{ .string = try provenance.journalLineage(scratch, id) } }}),
        }, .unfenced, physical.services);
    }
};

const TurnPort = struct {
    store: attempt.Store,
    arbiter: Arbiter,
    tx: *Tx,
    owner: runs.OwnerId,
    last_answer: ?runtime.Attempt = null,
    failure: ?Error = null,

    fn port(turn: *TurnPort) Port {
        return .{ .context = turn, .await_attempt = awaitAttempt, .record_rejection = reject };
    }

    fn awaitAttempt(context: ?*anyopaque, arena: Allocator, io: Io, input: runtime.Attempt) Port.Error!runtime.Settlement {
        const turn: *TurnPort = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
        try io.checkCancel();
        turn.last_answer = null;
        var result = turn.store.prepareParkInTransaction(turn.tx, arena, turn.owner, input) catch |err| return turn.report(err);
        defer result.deinit();
        if (result.value == .ready) {
            const ready = result.value.ready;
            const branch = turn.choose(io, input, ready) catch |err| return turn.report(err);
            var selected = turn.store.selectRaceInTransaction(turn.tx, arena, turn.owner, input, branch) catch |err| return turn.report(err);
            defer selected.deinit();
            return turn.settlement(arena, input, selected.value) catch |err| return turn.report(err);
        }
        return turn.settlement(arena, input, result.value) catch |err| return turn.report(err);
    }

    fn choose(turn: *const TurnPort, io: Io, input: runtime.Attempt, ready: attempt.Ready) Error!attempt.Branch {
        if (!ready.clock_ready) return if (ready.answer_exit_json != null) .answered else error.InvalidRaceResult;
        if (ready.answer_exit_json == null) return .timeout;
        const timer = input.deadline orelse return error.InvalidRaceResult;
        return turn.arbiter.choose(turn.arbiter.context, io, .{
            .flow = input.address.flow_name,
            .execution = input.address.execution_id,
            .answer_deferred = input.address.deferred_name,
            .race_deferred = timer.race_deferred,
            .clock_deferred = timer.clock_deferred,
            .due_at_ms = ready.due_at_ms,
        });
    }

    fn settlement(turn: *TurnPort, arena: Allocator, input: runtime.Attempt, result: attempt.Observation) Error!runtime.Settlement {
        switch (result) {
            .ready => return error.InvalidRaceResult,
            .waiting => return .waiting,
            .timeout => return .timeout,
            .answered => |recorded| {
                // This snapshot lives in the authored loop's per-attempt arena.
                const value = try readAnswer(arena, recorded);
                turn.last_answer = input;
                return .{ .answered = value };
            },
        }
    }

    fn reject(context: ?*anyopaque, allocator: Allocator, io: Io, rejection: runtime.Rejection) Port.Error!void {
        const turn: *TurnPort = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
        try io.checkCancel();
        const answered = turn.last_answer orelse return error.InvalidRunState;
        turn.last_answer = null;
        turn.store.recordRejectionInTransaction(turn.tx, allocator, turn.owner, answered, rejection) catch |err| return turn.report(err);
    }

    fn report(turn: *TurnPort, err: Error) Port.Error {
        turn.failure = err;
        return switch (err) {
            error.Canceled, error.OutOfMemory, error.FenceLost, error.InvalidRunState, error.RejectionConflict, error.CommitUncertain, error.StoreUnavailable => |cause| cause,
            error.RollbackFailed, error.PublicationFailed => error.CommitUncertain,
            error.InvalidAttempt, error.DecodeFailed, error.InvalidTransaction, error.InvalidRecordedAnswer, error.InvalidRaceResult => error.InvalidRunState,
            else => error.StoreUnavailable,
        };
    }
};

fn readAnswer(arena: Allocator, record: attempt.Recorded) Error!Json {
    var parsed = try effect.OwnedExit.parse(arena, record.exit_json);
    defer parsed.deinit();
    if (parsed.value != .success) return error.InvalidRecordedAnswer;
    const output = parsed.value.success orelse return error.InvalidRecordedAnswer;
    const value = switch (record.source) {
        .answer => output,
        .race => race: {
            if (output != .object or !textEquals(output.object.get("_tag"), "answered")) return error.InvalidRaceResult;
            break :race output.object.get("value") orelse return error.InvalidRaceResult;
        },
    };
    var admitted = try human.schema.admitAnswer(arena, value);
    defer admitted.deinit();
    if (admitted != .ok) return error.InvalidRecordedAnswer;
    var json: Io.Writer.Allocating = .init(arena);
    defer json.deinit();
    human.schema.writeAdmitted(&json.writer, admitted.ok.value) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |cause| return cause,
    };
    return std.json.parseFromSliceLeaky(Json, arena, json.written(), .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidRecordedAnswer,
    };
}

fn stripSettlement(fields: *std.json.ObjectMap) void {
    for ([_][]const u8{ "result", "cancellation", "parked", "failure", "failureSites" }) |key| _ = fields.orderedRemove(key);
}

fn parse(allocator: Allocator, raw: []const u8, limit: usize) Error!std.json.Parsed(Json) {
    return canonical.parseLegacyDocument(allocator, raw, .{ .max_bytes = limit }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidRunState,
    };
}

fn validState(state: Json, flow: []const u8) Error!void {
    if (state != .object or !textEquals(state.object.get("flowName"), flow) or !state.object.contains("payload")) return error.InvalidRunState;
    const version = state.object.get("version") orelse return error.InvalidRunState;
    if (version != .integer or version.integer != 1) return error.InvalidRunState;
}

fn validCompletion(completion: Completion, encoded: EncodedCompletion) Error!void {
    const value = encoded.result;
    if (value != .object or !textEquals(value.object.get("_tag"), "Complete")) return error.InvalidRunState;
    const exit = value.object.get("exit") orelse return error.InvalidRunState;
    if (exit != .object or !textEquals(exit.object.get("_tag"), if (encoded.status == .completed) "Success" else "Failure")) return error.InvalidRunState;
    if (completion == .failed and encoded.status == .completed) return error.InvalidRunState;
}

fn textEquals(value: ?Json, expected: []const u8) bool {
    const actual = value orelse return false;
    return actual == .string and std.mem.eql(u8, actual.string, expected);
}

fn turnTime(context: ?*anyopaque, io: Io) human.Clock.Error!i64 {
    const clock: *const runs.Clock = @ptrCast(@alignCast(context orelse return error.InvalidClock));
    return now(clock.*, io) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        else => error.InvalidClock,
    };
}

fn now(clock: runs.Clock, io: Io) Error!i64 {
    const stamp = try clock.now_ms(clock.context, io);
    if (!run_model.validTime(stamp)) return error.InvalidRunState;
    return stamp;
}

fn waitingStatus(tx: *Tx, id: []const u8) Error!bool {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT CASE WHEN waiting_reason='quarantine' THEN 2 WHEN waiting_reason IS NOT NULL THEN 1 ELSE 0 END FROM flows_runs WHERE run_id=?1",
        .postgres => "SELECT CASE WHEN waiting_reason='quarantine' THEN 2 WHEN waiting_reason IS NOT NULL THEN 1 ELSE 0 END FROM flows_runs WHERE run_id=$1",
    };
    var status: ?i64 = null;
    _ = try tx.execute(sql, &.{.{ .text = id }}, .{ .context = &status, .row = integer });
    return switch (status orelse return error.FenceLost) {
        0 => false,
        1 => true,
        2 => error.RunQuarantined,
        else => error.Schema,
    };
}

fn clearWaiting(tx: *Tx, id: []const u8) Error!void {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "UPDATE flows_runs SET waiting_reason=NULL,waiting_token=NULL,waiting_request=NULL,waiting_wake_at_ms=NULL WHERE run_id=?1 AND waiting_reason IS NOT NULL",
        .postgres => "UPDATE flows_runs SET waiting_reason=NULL,waiting_token=NULL,waiting_request=NULL,waiting_wake_at_ms=NULL WHERE run_id=$1 AND waiting_reason IS NOT NULL",
    };
    _ = try tx.execute(sql, &.{.{ .text = id }}, null);
}

fn integer(context: ?*anyopaque, row: []const db.Field) DbError!void {
    const found: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (found.* != null or row.len != 1 or row[0].value != .integer) return error.Schema;
    found.* = row[0].value.integer;
}
