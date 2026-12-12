//! The caller-owned storage boundary for pinned HumanTask attempts.
const std = @import("std");
const canonical = @import("../canonical.zig");
const db = @import("../database.zig");
const deferred = @import("../durable_deferred.zig");
const effect = @import("../effect_exit.zig");
const human = @import("../human_task.zig");
const runtime = @import("../human_task_runtime.zig");
const journal = @import("../journal.zig");
const owner_lock = @import("../owned_flow_wait.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const DbError = db.DatabaseError;

pub const Error = waits.Error || error{ InvalidAttempt, BranchUnavailable, RejectionConflict };
pub const Branch = enum { answered, timeout };
pub const Recorded = struct {
    source: enum { answer, race },
    exit_json: []const u8,
};
pub const Ready = struct {
    answer_exit_json: ?[]const u8,
    clock_ready: bool,
    due_at_ms: ?i64,
};
pub const Observation = union(enum) {
    waiting: ?i64,
    ready: Ready,
    answered: Recorded,
    timeout: Recorded,
};

/// The action dispatcher owns sealed key derivation, idempotency, and the
/// matching journal lifecycle. Record/replay the exact supplied result in tx.
pub const SealedRecorder = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, *Tx, Allocator, runs.OwnerId, runtime.Rejection) Error!void,
};

pub const Store = struct {
    waits: waits.Store,
    consensus: runs.Consensus,
    rejections: ?SealedRecorder = null,

    /// Replays a retained result or reports which contenders can run. A
    /// positive timeout arms the one shared durable clock on a race cache miss.
    pub fn inspectInTransaction(store: Store, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, attempt: runtime.Attempt) Error!waits.Owned(Observation) {
        return store.apply(tx, allocator, owner, attempt, .inspect);
    }

    /// Only a caller-chosen ready branch can become the first durable winner.
    /// A winner already recorded by another scoped drive is replayed verbatim.
    pub fn selectRaceInTransaction(store: Store, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, attempt: runtime.Attempt, branch: Branch) Error!waits.Owned(Observation) {
        if (attempt.deadline == null) return error.InvalidAttempt;
        return store.apply(tx, allocator, owner, attempt, .{ .select = branch });
    }

    /// Stages the park only while unresolved. On `.waiting`, the caller must
    /// commit its owner-fenced suspension and decision in the same outer scope.
    pub fn prepareParkInTransaction(store: Store, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, attempt: runtime.Attempt) Error!waits.Owned(Observation) {
        return store.apply(tx, allocator, owner, attempt, .park);
    }

    pub fn recordRejectionInTransaction(store: Store, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, attempt: runtime.Attempt, rejection: runtime.Rejection) Error!void {
        var outcome = try store.apply(tx, allocator, owner, attempt, .{ .reject = rejection });
        outcome.deinit();
    }

    fn apply(store: Store, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, attempt: runtime.Attempt, command: Command) Error!waits.Owned(Observation) {
        if (tx.writer != store.waits.writer or tx.writer.client.read_only) return error.InvalidTransaction;
        const scoped = try store.waits.inTransaction(tx);
        if (scoped.events == null or !run_model.validOwner(owner)) return error.InvalidAttempt;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var operation: Operation = .{
            .store = scoped,
            .consensus = store.consensus,
            .rejections = store.rejections,
            .owner = owner,
            .attempt = attempt,
            .command = command,
            .allocator = arena.allocator(),
        };
        tx.savepoint(.{ .context = &operation, .run = Operation.run }) catch |err| {
            if (err == error.InvalidStatement) if (operation.refusal) |cause| return cause;
            return err;
        };
        return .{ .arena = arena, .value = operation.result orelse return error.InvalidTransaction };
    }
};

const Command = union(enum) { inspect, select: Branch, park, reject: runtime.Rejection };

const Operation = struct {
    store: waits.Store,
    consensus: runs.Consensus,
    rejections: ?SealedRecorder,
    owner: runs.OwnerId,
    attempt: runtime.Attempt,
    command: Command,
    allocator: Allocator,
    refusal: ?Error = null,
    result: ?Observation = null,
    stamp: ?i64 = null,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.result = op.apply(tx) catch |err| switch (err) {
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

    fn apply(op: *Operation, tx: *Tx) Error!Observation {
        const name = try admit(op.allocator, op.attempt, op.store.limits);
        try op.lockOwner(tx);
        if (op.command == .reject) {
            const rejection = op.command.reject;
            if (!sameAddress(rejection.address, op.attempt.address) or rejection.attempt != op.attempt.number or
                !equal(rejection.task, name) or !validText(rejection.reason, human.max_retained_rejection_chars)) return error.InvalidAttempt;
            const expected = try std.fmt.allocPrint(op.allocator, "HumanTask/{s}#{d}/rejected", .{ name, op.attempt.number });
            if (!equal(rejection.step, expected)) return error.InvalidAttempt;
            const settled = try op.observe(false);
            if (settled != .answered) return error.InvalidAttempt;
            const recorder = op.rejections orelse return error.InvalidAttempt;
            try recorder.record(recorder.context, tx, op.allocator, op.owner, rejection);
            return settled;
        }
        const seen = try op.observe(true);
        switch (op.command) {
            .select => |branch| switch (seen) {
                .waiting => return error.BranchUnavailable,
                .ready => |ready| return op.select(branch, ready),
                .answered, .timeout => return seen,
            },
            .park => if (seen == .waiting) try op.park(tx),
            .inspect => {},
            .reject => return error.InvalidAttempt,
        }
        return seen;
    }

    fn observe(op: *Operation, arm: bool) Error!Observation {
        const address = op.attempt.address;
        if (op.attempt.deadline) |timeout| {
            const race = sibling(address, timeout.race_deferred);
            if (try op.readExit(race)) |recorded| {
                const settled = try raceResult(op.allocator, recorded);
                try op.consume(race);
                return settled;
            }
            // Rejection recording only observes a previously settled decision.
            if (!arm) return .{ .waiting = null };
            const answer = try op.readExit(address);
            if (answer) |raw| try checkExit(op.allocator, raw, true);
            if (timeout.duration_ms == 0) return .{ .ready = .{
                .answer_exit_json = answer,
                .clock_ready = true,
                .due_at_ms = null,
            } };
            const due = try op.schedule(timeout);
            const tick = try op.readExit(sibling(address, timeout.clock_deferred));
            if (tick) |raw| try checkExit(op.allocator, raw, false);
            if (answer == null and tick == null) return .{ .waiting = due };
            return .{ .ready = .{ .answer_exit_json = answer, .clock_ready = tick != null, .due_at_ms = due } };
        }
        const raw = try op.readExit(address) orelse return .{ .waiting = null };
        try checkExit(op.allocator, raw, true);
        try op.consume(address);
        return .{ .answered = .{ .source = .answer, .exit_json = raw } };
    }

    fn select(op: *Operation, branch: Branch, ready: Ready) Error!Observation {
        const timeout = op.attempt.deadline orelse return error.InvalidAttempt;
        const address = op.attempt.address;
        var output: std.Io.Writer.Allocating = .init(op.allocator);
        defer output.deinit();
        output.writer.writeAll("{\"_id\":\"Exit\",\"_tag\":\"Success\",\"value\":{") catch return error.OutOfMemory;
        switch (branch) {
            .answered => {
                const raw = ready.answer_exit_json orelse return error.BranchUnavailable;
                var parsed = try effect.OwnedExit.parse(op.allocator, raw);
                defer parsed.deinit();
                if (parsed.value != .success) return error.DecodeFailed;
                const value = parsed.value.success orelse return error.DecodeFailed;
                var admitted = try human.schema.admitAnswer(op.allocator, value);
                defer admitted.deinit();
                if (admitted != .ok) return error.DecodeFailed;
                output.writer.writeAll("\"_tag\":\"answered\",\"value\":") catch return error.OutOfMemory;
                human.schema.writeAdmitted(&output.writer, admitted.ok.value) catch |err| switch (err) {
                    error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
                    else => return error.DecodeFailed,
                };
                try op.consume(address);
            },
            .timeout => {
                if (!ready.clock_ready) return error.BranchUnavailable;
                output.writer.writeAll("\"_tag\":\"timeout\"") catch return error.OutOfMemory;
                if (timeout.duration_ms != 0) try op.consume(sibling(address, timeout.clock_deferred));
            },
        }
        output.writer.writeAll("}}") catch return error.OutOfMemory;
        const race = sibling(address, timeout.race_deferred);
        var receipt = try op.store.apply(op.allocator, .{ .complete_deferred = .{
            .address = race,
            .exit_json = output.written(),
            .completed_at_ms = try op.now(),
        } });
        defer receipt.deinit();
        const stored = switch (receipt.value.complete_deferred) {
            .completed, .existing => |completion| completion.row.exit_json,
            .not_found => return error.FenceLost,
        };
        return raceResult(op.allocator, try op.allocator.dupe(u8, stored));
    }

    fn schedule(op: *Operation, deadline: runtime.Deadline) Error!i64 {
        const address = op.attempt.address;
        const clock: waits.ClockAddress = .{ .flow_name = address.flow_name, .execution_id = address.execution_id, .clock_name = deadline.clock_name };
        var existing = try op.store.clockRow(op.allocator, clock);
        defer existing.deinit();
        const due = if (existing.value) |row| row.due_at_ms else try dueAt(try op.now(), deadline.duration_ms);
        var receipt = try op.store.apply(op.allocator, .{ .schedule_clock = .{ .owner = op.owner, .row = .{
            .address = clock,
            .deferred_name = deadline.clock_deferred,
            .due_at_ms = due,
        } } });
        defer receipt.deinit();
        const row = switch (receipt.value.schedule_clock) {
            .scheduled, .existing => |row| row,
        };
        if (!equal(row.deferred_name, deadline.clock_deferred)) return error.InvalidAttempt;
        return row.due_at_ms;
    }

    fn readExit(op: *Operation, address: waits.DeferredAddress) Error!?[]const u8 {
        var held = try op.store.deferred(op.allocator, address);
        defer held.deinit();
        return if (held.value) |row| try op.allocator.dupe(u8, row.exit_json) else null;
    }

    fn consume(op: *Operation, address: waits.DeferredAddress) Error!void {
        var consumed = try op.store.apply(op.allocator, .{ .consume_deferred = .{ .address = address, .at_ms = try op.now() } });
        consumed.deinit();
    }

    fn now(op: *Operation) Error!i64 {
        if (op.stamp) |value| return value;
        const value = op.store.clock.now_ms(op.store.clock.context, op.store.writer.io) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |cause| return cause,
            else => return error.InvalidWait,
        };
        if (!run_model.validTime(value)) return error.InvalidWait;
        op.stamp = value;
        return value;
    }

    fn lockOwner(op: *const Operation, tx: *Tx) Error!void {
        const input = op.attempt.address;
        const scope: owner_lock.Scope = .{ .execution = input.execution_id, .flow = input.flow_name, .owner = op.owner };
        if (!try scope.matches(tx) or !try op.consensus.vtable.guard(op.consensus.context, tx, input.execution_id, op.owner)) return error.FenceLost;
    }

    fn park(op: *const Operation, tx: *Tx) Error!void {
        const wait = op.attempt.waiting;
        const sql = switch (tx.writer.client.dialect) {
            .sqlite => "UPDATE flows_runs SET waiting_reason=?2,waiting_token=?3,waiting_request=?4,waiting_wake_at_ms=NULL WHERE run_id=?1",
            .postgres => "UPDATE flows_runs SET waiting_reason=$2,waiting_token=$3,waiting_request=$4,waiting_wake_at_ms=NULL WHERE run_id=$1",
        };
        if (try tx.execute(sql, &.{
            .{ .text = op.attempt.address.execution_id }, .{ .text = wait.reason }, .{ .text = wait.token }, .{ .text = wait.request },
        }, null) != 1) return error.FenceLost;
    }
};

fn admit(allocator: Allocator, attempt: runtime.Attempt, limits: waits.Limits) Error![]const u8 {
    const address = attempt.address;
    if (!validText(address.flow_name, limits.max_address_bytes) or !validText(address.execution_id, limits.max_address_bytes) or
        !validText(address.deferred_name, limits.max_address_bytes) or journal.isCompanionRunId(address.execution_id) or
        human.answerAttempt(address.deferred_name) != attempt.number or !equal(attempt.waiting.reason, "approval") or
        !validText(attempt.waiting.request, limits.max_payload_bytes)) return error.InvalidAttempt;
    var token = deferred.TokenParsed.parse(allocator, attempt.waiting.token) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidAttempt,
    };
    defer token.deinit();
    if (!sameAddress(address, token.address)) return error.InvalidAttempt;
    const split = std.mem.lastIndexOfScalar(u8, address.deferred_name, '#') orelse return error.InvalidAttempt;
    const name = address.deferred_name["WaitFor/".len..split];
    if (!validText(name, human.max_task_name_bytes)) return error.InvalidAttempt;
    try admitQuestion(allocator, attempt, name);
    if (attempt.deadline) |timer| {
        if (!std.math.isFinite(timer.duration_ms) or timer.duration_ms < 0 or timer.duration_ms > @as(f64, @floatFromInt(std.math.maxInt(u53)))) return error.InvalidAttempt;
        const clock = try std.fmt.allocPrint(allocator, "HumanTask/{s}/timeout", .{name});
        const clock_deferred = try std.fmt.allocPrint(allocator, "DurableClock/HumanTask/{s}/timeout", .{name});
        const race = try std.fmt.allocPrint(allocator, "raceAll/HumanTask/{s}#{d}", .{ name, attempt.number });
        if (!equal(timer.clock_name, clock) or !equal(timer.clock_deferred, clock_deferred) or !equal(timer.race_deferred, race)) return error.InvalidAttempt;
    }
    return name;
}

fn admitQuestion(allocator: Allocator, attempt: runtime.Attempt, name: []const u8) Error!void {
    var parsed = canonical.parseLegacyDocument(allocator, attempt.waiting.request, .{ .max_bytes = attempt.waiting.request.len }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidAttempt,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidAttempt;
    const fields = parsed.value.object;
    const task = fields.get("task") orelse return error.InvalidAttempt;
    const task_name = fields.get("name") orelse return error.InvalidAttempt;
    const kind = fields.get("kind") orelse return error.InvalidAttempt;
    const prompt = fields.get("prompt") orelse return error.InvalidAttempt;
    const number = fields.get("attempt") orelse return error.InvalidAttempt;
    const maximum = fields.get("maxAttempts") orelse return error.InvalidAttempt;
    if (task != .string or !equal(task.string, "human") or task_name != .string or !equal(task_name.string, name) or
        kind != .string or std.meta.stringToEnum(human.Kind, kind.string) == null or prompt != .string or
        number != .integer or number.integer != attempt.number or maximum != .integer or maximum.integer < attempt.number or
        maximum.integer > human.max_attempt_budget) return error.InvalidAttempt;
}

fn dueAt(stamp: i64, duration: f64) Error!i64 {
    const due = @as(f64, @floatFromInt(stamp)) + duration;
    if (due > @as(f64, @floatFromInt(std.math.maxInt(u53))) or @trunc(due) != due) return error.InvalidWait;
    return @intFromFloat(due);
}

fn checkExit(allocator: Allocator, raw: []const u8, require_value: bool) Error!void {
    var parsed = try effect.OwnedExit.parse(allocator, raw);
    defer parsed.deinit();
    if (parsed.value != .success or ((parsed.value.success != null) != require_value)) return error.DecodeFailed;
}

fn raceResult(allocator: Allocator, raw: []const u8) Error!Observation {
    var parsed = try effect.OwnedExit.parse(allocator, raw);
    defer parsed.deinit();
    if (parsed.value != .success) return error.DecodeFailed;
    const value = parsed.value.success orelse return error.DecodeFailed;
    if (value != .object) return error.DecodeFailed;
    const tag = value.object.get("_tag") orelse return error.DecodeFailed;
    if (tag != .string) return error.DecodeFailed;
    const record: Recorded = .{ .source = .race, .exit_json = raw };
    if (equal(tag.string, "answered") and value.object.contains("value")) return .{ .answered = record };
    if (equal(tag.string, "timeout")) return .{ .timeout = record };
    return error.DecodeFailed;
}

fn sibling(address: waits.DeferredAddress, name: []const u8) waits.DeferredAddress {
    return .{ .flow_name = address.flow_name, .execution_id = address.execution_id, .deferred_name = name };
}

fn sameAddress(expected: waits.DeferredAddress, actual: waits.DeferredAddress) bool {
    return equal(expected.flow_name, actual.flow_name) and equal(expected.execution_id, actual.execution_id) and equal(expected.deferred_name, actual.deferred_name);
}

fn equal(expected: []const u8, actual: []const u8) bool {
    return std.mem.eql(u8, expected, actual);
}

const validText = owner_lock.validAddressPart;
