//! Pinned ActionPersistence for a HumanTask's unkeyed, sealed rejection step.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const human = @import("../human_task.zig");
const human_attempt = @import("human_attempt.zig");
const journal = @import("../journal.zig");
const journal_model = @import("../journal/model.zig");
const keys = @import("../keys.zig");
const history = @import("action_history.zig");
const rows = @import("action_attempt_rows.zig");
const native_journal = @import("../journal_upstream_store.zig");
const owner_lock = @import("../owned_flow_wait.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const runtime = @import("../human_task_runtime.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Json = std.json.Value;
const DbError = db.DatabaseError;
const max_outcome_bytes = 65_536;
const max_site_bytes = 16_384;

pub const Error = human_attempt.Error || error{ InvalidInvocation, AttemptAdmissionRejected };

/// Coordinates belong to the dispatcher. The HumanTask answer number only
/// identifies the action declaration and never supplies either counter.
pub const Coordinates = struct {
    ordinal: u53,
    durable_attempt: u53,
    site: ?[]const u8 = null,
};

pub const Identity = struct {
    invocation_key: [keys.KeyV1.prefix.len + 64]u8,
    step_key_digest: [64]u8,
};

pub const Receipt = struct {
    disposition: enum { recorded, adopted, replayed },
    identity: Identity,
    durable_attempt: u53,
    outcome_json: []const u8,
    outcome_digest: [64]u8,
    started_at_ms: i64,
    finished_at_ms: i64,
};

pub const CoordinatesSource = struct {
    context: ?*anyopaque,
    resolve: *const fn (?*anyopaque, *Tx, Allocator, runtime.Rejection) human_attempt.Error!Coordinates,
};

pub const Store = struct {
    journal_store: native_journal.Store,
    services: native_journal.AppendServices,
    clock: runs.Clock,
    consensus: runs.Consensus,
    source_id: []const u8,

    /// The pure rejection body, settled attempt row, and its owned journal
    /// lifecycle records commit together with the caller's transaction.
    pub fn recordInTransaction(store: Store, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, rejection: runtime.Rejection, coordinates: Coordinates) Error!waits.Owned(Receipt) {
        if (tx.writer != store.journal_store.writer or tx.writer.client.read_only) return error.InvalidTransaction;
        if (!run_model.validOwner(owner)) return error.InvalidInvocation;
        _ = try journal_model.identifierLength(store.source_id);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const address = try identity(scratch, store.services.digest, rejection, coordinates);
        var op: Operation = .{
            .store = store,
            .allocator = scratch,
            .owner = owner,
            .rejection = rejection,
            .coordinates = coordinates,
            .identity = address,
        };
        tx.savepoint(.{ .context = &op, .run = Operation.run }) catch |err| {
            if (err == error.InvalidStatement) if (op.refusal) |cause| return cause;
            return err;
        };
        return .{ .arena = arena, .value = op.receipt orelse return error.InvalidTransaction };
    }
};

pub const Dispatcher = struct {
    store: Store,
    coordinates: CoordinatesSource,

    pub fn recorder(dispatcher: *const Dispatcher) human_attempt.SealedRecorder {
        return .{ .context = @constCast(dispatcher), .record = record };
    }

    fn record(context: ?*anyopaque, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, rejection: runtime.Rejection) human_attempt.Error!void {
        const dispatcher: *const Dispatcher = @ptrCast(@alignCast(context orelse return error.InvalidAttempt));
        const coordinates = try dispatcher.coordinates.resolve(dispatcher.coordinates.context, tx, allocator, rejection);
        var receipt = dispatcher.store.recordInTransaction(tx, allocator, owner, rejection, coordinates) catch |err| switch (err) {
            error.InvalidInvocation => return error.InvalidAttempt,
            error.AttemptAdmissionRejected => return error.RejectionConflict,
            else => |cause| return cause,
        };
        receipt.deinit();
    }
};

/// Matches StepIdentity.allocationScope, invocationKey, and digestsOf for
/// this declaration. The stored key and the attempt digest are distinct.
pub fn identity(allocator: Allocator, digest: crypto.Digest, rejection: runtime.Rejection, coordinates: Coordinates) Error!Identity {
    try validate(allocator, rejection);
    var scope: std.Io.Writer.Allocating = .init(allocator);
    defer scope.deinit();
    scope.writer.print("action/{d}:{s}", .{ try utf16Length(rejection.step), rejection.step }) catch return error.OutOfMemory;
    if (coordinates.site) |site| {
        if (!owner_lock.validAddressPart(site, max_site_bytes)) return error.InvalidInvocation;
        scope.writer.print("/g:{d}:{s}", .{ try utf16Length(site), site }) catch return error.OutOfMemory;
    }
    var material: std.json.ObjectMap = .{};
    defer material.deinit(allocator);
    try material.put(allocator, "kind", .{ .string = "invocation" });
    try material.put(allocator, "runId", .{ .string = rejection.address.execution_id });
    try material.put(allocator, "parentScope", .{ .string = scope.written() });
    try material.put(allocator, "ordinal", .{ .integer = coordinates.ordinal });
    try material.put(allocator, "tier", .{ .string = "unsealed" });
    const key = keys.deriveKey(allocator, digest, .{ .object = material }) catch |err| switch (err) {
        error.OutOfMemory, error.DigestFailed => |cause| return cause,
        error.CanonicalizationFailed => return error.InvalidInvocation,
    };
    const text = key.text();
    return .{ .invocation_key = text, .step_key_digest = try digest.digest(&text) };
}

fn validate(allocator: Allocator, rejection: runtime.Rejection) Error!void {
    if (!run_model.identifier(rejection.address.execution_id) or journal.isCompanionRunId(rejection.address.execution_id) or
        !owner_lock.validAddressPart(rejection.address.flow_name, 16 * 1024) or rejection.attempt == 0 or
        rejection.attempt > human.max_attempt_budget or !owner_lock.validAddressPart(rejection.task, human.max_task_name_bytes) or
        !owner_lock.validAddressPart(rejection.reason, human.max_retained_rejection_chars)) return error.InvalidInvocation;
    const step = try std.fmt.allocPrint(allocator, "HumanTask/{s}#{d}/rejected", .{ rejection.task, rejection.attempt });
    defer allocator.free(step);
    const name = try std.fmt.allocPrint(allocator, "WaitFor/{s}#{d}", .{ rejection.task, rejection.attempt });
    defer allocator.free(name);
    if (!equal(rejection.step, step) or !equal(rejection.address.deferred_name, name)) return error.InvalidInvocation;
}

fn utf16Length(bytes: []const u8) Error!usize {
    const view = std.unicode.Utf8View.init(bytes) catch return error.InvalidInvocation;
    var next = view.iterator();
    var length: usize = 0;
    while (next.nextCodepointSlice()) |part| length += if (part.len == 4) @as(usize, 2) else 1;
    return length;
}

const terminal_meta = "{\"tier\":\"sealed\"}";

const Operation = struct {
    store: Store,
    allocator: Allocator,
    owner: runs.OwnerId,
    rejection: runtime.Rejection,
    coordinates: Coordinates,
    identity: Identity,
    receipt: ?Receipt = null,
    refusal: ?Error = null,

    fn run(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.receipt = op.apply(tx) catch |err| switch (err) {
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

    fn apply(op: *const Operation, tx: *Tx) Error!Receipt {
        const address = op.rejection.address;
        const scope: owner_lock.Scope = .{ .execution = address.execution_id, .flow = address.flow_name, .owner = op.owner };
        const consensus = op.store.consensus;
        if (!try scope.matches(tx) or !try consensus.vtable.guard(consensus.context, tx, address.execution_id, op.owner)) return error.FenceLost;
        const select = switch (tx.writer.client.dialect) {
            .sqlite => select_sqlite,
            .postgres => select_postgres,
        };
        const attempt_address = op.attemptAddress();
        const key = [_]db.Value{
            .{ .text = address.execution_id }, .{ .text = &op.identity.step_key_digest }, .{ .integer = op.coordinates.durable_attempt },
        };
        var capture: Capture = .{ .allocator = op.allocator };
        _ = try tx.execute(select, &(key ++ [_]db.Value{.{ .integer = max_outcome_bytes }}), .{ .context = &capture, .row = Capture.read });
        if (capture.row) |saved| if (equal(saved.state, "succeeded")) {
            const finished = saved.finished orelse return error.RejectionConflict;
            const outcome = saved.outcome orelse return error.RejectionConflict;
            if (!saved.clean or !try matchesMeta(op.allocator, saved.meta orelse return error.RejectionConflict) or
                !try matchesOutcome(op.allocator, outcome, op.rejection)) return error.RejectionConflict;
            // Pinned successful replay converges the finished announcement.
            try op.emit(tx, .{ .finished = .succeeded });
            return op.makeReceipt(.replayed, outcome, saved.started, finished);
        };

        const initial = try std.json.Stringify.valueAlloc(op.allocator, .{ .tier = "sealed", .admittedBy = .{
            .hostId = op.owner.host_id,
            .pid = op.owner.pid,
            .nonce = op.owner.nonce,
        } }, .{});
        const started = if (capture.row) |saved| stamp: {
            // The locked row and current run lease exclude a concurrent drive.
            // Adopt only the narrow pure action's unfinished admission format.
            if (!equal(saved.state, "running") or !saved.clean or saved.finished != null or saved.outcome != null or
                !try priorAdmission(op.allocator, saved.meta orelse return error.AttemptAdmissionRejected)) return error.AttemptAdmissionRejected;
            if (!try rows.patchMeta(tx, attempt_address, initial)) return error.AttemptAdmissionRejected;
            break :stamp saved.started;
        } else stamp: {
            const first = try op.now();
            if (!try rows.insert(tx, attempt_address, first, initial)) return error.AttemptAdmissionRejected;
            break :stamp first;
        };
        try op.emit(tx, .started);
        try op.emit(tx, .snapshot);
        const outcome = try std.json.Stringify.valueAlloc(op.allocator, .{
            .task = op.rejection.task,
            .attempt = op.rejection.attempt,
            .reason = op.rejection.reason,
        }, .{});
        const finished = try op.now();
        if (!try rows.finish(tx, attempt_address, .succeeded, finished, outcome, null, terminal_meta)) return error.AttemptAdmissionRejected;
        try op.emit(tx, .{ .finished = .succeeded });
        return op.makeReceipt(if (capture.row == null) .recorded else .adopted, outcome, started, finished);
    }

    fn now(op: *const Operation) Error!i64 {
        const clock = op.store.clock;
        const stamp = clock.now_ms(clock.context, op.store.journal_store.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return error.InvalidInvocation,
        };
        if (!run_model.validTime(stamp)) return error.InvalidInvocation;
        return stamp;
    }

    fn attemptAddress(op: *const Operation) history.Address {
        return .{ .run = op.rejection.address.execution_id, .digest = op.identity.step_key_digest, .number = op.coordinates.durable_attempt };
    }

    fn emit(op: *const Operation, tx: *Tx, phase: history.Phase) Error!void {
        const sink: history.Sink = .{ .store = op.store.journal_store, .services = op.store.services, .source = op.store.source_id };
        return sink.append(tx, op.allocator, op.owner, op.attemptAddress(), .sealed, op.identity.step_key_digest, phase);
    }

    fn makeReceipt(op: *const Operation, disposition: @FieldType(Receipt, "disposition"), outcome: []const u8, started: i64, finished: i64) Error!Receipt {
        return .{
            .disposition = disposition,
            .identity = op.identity,
            .durable_attempt = op.coordinates.durable_attempt,
            .outcome_json = outcome,
            .outcome_digest = try op.store.services.digest.digest(outcome),
            .started_at_ms = started,
            .finished_at_ms = finished,
        };
    }
};

const Stored = struct { state: []const u8, started: i64, finished: ?i64, outcome: ?[]const u8, meta: ?[]const u8, clean: bool };
const Capture = struct {
    allocator: Allocator,
    row: ?Stored = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) DbError!void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 6 or capture.row != null) return error.Schema;
        const started = try time(fields[1].value) orelse return error.Schema;
        if (fields[5].value != .integer) return error.Schema;
        capture.row = .{
            .state = try capture.text(fields[0].value) orelse return error.Schema,
            .started = started,
            .finished = try time(fields[2].value),
            .outcome = try capture.text(fields[3].value),
            .meta = try capture.text(fields[4].value),
            .clean = fields[5].value.integer == 1,
        };
    }

    fn time(value: db.Value) DbError!?i64 {
        if (value == .null) return null;
        if (value != .integer or !run_model.validTime(value.integer)) return error.Schema;
        return value.integer;
    }

    fn text(capture: *Capture, value: db.Value) DbError!?[]const u8 {
        if (value == .null) return null;
        if (value != .text or value.text.len > max_outcome_bytes) return error.Schema;
        return try capture.allocator.dupe(u8, value.text);
    }
};

const select_sqlite = "SELECT state,started_at_ms,finished_at_ms," ++
    " CASE WHEN length(CAST(outcome_json AS BLOB))<=?4 THEN outcome_json END," ++
    " CASE WHEN length(CAST(meta_json AS BLOB))<=?4 THEN meta_json END," ++
    " CASE WHEN checkpoint_json IS NULL AND error_json IS NULL AND (outcome_json IS NULL OR length(CAST(outcome_json AS BLOB))<=?4) THEN 1 ELSE 0 END" ++
    " FROM flows_attempts WHERE run_id=?1 AND step_key_digest=?2 AND attempt=?3";
const select_postgres = "SELECT state,started_at_ms::bigint,finished_at_ms::bigint," ++
    " CASE WHEN octet_length(outcome_json)<=$4 THEN outcome_json END, CASE WHEN octet_length(meta_json)<=$4 THEN meta_json END," ++
    " CASE WHEN checkpoint_json IS NULL AND error_json IS NULL AND (outcome_json IS NULL OR octet_length(outcome_json)<=$4) THEN 1 ELSE 0 END" ++
    " FROM flows_attempts WHERE run_id=$1 AND step_key_digest=$2 AND attempt=$3 FOR UPDATE";
fn decode(allocator: Allocator, bytes: []const u8) Error!std.json.Parsed(Json) {
    return canonical.parseLegacyDocument(allocator, bytes, .{ .max_bytes = max_outcome_bytes }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.RejectionConflict,
    };
}

fn matchesMeta(allocator: Allocator, raw: []const u8) Error!bool {
    var parsed = try decode(allocator, raw);
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const fields = parsed.value.object;
    return textEquals(fields.get("tier"), "sealed") and !fields.contains("keyed") and !fields.contains("nondeterministic") and !fields.contains("boundary");
}

fn priorAdmission(allocator: Allocator, raw: []const u8) Error!bool {
    var parsed = decode(allocator, raw) catch |err| switch (err) {
        error.RejectionConflict => return false,
        else => |cause| return cause,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const fields = parsed.value.object;
    const owner = fields.get("admittedBy") orelse return false;
    if (fields.count() != 2 or !textEquals(fields.get("tier"), "sealed") or owner != .object or owner.object.count() != 3) return false;
    const host = owner.object.get("hostId") orelse return false;
    const pid = owner.object.get("pid") orelse return false;
    const nonce = owner.object.get("nonce") orelse return false;
    if (host != .string or pid != .integer or pid.integer < 0 or nonce != .string) return false;
    return run_model.validOwner(.{ .host_id = host.string, .pid = @intCast(pid.integer), .nonce = nonce.string });
}

fn matchesOutcome(allocator: Allocator, raw: []const u8, rejection: runtime.Rejection) Error!bool {
    var parsed = try decode(allocator, raw);
    defer parsed.deinit();
    if (parsed.value != .object) return false;
    const fields = parsed.value.object;
    const attempt = fields.get("attempt") orelse return false;
    return fields.count() == 3 and attempt == .integer and attempt.integer == rejection.attempt and
        textEquals(fields.get("task"), rejection.task) and textEquals(fields.get("reason"), rejection.reason);
}

fn textEquals(value: ?Json, expected: []const u8) bool {
    const actual = value orelse return false;
    return actual == .string and equal(actual.string, expected);
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
