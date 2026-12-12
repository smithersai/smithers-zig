//! Owner-fenced SQL persistence for explicitly keyed action attempts.
const std = @import("std");
const canonical = @import("../canonical.zig");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const keys = @import("../keys.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const owner_lock = @import("../owned_flow_wait.zig");
const history = @import("action_history.zig");
const provenance = @import("provenance.zig");
const rows = @import("action_attempt_rows.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Json = std.json.Value;
const DbError = db.DatabaseError;

pub const cause = @import("action_cause.zig");
pub const local_key = @import("action_key_local.zig");
pub const Tier = history.Tier;
pub const History = history.Sink;
pub const Error = waits.Error || error{ InvalidAttempt, AttemptAdmissionRejected, AttemptConflict, UnsupportedBoundary };

/// The dispatcher supplies the exact key already derived by its ActionKey
/// policy and allocates the durable retry number. Neither is inferred here.
pub const Invocation = struct {
    flow: []const u8,
    run: []const u8,
    key: keys.StoredKey,
    number: u53,
    tier: Tier,
    nondeterministic: bool = false,
    /// A scheduler-supplied scoped digest for sealed lifecycle metadata only.
    cache_key: ?[64]u8 = null,
};

pub const Disposition = enum { parked, released, cancelled };
pub const Settlement = union(enum) {
    /// SQL null means void. Explicit JSON null is the four bytes `null`.
    succeeded: ?[]const u8,
    failed: []const u8,
    interrupted: struct { disposition: Disposition, cause_json: []const u8 },
};

pub const Record = struct {
    step_key_digest: [64]u8,
    number: u53,
    started_at_ms: i64,
    finished_at_ms: ?i64,
    heartbeat_at_ms: ?i64,
    metadata_json: []const u8,
    checkpoint_json: ?[]const u8,
    state: union(enum) { running, suspended, succeeded: ?[]const u8, failed: []const u8 },
};

/// The dispatcher holds its per-key admission permit across execution. Only
/// it can attest that a persisted running attempt can no longer be executing.
pub const RecoveryPermit = struct {
    context: ?*anyopaque,
    verify: *const fn (?*anyopaque, *Tx, Invocation, runs.OwnerId, runs.OwnerId) Error!bool,
};

pub const Command = union(enum) {
    observe,
    begin: runs.OwnerId,
    recover: struct { owner: runs.OwnerId, permit: RecoveryPermit },
    finish: struct { owner: runs.OwnerId, result: Settlement },
    /// Repairs a legacy missing finish announcement after verifying current ownership.
    converge: runs.OwnerId,
};

pub const Outcome = union(enum) {
    missing,
    observed: Record,
    started: Record,
    adopted: Record,
    finished: Record,
    preserved: Record,
};

pub const Store = struct {
    history: History,
    clock: runs.Clock,
    consensus: runs.Consensus,

    /// `observe` is a read-only view and can also use a readSnapshot connection.
    /// A persisted result can be inspected here even after an owner changed.
    pub fn apply(store: Store, allocator: Allocator, invocation: Invocation, command: Command) Error!waits.Owned(Outcome) {
        return store.run(null, allocator, invocation, command);
    }

    pub fn applyInTransaction(store: Store, tx: *Tx, allocator: Allocator, invocation: Invocation, command: Command) Error!waits.Owned(Outcome) {
        if (tx.writer != store.history.store.writer or tx.poisoned) return error.InvalidTransaction;
        return store.run(tx, allocator, invocation, command);
    }

    fn run(store: Store, scope: ?*Tx, allocator: Allocator, invocation: Invocation, command: Command) Error!waits.Owned(Outcome) {
        const writer = store.history.store.writer;
        if (writer.client.read_only and command != .observe) return error.InvalidTransaction;
        if (!run_model.identifier(invocation.run) or journal.isCompanionRunId(invocation.run) or
            !owner_lock.validAddressPart(invocation.flow, 16 * 1024)) return error.InvalidAttempt;
        if (invocation.cache_key) |digest| {
            if (invocation.tier != .sealed) return error.InvalidAttempt;
            _ = @import("../crypto.zig").parseDigest(&digest) catch return error.InvalidAttempt;
        }
        const key = invocation.key.encode() catch return error.InvalidAttempt;
        const address: history.Address = .{ .run = invocation.run, .digest = try store.history.services.digest.digest(&key), .number = invocation.number };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var op: Operation = .{ .store = store, .invocation = invocation, .address = address, .command = command, .arena = &arena };
        const body: db.Body = .{ .context = &op, .run = Operation.apply };
        const completed = if (scope) |tx| tx.savepoint(body) else if (writer.client.read_only) writer.readSnapshot(body) else writer.write(body);
        completed catch |err| {
            if (err == error.InvalidStatement) if (op.cause_error) |refusal| return refusal;
            return err;
        };
        return .{ .arena = arena, .value = op.result orelse return error.InvalidTransaction };
    }
};

const Crossing = enum { intended, parked, succeeded };
const Metadata = struct {
    owner: ?runs.OwnerId,
    crossing: ?Crossing,
    external_evidence: bool,
};

const Operation = struct {
    store: Store,
    invocation: Invocation,
    address: history.Address,
    command: Command,
    arena: *std.heap.ArenaAllocator,
    result: ?Outcome = null,
    cause_error: ?Error = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = op.arena.reset(.free_all);
        op.cause_error = null;
        op.result = op.write(tx, op.arena.allocator()) catch |err| switch (err) {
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
            => |cause_value| return cause_value,
            else => |refusal| {
                op.cause_error = refusal;
                return error.InvalidStatement;
            },
        };
    }

    fn write(op: *const Operation, tx: *Tx, scratch: Allocator) Error!Outcome {
        const owner = switch (op.command) {
            .observe => null,
            .begin, .converge => |value| value,
            .recover => |value| value.owner,
            .finish => |value| value.owner,
        };
        if (owner) |current| {
            try op.authorize(tx, current);
        } else if (!try hasExecution(tx, op.invocation)) return .missing;
        const found = try rows.get(tx, scratch, op.address, owner != null);
        const held = found orelse {
            if (op.command != .begin) return .missing;
            if (op.invocation.tier == .compensable) return error.UnsupportedBoundary;
            const current = owner orelse return error.InvalidTransaction;
            try op.insert(tx, scratch, current);
            return .{ .started = try op.read(tx, scratch) };
        };
        var document = try cause.parseJson(scratch, held.meta, false);
        defer document.deinit();
        const meta = try metadata(document.value, op.invocation);
        const record = try project(scratch, held);
        switch (op.command) {
            .observe, .begin => return .{ .observed = record },
            .converge => |current| {
                try supportedReplay(meta);
                if (terminal(record)) |status| try op.announce(tx, scratch, current, .{ .finished = status });
                return .{ .observed = record };
            },
            .recover => |recovery| {
                if (record.state != .running) return .{ .observed = record };
                const previous = meta.owner orelse return error.AttemptAdmissionRejected;
                if (!try recovery.permit.verify(recovery.permit.context, tx, op.invocation, previous, recovery.owner)) return error.AttemptAdmissionRejected;
                if (meta.crossing == .succeeded) {
                    // Its outcome was committed with its crossing already; keep the first bytes.
                    try op.settle(tx, scratch, recovery.owner, .succeeded, null, null, null);
                    return .{ .finished = try op.read(tx, scratch) };
                }
                if (op.invocation.tier == .compensable or meta.external_evidence or held.success != null or held.failure != null) return error.UnsupportedBoundary;
                const allocator = document.arena.allocator();
                try document.value.object.put(allocator, "admittedBy", try ownerJson(allocator, recovery.owner));
                const encoded = try encodeMeta(scratch, document.value);
                if (!try rows.patchMeta(tx, op.address, encoded)) return error.FenceLost;
                try op.announce(tx, scratch, recovery.owner, .started);
                try op.announce(tx, scratch, recovery.owner, .snapshot);
                return .{ .adopted = try op.read(tx, scratch) };
            },
            .finish => |request| return op.finish(tx, scratch, request.owner, request.result, held, meta, record),
        }
    }

    fn authorize(op: *const Operation, tx: *Tx, owner: runs.OwnerId) Error!void {
        if (!run_model.validOwner(owner)) return error.InvalidAttempt;
        const scope: owner_lock.Scope = .{ .execution = op.invocation.run, .flow = op.invocation.flow, .owner = owner };
        const strategy = op.store.consensus;
        if (!try scope.matches(tx) or !try strategy.vtable.guard(strategy.context, tx, op.invocation.run, owner)) return error.FenceLost;
    }

    fn insert(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId) Error!void {
        const meta = try declarationMeta(scratch, op.invocation, owner);
        if (!try rows.insert(tx, op.address, try op.now(tx), meta)) return error.AttemptAdmissionRejected;
        try op.announce(tx, scratch, owner, .started);
        try op.announce(tx, scratch, owner, .snapshot);
    }

    fn finish(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, result: Settlement, row: rows.Row, meta: Metadata, record: Record) Error!Outcome {
        try supportedReplay(meta);
        if (op.invocation.tier == .compensable) return error.UnsupportedBoundary;
        const command = try admitSettlement(scratch, result);
        if (terminal(record)) |status| {
            const requested = command orelse return error.AttemptConflict;
            if (status != requested.state or !optionalEqual(row.success, requested.success) or !optionalEqual(row.failure, requested.failure)) return error.AttemptConflict;
            try op.announce(tx, scratch, owner, .{ .finished = status });
            return .{ .observed = record };
        }
        if (meta.crossing == .succeeded) return error.UnsupportedBoundary;
        if (record.state != .running or row.success != null or row.failure != null) return error.AttemptAdmissionRejected;
        const prior = meta.owner orelse return error.FenceLost;
        if (!prior.eql(owner)) return error.FenceLost;
        const final = command orelse return .{ .preserved = record };
        const declaration = try declarationMeta(scratch, op.invocation, null);
        try op.settle(tx, scratch, owner, final.state, final.success, final.failure, declaration);
        return .{ .finished = try op.read(tx, scratch) };
    }

    fn settle(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, status: history.Final, success: ?[]const u8, failure: ?[]const u8, meta: ?[]const u8) Error!void {
        if (!try rows.finish(tx, op.address, status, try op.now(tx), success, failure, meta)) return error.FenceLost;
        try op.announce(tx, scratch, owner, .{ .finished = status });
    }

    fn announce(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, phase: history.Phase) Error!void {
        const cache = if (op.invocation.tier == .sealed) op.invocation.cache_key orelse op.address.digest else null;
        return op.store.history.append(tx, scratch, owner, op.address, op.invocation.tier, cache, phase);
    }

    fn now(op: *const Operation, tx: *Tx) Error!i64 {
        const clock = op.store.clock;
        const stamp = clock.now_ms(clock.context, tx.writer.io) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |problem| return problem,
            else => return error.InvalidAttempt,
        };
        if (!run_model.validTime(stamp)) return error.InvalidAttempt;
        return stamp;
    }

    fn read(op: *const Operation, tx: *Tx, allocator: Allocator) Error!Record {
        return project(allocator, try rows.get(tx, allocator, op.address, false) orelse return error.DecodeFailed);
    }
};

fn ownerJson(allocator: Allocator, owner: runs.OwnerId) Allocator.Error!Json {
    return provenance.object(allocator, &.{
        .{ "hostId", .{ .string = owner.host_id } }, .{ "pid", .{ .integer = @intCast(owner.pid) } }, .{ "nonce", .{ .string = owner.nonce } },
    });
}

fn declarationMeta(allocator: Allocator, invocation: Invocation, owner: ?runs.OwnerId) Allocator.Error![]const u8 {
    var meta = try provenance.object(allocator, &.{
        .{ "tier", .{ .string = @tagName(invocation.tier) } }, .{ "keyed", .{ .bool = true } },
    });
    if (invocation.nondeterministic) try meta.object.put(allocator, "nondeterministic", .{ .bool = true });
    if (owner) |value| try meta.object.put(allocator, "admittedBy", try ownerJson(allocator, value));
    return std.json.Stringify.valueAlloc(allocator, meta, .{});
}

fn metadata(value: Json, invocation: Invocation) Error!Metadata {
    if (value != .object) return error.DecodeFailed;
    const fields = value.object;
    const recorded_tier = jsonString(fields.get("tier")) orelse return error.DecodeFailed;
    if (!equal(recorded_tier, @tagName(invocation.tier))) return error.AttemptConflict;
    const keyed = fields.get("keyed") orelse return error.AttemptConflict;
    if (keyed != .bool or !keyed.bool) return error.AttemptConflict;
    const nondeterministic = fields.get("nondeterministic");
    if (nondeterministic) |value_flag| if (value_flag != .bool or !value_flag.bool) return error.DecodeFailed;
    if (invocation.nondeterministic != (nondeterministic != null)) return error.AttemptConflict;
    var owner: ?runs.OwnerId = null;
    if (fields.get("admittedBy")) |raw| {
        if (raw != .object) return error.DecodeFailed;
        const host = jsonString(raw.object.get("hostId")) orelse return error.DecodeFailed;
        const nonce = jsonString(raw.object.get("nonce")) orelse return error.DecodeFailed;
        const pid = raw.object.get("pid") orelse return error.DecodeFailed;
        if (pid != .integer or pid.integer < 0) return error.DecodeFailed;
        const current: runs.OwnerId = .{ .host_id = host, .pid = @intCast(pid.integer), .nonce = nonce };
        if (!run_model.validOwner(current)) return error.DecodeFailed;
        owner = current;
    }
    const crossing: ?Crossing = if (fields.get("effectCrossing")) |raw| std.meta.stringToEnum(Crossing, jsonString(raw) orelse return error.DecodeFailed) orelse return error.DecodeFailed else null;
    return .{ .owner = owner, .crossing = crossing, .external_evidence = fields.contains("boundary") or fields.contains("snapshotId") or
        fields.contains("boundarySnapshot") or fields.contains("hardViolation") or fields.contains("evidenceQuarantined") };
}

const EncodedSettlement = struct { state: history.Final, success: ?[]const u8 = null, failure: ?[]const u8 = null };

fn admitSettlement(allocator: Allocator, result: Settlement) Error!?EncodedSettlement {
    switch (result) {
        .succeeded => |value| {
            if (value) |raw| (try cause.parseJson(allocator, raw, true)).deinit();
            return .{ .state = .succeeded, .success = value };
        },
        .failed => |raw| {
            var decoded = try cause.Owned.parse(allocator, raw, .submission);
            defer decoded.deinit();
            if (decoded.interruptsOnly()) return error.InvalidAttempt;
            return .{ .state = .failed, .failure = raw };
        },
        .interrupted => |interruption| {
            var decoded = try cause.Owned.parse(allocator, interruption.cause_json, .submission);
            defer decoded.deinit();
            if (!decoded.interruptsOnly()) return error.InvalidAttempt;
            if (interruption.disposition != .cancelled) return null;
            return .{ .state = .failed, .failure = interruption.cause_json };
        },
    }
}

fn supportedReplay(meta: Metadata) Error!void {
    if (meta.external_evidence) return error.UnsupportedBoundary;
}

fn project(allocator: Allocator, row: rows.Row) Error!Record {
    const state = std.meta.stringToEnum(std.meta.Tag(@FieldType(Record, "state")), row.state) orelse return error.DecodeFailed;
    if (row.checkpoint) |checkpoint| (try cause.parseJson(allocator, checkpoint, false)).deinit();
    if (row.success) |raw| (try cause.parseJson(allocator, raw, false)).deinit();
    if (row.failure) |raw| (try cause.parseJson(allocator, raw, false)).deinit();
    const record: Record = .{
        .step_key_digest = row.address.digest,
        .number = row.address.number,
        .started_at_ms = row.started,
        .finished_at_ms = row.finished,
        .heartbeat_at_ms = row.heartbeat,
        .metadata_json = row.meta,
        .checkpoint_json = row.checkpoint,
        .state = switch (state) {
            .running => .running,
            .suspended => .suspended,
            .succeeded => .{ .succeeded = row.success },
            .failed => .{ .failed = row.failure orelse return error.DecodeFailed },
        },
    };
    if (terminal(record)) |status| {
        if (record.finished_at_ms == null or (status == .succeeded and row.failure != null)) return error.DecodeFailed;
    } else if (state == .running and record.finished_at_ms != null) return error.DecodeFailed;
    return record;
}

fn terminal(record: Record) ?history.Final {
    return switch (record.state) {
        .succeeded => .succeeded,
        .failed => .failed,
        .running, .suspended => null,
    };
}

fn encodeMeta(allocator: Allocator, meta: Json) Error![]const u8 {
    const encoded = canonical.serializeWith(allocator, meta, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    return switch (encoded) {
        .ok => |bytes| bytes,
        .refused => error.DecodeFailed,
    };
}

fn hasExecution(tx: *Tx, invocation: Invocation) Error!bool {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT 1 FROM flows_runs WHERE run_id=?1 AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB)" ++
            " AND json_type(state_json,'$.flowName')='text' AND CAST(execution_flow AS BLOB)=CAST(?2 AS BLOB)",
        .postgres => "SELECT 1 FROM flows_runs WHERE run_id=$1 AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8')" ++
            " AND pg_catalog.jsonb_typeof(state_json::jsonb #> '{flowName}')='string'" ++
            " AND pg_catalog.convert_to(execution_flow,'UTF8')=pg_catalog.convert_to($2,'UTF8')",
    };
    var found = false;
    _ = try tx.execute(sql, &.{ .{ .text = invocation.run }, .{ .text = invocation.flow } }, .{ .context = &found, .row = seen });
    return found;
}

fn seen(context: ?*anyopaque, fields: []const db.Field) DbError!void {
    const matched: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (matched.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    matched.* = true;
}

fn jsonString(optional: ?Json) ?[]const u8 {
    const value = optional orelse return null;
    return if (value == .string) value.string else null;
}

fn optionalEqual(left: ?[]const u8, right: ?[]const u8) bool {
    const value = left orelse return right == null;
    return if (right) |other| equal(value, other) else false;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
