//! Owner-fenced SQL persistence for explicitly keyed action attempts.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const keys = @import("../keys.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const owner_lock = @import("../owned_flow_wait.zig");
const history = @import("action_history.zig");
const generation = @import("step_cache_publish_sql.zig").generation;
const provenance = @import("provenance.zig");
const rows = @import("action_attempt_rows.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;
const Json = std.json.Value;
const DbError = db.DatabaseError;

pub const cause = @import("action_cause.zig");
pub const local_key = @import("action_key_local.zig");
pub const replay_key = @import("action_replay_key.zig");
pub const Survivors = rows.Survivors;
pub const SurvivorError = rows.Error || crypto.DigestError || error{InvalidAttempt};
pub const pruned_prefix_scan_limit = rows.pruned_prefix_scan_limit;
pub const Tier = history.Tier;
pub const History = history.Sink;
pub const boundary = @import("action_boundary_model.zig");
pub const FactError = DbError || journal.JournalError || error{ InvalidActionFact, PersistedFactOutcomeMissing, DigestFailed };
pub const Error = waits.Error || boundary.Error || FactError || error{ InvalidAttempt, AttemptAdmissionRejected, AttemptConflict, UnsupportedBoundary };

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

/// Action declarations opt into individual facts. The trusted callbacks run
/// in the existing owner-fenced transaction and only see committed row bytes.
pub const Facts = struct {
    context: ?*anyopaque = null,
    invoked: ?Invoke = null,
    step_settled: ?Settle = null,
    call_settled: ?Settle = null,

    const Invoke = *const fn (?*anyopaque, *Tx, Allocator, Invocation, runs.OwnerId) FactError!void;
    const Settle = *const fn (?*anyopaque, *Tx, Allocator, Invocation, runs.OwnerId, []const u8) FactError!void;

    fn observesResult(facts: Facts) bool {
        return facts.step_settled != null or facts.call_settled != null;
    }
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
    preparation: ?boundary.Prepared = null,
    copy_back: ?boundary.CopyBackReference = null,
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
    boundary_open: boundary.Authority,
    boundary_converge: boundary.Authority,
    boundary_prepare: boundary.Plan,
    boundary_check: boundary.Plan,
    boundary_bind_escrow: boundary.BindCopyBack,
    boundary_finish: boundary.Completion,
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
    facts: Facts = .{},

    /// `observe` is a read-only view and can also use a readSnapshot connection.
    /// A persisted result can be inspected here even after an owner changed.
    pub fn apply(store: Store, allocator: Allocator, invocation: Invocation, command: Command) Error!waits.Owned(Outcome) {
        return store.run(null, allocator, invocation, command);
    }

    pub fn applyInTransaction(store: Store, tx: *Tx, allocator: Allocator, invocation: Invocation, command: Command) Error!waits.Owned(Outcome) {
        if (tx.writer != store.history.store.writer or tx.poisoned) return error.InvalidTransaction;
        return store.run(tx, allocator, invocation, command);
    }

    pub fn attemptSurvivors(store: Store, scope: ?*Tx, run_id: []const u8, key: keys.StoredKey) SurvivorError!?Survivors {
        if (!run_model.identifier(run_id) or journal.isCompanionRunId(run_id)) return error.InvalidAttempt;
        const text = key.encode() catch return error.InvalidAttempt;
        const digest = try store.history.services.digest.digest(&text);
        return rows.survivors(store.history.store.writer, scope, run_id, &digest);
    }

    /// A supplied transaction preserves the caller's existing read view
    /// across each candidate probe.
    pub fn resolveReplayKey(store: Store, scope: ?*Tx, allocator: Allocator, run_id: []const u8, origins: []const []const u8, derive: replay_key.Derivation) replay_key.Error!keys.StoredKey {
        if (!run_model.identifier(run_id) or journal.isCompanionRunId(run_id)) return error.InvalidAttempt;
        const writer = store.history.store.writer;
        if (scope) |tx| if (tx.writer != writer or tx.poisoned) return error.InvalidTransaction;
        var probe: ReplayProbe = .{ .store = store, .scope = scope };
        return replay_key.resolve(allocator, writer.io, run_id, origins, derive, .{ .context = &probe, .held = ReplayProbe.held });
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

const ReplayProbe = struct {
    store: Store,
    scope: ?*Tx,

    fn held(context: ?*anyopaque, _: std.Io, run: []const u8, key: keys.StoredKey) replay_key.Error!bool {
        const probe: *const ReplayProbe = @ptrCast(@alignCast(context orelse return error.InvalidAttempt));
        return (try probe.store.attemptSurvivors(probe.scope, run, key)) != null;
    }
};

const Crossing = enum { intended, parked, succeeded };
const Metadata = struct {
    owner: ?runs.OwnerId,
    crossing: ?Crossing,
    external_evidence: bool,
    preparation: ?boundary.Prepared,
    copy_back: ?boundary.CopyBackReference,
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
            .boundary_open, .boundary_converge => |value| value.owner,
            .boundary_prepare, .boundary_check => |value| value.authority.owner,
            .boundary_bind_escrow => |value| value.authority.owner,
            .boundary_finish => |value| value.authority.owner,
        };
        if (owner) |current| {
            try op.authorize(tx, current);
        } else if (!try hasExecution(tx, op.invocation)) return .missing;
        switch (op.command) {
            .boundary_open, .boundary_converge => |current| try op.checkBoundaryGeneration(tx, current),
            else => {},
        }
        const found = try rows.get(tx, scratch, op.address, owner != null);
        const held = found orelse {
            if (op.command != .begin and op.command != .boundary_open) return .missing;
            if (op.invocation.tier == .compensable) return error.UnsupportedBoundary;
            const current = owner orelse return error.InvalidTransaction;
            try op.insert(tx, scratch, current);
            return .{ .started = try op.read(tx, scratch) };
        };
        var document = try cause.parseJson(scratch, held.meta, false);
        defer document.deinit();
        const meta = try metadata(document.value, op.invocation);
        const record = try project(scratch, held, meta.preparation, meta.copy_back);
        switch (op.command) {
            .observe => return .{ .observed = record },
            .begin => |current| {
                if (terminal(record) != null) try op.emitInvoked(tx, scratch, current);
                return .{ .observed = record };
            },
            .converge => |current| {
                try supportedReplay(meta);
                if (terminal(record)) |status| {
                    try op.emitInvoked(tx, scratch, current);
                    try op.finishHistory(tx, scratch, current, status, record, null);
                }
                return .{ .observed = record };
            },
            .recover => |recovery| {
                if (record.state != .running) return .{ .observed = record };
                if (meta.copy_back != null) return error.AttemptAdmissionRejected;
                const previous = meta.owner orelse return error.AttemptAdmissionRejected;
                if (!try recovery.permit.verify(recovery.permit.context, tx, op.invocation, previous, recovery.owner)) return error.AttemptAdmissionRejected;
                if (meta.crossing == .succeeded) {
                    // Its outcome was committed with its crossing already; keep the first bytes.
                    try op.emitInvoked(tx, scratch, recovery.owner);
                    try op.settle(tx, scratch, recovery.owner, .succeeded, null, null, null, null);
                    return .{ .finished = try op.read(tx, scratch) };
                }
                if (op.invocation.tier == .compensable or meta.external_evidence or held.success != null or held.failure != null) return error.UnsupportedBoundary;
                const allocator = document.arena.allocator();
                _ = document.value.object.orderedRemove(boundary.preparation_member);
                try document.value.object.put(allocator, "admittedBy", try ownerJson(allocator, recovery.owner));
                const encoded = try encodeMeta(scratch, document.value);
                if (!try rows.patchMeta(tx, op.address, encoded)) return error.FenceLost;
                try op.announce(tx, scratch, recovery.owner, .started);
                try op.emitInvoked(tx, scratch, recovery.owner);
                try op.announce(tx, scratch, recovery.owner, .snapshot);
                return .{ .adopted = try op.read(tx, scratch) };
            },
            .finish => |request| return op.finish(tx, scratch, request.owner, request.result, held, meta, record),
            .boundary_open => |current| {
                if (terminal(record) != null) {
                    try op.emitInvoked(tx, scratch, current.owner);
                    try op.emitStepFact(tx, scratch, current.owner, record);
                    try op.convergeDeviation(tx, scratch, current.owner, record, document.value);
                } else {
                    if (meta.copy_back != null) return error.AttemptAdmissionRejected;
                    try verifyRunningBoundary(meta, record, current.owner);
                }
                return .{ .observed = record };
            },
            .boundary_converge => |current| {
                if (terminal(record) != null) try op.emitInvoked(tx, scratch, current.owner);
                try op.emitStepFact(tx, scratch, current.owner, record);
                try op.convergeDeviation(tx, scratch, current.owner, record, document.value);
                if (record.state == .succeeded and op.store.facts.observesResult())
                    try op.announce(tx, scratch, current.owner, .{ .finished = .succeeded });
                try op.emitCallFact(tx, scratch, current.owner, record);
                return .{ .observed = record };
            },
            .boundary_check, .boundary_prepare => |request| return op.prepareBoundary(tx, scratch, request, record, meta, document.value, op.command == .boundary_prepare),
            .boundary_bind_escrow => |request| return op.bindEscrow(tx, scratch, request, held, record, meta, document.value),
            .boundary_finish => |request| return op.finishBoundary(tx, scratch, request, held, record, meta),
        }
    }

    fn prepareBoundary(
        op: *const Operation,
        tx: *Tx,
        scratch: Allocator,
        request: boundary.Plan,
        record: Record,
        meta: Metadata,
        original: Json,
        persist: bool,
    ) Error!Outcome {
        try op.checkBoundaryGeneration(tx, request.authority);
        if (!request.prepared.valid() or request.prepared.generation != request.authority.generation) return error.InvalidBoundaryEvidence;
        if (terminal(record) != null and !persist) {
            try op.emitStepFact(tx, scratch, request.authority.owner, record);
            try op.convergeDeviation(tx, scratch, request.authority.owner, record, original);
            return .{ .observed = record };
        }
        try verifyRunningBoundary(meta, record, request.authority.owner);
        if (persist and meta.copy_back != null) return error.AttemptAdmissionRejected;
        if (meta.preparation) |saved| {
            if (!saved.eql(request.prepared)) return error.BoundaryPreparationChanged;
            return .{ .observed = record };
        }
        if (!persist) return error.BoundaryPreparationChanged;
        var next = try cloneFields(scratch, original);
        try next.object.put(scratch, boundary.preparation_member, try request.prepared.encode(scratch));
        if (!try rows.patchMeta(tx, op.address, try encodeMeta(scratch, next))) return error.FenceLost;
        return .{ .observed = try op.read(tx, scratch) };
    }

    fn bindEscrow(op: *const Operation, tx: *Tx, scratch: Allocator, request: boundary.BindCopyBack, row: rows.Row, record: Record, meta: Metadata, original: Json) Error!Outcome {
        try op.checkBoundaryGeneration(tx, request.authority);
        try verifyRunningBoundary(meta, record, request.authority.owner);
        if (!request.prepared.valid() or request.prepared.generation != request.authority.generation or
            !request.prepared.read_set_verified or request.prepared.mode != .hard) return error.InvalidBoundaryEvidence;
        const prepared = meta.preparation orelse return error.BoundaryPreparationChanged;
        if (!prepared.eql(request.prepared)) return error.BoundaryPreparationChanged;
        if (meta.external_evidence or meta.crossing != null or row.success != null or row.failure != null)
            return error.UnsupportedBoundary;
        if (meta.copy_back) |recorded| {
            if (!boundary.CopyBackReference.sameOptional(recorded, request.reference)) return error.CopyBackEscrowChanged;
            return .{ .observed = record };
        }
        var next = try cloneFields(scratch, original);
        try next.object.put(scratch, boundary.escrow_member, try request.reference.encode(scratch));
        if (!try rows.patchMeta(tx, op.address, try encodeMeta(scratch, next))) return error.FenceLost;
        return .{ .observed = try op.read(tx, scratch) };
    }

    fn finishBoundary(op: *const Operation, tx: *Tx, scratch: Allocator, request: boundary.Completion, previous: rows.Row, record: Record, meta: Metadata) Error!Outcome {
        try op.checkBoundaryGeneration(tx, request.authority);
        if (request.prepared) |prepared| {
            if (!prepared.valid() or prepared.generation != request.authority.generation) return error.InvalidBoundaryEvidence;
        } else if (request.result != .refusal) return error.InvalidBoundaryEvidence;
        if (terminal(record) == null) {
            if (!boundary.CopyBackReference.sameOptional(meta.copy_back, request.escrow)) return error.CopyBackEscrowChanged;
            if (meta.copy_back != null and request.result != .success) return error.AttemptAdmissionRejected;
        }
        var final_meta = try declarationValue(scratch, op.invocation, null);
        var violation: ?std.json.Parsed(Json) = null;
        defer if (violation) |*document| document.deinit();
        var unverified = false;
        var deviation: ?boundary.Deviation = null;
        const final = switch (request.result) {
            .success => |success| blk: {
                const prepared = request.prepared orelse return error.InvalidBoundaryEvidence;
                deviation = success.evidence.deviation;
                if (deviation != null and prepared.mode != .expected) return error.InvalidBoundaryEvidence;
                try final_meta.object.put(scratch, "boundary", try success.evidence.encode(scratch));
                if (prepared.read_set_verified) try final_meta.object.put(scratch, "readSetVerified", .{ .bool = true });
                unverified = prepared.mode == .hard and !prepared.read_set_verified and success.evidence.proof == .complete;
                break :blk try admitSettlement(scratch, .{ .succeeded = success.result_json });
            },
            .refusal => |refused| blk: {
                var decoded = try cause.Owned.parse(scratch, refused.cause_json, .submission);
                defer decoded.deinit();
                var known = false;
                var hard = false;
                for (decoded.reasons) |reason| if (boundary.fault(reason)) |fault| {
                    known = true;
                    hard = hard or fault.hard();
                };
                if (!known) return error.InvalidBoundaryEvidence;
                if (hard) violation = try cause.parseJson(scratch, refused.cause_json, true);
                break :blk EncodedSettlement{ .state = .failed, .failure = refused.cause_json };
            },
            .failed => |raw| blk: {
                var decoded = try cause.Owned.parse(scratch, raw, .submission);
                defer decoded.deinit();
                for (decoded.reasons) |reason| switch (boundary.fault(reason) orelse continue) {
                    .undeclared_read, .undeclared_write => {
                        violation = try cause.parseJson(scratch, raw, true);
                        break;
                    },
                    else => {},
                };
                break :blk try admitSettlement(scratch, .{ .failed = raw });
            },
            .interrupted => |interruption| try admitSettlement(scratch, .{ .interrupted = .{
                .disposition = switch (interruption.disposition) {
                    .parked => .parked,
                    .released => .released,
                    .cancelled => .cancelled,
                },
                .cause_json = interruption.cause_json,
            } }),
        };
        if (violation != null) try final_meta.object.put(scratch, "hardViolation", .{ .bool = true });
        const encoded = try std.json.Stringify.valueAlloc(scratch, final_meta, .{});
        if (terminal(record)) |status| {
            const completed = final orelse return error.AttemptConflict;
            if (status != completed.state or !optionalEqual(previous.success, completed.success) or
                !optionalEqual(previous.failure, completed.failure) or !equal(encoded, previous.meta)) return error.AttemptConflict;
            if (op.store.facts.observesResult())
                try op.finishHistory(tx, scratch, request.authority.owner, status, record, deviation);
            return .{ .observed = record };
        }
        try verifyRunningBoundary(meta, record, request.authority.owner);
        if (previous.success != null or previous.failure != null) return error.UnsupportedBoundary;
        if (meta.preparation) |prepared| {
            if (!prepared.eql(request.prepared orelse return error.BoundaryPreparationChanged)) return error.BoundaryPreparationChanged;
        } else if (request.prepared != null) return error.BoundaryPreparationChanged;
        const completed = final orelse return .{ .preserved = record };
        if (violation) |failure| try op.hardViolation(tx, scratch, request.authority.owner, failure.value);
        try op.settle(tx, scratch, request.authority.owner, completed.state, completed.success, completed.failure, encoded, deviation);
        if (unverified) try op.unverifiedReads(tx, scratch, request.authority.owner);
        return .{ .finished = try op.read(tx, scratch) };
    }

    fn checkBoundaryGeneration(op: *const Operation, tx: *Tx, authority: boundary.Authority) Error!void {
        if (op.invocation.tier != .sealed) return error.UnsupportedBoundary;
        if (tx.writer.client.dialect == .postgres)
            _ = try tx.execute("LOCK TABLE flows_journal_events, flows_journal_checkpoints, flows_journal_generations IN SHARE ROW EXCLUSIVE MODE", &.{}, null);
        if (try generation(tx, op.address.run) != authority.generation) return error.GenerationChanged;
    }

    fn convergeDeviation(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, record: Record, meta: Json) Error!void {
        if (record.state != .succeeded or meta != .object) return;
        const settled = meta.object.get("boundary") orelse return;
        if (settled != .object) return;
        const raw = settled.object.get("deviation") orelse return;
        const deviation = try boundary.Deviation.decode(raw, scratch);
        try op.expectedDeviation(tx, scratch, owner, deviation);
        try op.announce(tx, scratch, owner, .{ .finished = .succeeded });
    }

    fn expectedDeviation(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, deviation: boundary.Deviation) Error!void {
        const source = try std.fmt.allocPrint(scratch, "{s}:attempt:{s}:{d}:deviation", .{ op.store.history.source, &op.address.digest, op.address.number });
        const key = op.invocation.cache_key orelse op.address.digest;
        var data = try deviation.encode(scratch);
        try data.object.put(scratch, "runId", .{ .string = op.address.run });
        try data.object.put(scratch, "stepKeyDigest", .{ .string = &op.address.digest });
        try data.object.put(scratch, "attempt", .{ .integer = op.address.number });
        try op.emitBoundary(tx, scratch, owner, source, boundary.deviation_event, data, &key);
    }

    fn hardViolation(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, failure: Json) Error!void {
        const source = try std.fmt.allocPrint(scratch, "{s}:attempt:{s}:{d}:hard-violation", .{ op.store.history.source, &op.address.digest, op.address.number });
        const key = op.invocation.cache_key orelse op.address.digest;
        const data = try provenance.object(scratch, &.{
            .{ "runId", .{ .string = op.address.run } },
            .{ "stepKeyDigest", .{ .string = &op.address.digest } },
            .{ "attempt", .{ .integer = op.address.number } },
            .{ "error", failure },
        });
        try op.emitBoundary(tx, scratch, owner, source, "flows.engine.hard-violation", data, &key);
    }

    fn unverifiedReads(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId) Error!void {
        const key = op.invocation.cache_key orelse op.address.digest;
        const source = try std.fmt.allocPrint(scratch, "cache:{s}:unverified_read_set", .{&key});
        const data = try provenance.object(scratch, &.{
            .{ "keyDigest", .{ .string = &key } },
            .{ "action", .{ .string = "unverified_read_set" } },
        });
        try op.emitBoundary(tx, scratch, owner, source, "flows.engine.cache-provenance", data, null);
    }

    fn emitBoundary(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, source: []const u8, kind: []const u8, data: Json, key: ?[]const u8) Error!void {
        var meta = try provenance.object(scratch, &.{
            .{ "lineageId", .{ .string = try provenance.journalLineage(scratch, op.address.run) } },
        });
        if (key) |value| try meta.object.put(scratch, "cacheKey", .{ .string = value });
        _ = try op.store.history.store.appendInTransaction(tx, scratch, .{
            .run_id = op.address.run,
            .source_id = source,
            .source_seq = 0,
            .event_type = kind,
            .payload = data,
            .meta = meta,
        }, .{ .owned = owner }, op.store.history.services);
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
        try op.emitInvoked(tx, scratch, owner);
        try op.announce(tx, scratch, owner, .snapshot);
    }

    fn finish(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, result: Settlement, row: rows.Row, meta: Metadata, record: Record) Error!Outcome {
        try supportedReplay(meta);
        if (op.invocation.tier == .compensable) return error.UnsupportedBoundary;
        const command = try admitSettlement(scratch, result);
        if (terminal(record)) |status| {
            const requested = command orelse return error.AttemptConflict;
            if (status != requested.state or !optionalEqual(row.success, requested.success) or !optionalEqual(row.failure, requested.failure)) return error.AttemptConflict;
            try op.finishHistory(tx, scratch, owner, status, record, null);
            return .{ .observed = record };
        }
        if (meta.crossing == .succeeded) return error.UnsupportedBoundary;
        if (record.state != .running or row.success != null or row.failure != null) return error.AttemptAdmissionRejected;
        const prior = meta.owner orelse return error.FenceLost;
        if (!prior.eql(owner)) return error.FenceLost;
        const final = command orelse return .{ .preserved = record };
        const declaration = try declarationMeta(scratch, op.invocation, null);
        try op.settle(tx, scratch, owner, final.state, final.success, final.failure, declaration, null);
        return .{ .finished = try op.read(tx, scratch) };
    }

    fn settle(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, status: history.Final, success: ?[]const u8, failure: ?[]const u8, meta: ?[]const u8, deviation: ?boundary.Deviation) Error!void {
        if (!try rows.finish(tx, op.address, status, try op.now(tx), success, failure, meta)) return error.FenceLost;
        var committed: ?Record = null;
        if (status == .succeeded and op.store.facts.observesResult()) {
            const stored = try rows.get(tx, scratch, op.address, false) orelse return error.PersistedFactOutcomeMissing;
            if (!equal(stored.state, "succeeded") or stored.success == null) return error.PersistedFactOutcomeMissing;
            committed = try project(scratch, stored, null, null);
        }
        try op.finishHistory(tx, scratch, owner, status, committed, deviation);
    }

    fn finishHistory(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, status: history.Final, committed: ?Record, deviation: ?boundary.Deviation) Error!void {
        if (committed) |record| try op.emitStepFact(tx, scratch, owner, record);
        if (deviation) |observed| try op.expectedDeviation(tx, scratch, owner, observed);
        try op.announce(tx, scratch, owner, .{ .finished = status });
        if (committed) |record| try op.emitCallFact(tx, scratch, owner, record);
    }

    fn emitInvoked(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId) Error!void {
        const facts = op.store.facts;
        if (facts.invoked) |emit| try emit(facts.context, tx, scratch, op.invocation, owner);
    }

    fn emitStepFact(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, record: Record) Error!void {
        const facts = op.store.facts;
        if (record.state == .succeeded) if (facts.step_settled) |emit|
            try emit(facts.context, tx, scratch, op.invocation, owner, record.state.succeeded orelse return error.PersistedFactOutcomeMissing);
    }

    fn emitCallFact(op: *const Operation, tx: *Tx, scratch: Allocator, owner: runs.OwnerId, record: Record) Error!void {
        const facts = op.store.facts;
        if (record.state == .succeeded) if (facts.call_settled) |emit|
            try emit(facts.context, tx, scratch, op.invocation, owner, record.state.succeeded orelse return error.PersistedFactOutcomeMissing);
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
        const row = try rows.get(tx, allocator, op.address, false) orelse return error.DecodeFailed;
        var document = try cause.parseJson(allocator, row.meta, false);
        defer document.deinit();
        return project(allocator, row, try boundary.Prepared.fromMeta(document.value), try boundary.CopyBackReference.fromMeta(document.value));
    }
};

fn ownerJson(allocator: Allocator, owner: runs.OwnerId) Allocator.Error!Json {
    return provenance.object(allocator, &.{
        .{ "hostId", .{ .string = owner.host_id } }, .{ "pid", .{ .integer = @intCast(owner.pid) } }, .{ "nonce", .{ .string = owner.nonce } },
    });
}

fn declarationMeta(allocator: Allocator, invocation: Invocation, owner: ?runs.OwnerId) Allocator.Error![]const u8 {
    return std.json.Stringify.valueAlloc(allocator, try declarationValue(allocator, invocation, owner), .{});
}

fn declarationValue(allocator: Allocator, invocation: Invocation, owner: ?runs.OwnerId) Allocator.Error!Json {
    var meta = try provenance.object(allocator, &.{
        .{ "tier", .{ .string = @tagName(invocation.tier) } }, .{ "keyed", .{ .bool = true } },
    });
    if (invocation.nondeterministic) try meta.object.put(allocator, "nondeterministic", .{ .bool = true });
    if (owner) |value| try meta.object.put(allocator, "admittedBy", try ownerJson(allocator, value));
    return meta;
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
    const prepared = try boundary.Prepared.fromMeta(value);
    const copy_back = try boundary.CopyBackReference.fromMeta(value);
    if (copy_back != null and prepared == null) return error.InvalidBoundaryEvidence;
    return .{ .owner = owner, .crossing = crossing, .preparation = prepared, .copy_back = copy_back, .external_evidence = fields.contains("boundary") or fields.contains("snapshotId") or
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
    if (meta.external_evidence or meta.preparation != null) return error.UnsupportedBoundary;
}

fn verifyRunningBoundary(meta: Metadata, record: Record, owner: runs.OwnerId) Error!void {
    if (record.state != .running or meta.external_evidence or meta.crossing != null) return error.UnsupportedBoundary;
    const admitted = meta.owner orelse return error.FenceLost;
    if (!admitted.eql(owner)) return error.FenceLost;
}

fn cloneFields(allocator: Allocator, data: Json) Error!Json {
    if (data != .object) return error.DecodeFailed;
    return .{ .object = try data.object.clone(allocator) };
}

fn project(allocator: Allocator, row: rows.Row, preparation: ?boundary.Prepared, copy_back: ?boundary.CopyBackReference) Error!Record {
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
        .preparation = if (preparation) |prepared| try prepared.copy(allocator) else null,
        .copy_back = copy_back,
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
