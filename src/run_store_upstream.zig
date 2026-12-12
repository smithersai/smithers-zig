//! Native lifecycle operations over the pinned run-store and journal schema.
const std = @import("std");
const db = @import("database.zig");
const dialect = @import("database_dialect.zig");
const schema = @import("run_store_upstream_sql.zig");
const journal = @import("journal.zig");
const model = @import("run_store_upstream/model.zig");
const rows = @import("run_store_upstream/rows.zig");
const lease = @import("run_store_upstream/lease.zig");
const transitions = @import("run_store_upstream/transitions.zig");

const Tx = db.Transaction;
const DbError = db.DatabaseError;
const Allocator = std.mem.Allocator;
const Value = db.Value;

pub const testing = @import("run_store_upstream/conformance.zig");
pub const RunStoreError = model.Error;
pub const TransactionError = RunStoreError || DbError;
pub const OwnerId = model.OwnerId;
pub const Snapshot = model.Snapshot;
pub const Read = model.Read;
pub const Row = model.Row;
pub const Position = model.Position;
pub const Consensus = lease.Consensus;
pub const TransitionSink = transitions.Sink;
pub const Companion = transitions.Companion;
pub const ReleaseStatus = model.ReleaseStatus;
pub const Evidence = model.ownership.LivenessEvidence;

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) RunStoreError!i64,

    pub const real: Clock = .{ .context = null, .now_ms = wallTime };

    fn wallTime(_: ?*anyopaque, io: std.Io) RunStoreError!i64 {
        try io.checkCancel();
        return std.math.cast(i64, @divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms)) orelse error.InvalidRun;
    }
};

pub const ClaimRequest = struct { expected: Snapshot, claimant: OwnerId, now_ms: i64 };
pub const StealRequest = struct { claim: ClaimRequest, evidence: Evidence };
pub const OwnRequest = struct { claim: ClaimRequest, evidence: ?Evidence = null };
pub const ClaimToken = struct { claimant: OwnerId, claimed_at_ms: i64 };
pub const ActivateRequest = struct { claim: ClaimToken, expected: Snapshot };
pub const Renewal = struct { owner: OwnerId, now_ms: i64 };
pub const ReleaseRequest = struct { owner: OwnerId, to: ReleaseStatus };

pub const Command = union(enum) {
    create: []const u8,
    claim: ClaimRequest,
    steal: StealRequest,
    claim_and_own: OwnRequest,
    activate: ActivateRequest,
    abandon: ClaimToken,
    heartbeat: Renewal,
    reconfirm: Renewal,
    release: ReleaseRequest,
};

pub const Outcome = union(enum) {
    created,
    claim: model.ClaimOutcome,
    steal: model.TakeoverOutcome,
    claim_and_own: model.ClaimAndOwnOutcome,
    activate: model.ActivateOutcome,
    abandon: model.AbandonOutcome,
    heartbeat: model.HeartbeatOutcome,
    reconfirm: model.HeartbeatOutcome,
    release: model.ReleaseOutcome,
};

pub const Store = struct {
    writer: *db.DurableWriter,
    clock: Clock,
    consensus: Consensus,
    transitions: TransitionSink,
    max_state_bytes: usize = model.default_state_bytes,

    /// One statement observes the row, payload, revision and source high water.
    pub fn get(store: Store, allocator: Allocator, id: []const u8) RunStoreError!Read {
        try store.validateRead(id);
        return rows.get(store.writer, null, allocator, id, store.max_state_bytes) catch |err| return publicError(err);
    }

    /// Flushes queued revision triggers before observing writes in this scope.
    pub fn getInTransaction(store: Store, tx: *Tx, allocator: Allocator, id: []const u8) TransactionError!Read {
        try store.validateRead(id);
        try store.validateScope(tx);
        try dialect.flushDeferredTriggers(tx, &schema.revision_triggers);
        return rows.get(store.writer, tx, allocator, id, store.max_state_bytes);
    }

    pub fn apply(store: Store, id: []const u8, command: Command) RunStoreError!Outcome {
        return store.run(null, id, command) catch |err| return publicError(err);
    }

    /// Mutates a run within the caller's transaction. Returned outcomes settle
    /// with the outer transaction, including any recorded journal facts.
    pub fn applyInTransaction(store: Store, tx: *Tx, id: []const u8, command: Command) TransactionError!Outcome {
        try store.validateScope(tx);
        if (store.writer.client.read_only) return error.InvalidTransaction;
        return store.run(tx, id, command);
    }

    fn validateScope(store: Store, tx: *const Tx) DbError!void {
        if (tx.writer != store.writer or tx.poisoned) return error.InvalidTransaction;
    }

    fn validateRead(store: Store, id: []const u8) RunStoreError!void {
        if (!model.identifier(id) or store.max_state_bytes == 0 or store.max_state_bytes > std.math.maxInt(i32)) return error.InvalidRun;
    }

    fn run(store: Store, tx: ?*Tx, id: []const u8, command: Command) TransactionError!Outcome {
        if (!model.identifier(id)) return error.InvalidRun;
        const millis = try store.admit(id, command);
        if (command == .steal) {
            const input = command.steal;
            const expected = input.claim.expected.owner orelse return .{ .steal = .liveness_unconfirmed };
            if (!input.evidence.matches(expected, input.claim.claimant, millis)) return .{ .steal = .liveness_unconfirmed };
        }
        var request: Operation = .{ .store = store, .run_id = id, .command = command, .now = millis };
        const body: db.Body = .{ .context = &request, .run = Operation.apply };
        const outcome = if (tx) |scope| scope.savepoint(body) else store.writer.write(body);
        outcome catch |err| {
            if (err == error.InvalidStatement and request.decode_failed) return error.DecodeFailed;
            return err;
        };
        return request.result orelse error.InvalidTransaction;
    }

    fn admit(store: Store, id: []const u8, command: Command) RunStoreError!i64 {
        switch (command) {
            .create => |state| {
                try store.validateRead(id);
                if (journal.isCompanionRunId(id) or !try model.validState(store.writer.allocator, state, store.max_state_bytes)) return error.InvalidRun;
                return store.currentTime();
            },
            .claim => |input| return store.admitClaim(input, null),
            .claim_and_own => |input| return store.admitClaim(input.claim, input.evidence),
            .steal => |input| return store.admitClaim(input.claim, input.evidence),
            .activate => |input| {
                try validateToken(input.claim);
                if (!model.validSnapshot(input.expected)) return error.InvalidRun;
                return store.currentTime();
            },
            .abandon => |token| {
                try validateToken(token);
                return 0;
            },
            .heartbeat, .reconfirm => |input| {
                if (!model.validOwner(input.owner)) return error.InvalidRun;
                return store.admitLeaseTime(input.now_ms);
            },
            .release => |input| {
                if (!model.validOwner(input.owner)) return error.InvalidRun;
                return store.currentTime();
            },
        }
    }

    fn admitClaim(store: Store, input: ClaimRequest, proof: ?Evidence) RunStoreError!i64 {
        if (!model.validOwner(input.claimant) or !model.validSnapshot(input.expected)) return error.InvalidRun;
        if (proof) |evidence| {
            if (!model.validOwner(evidence.expected_owner) or !model.validTime(evidence.checked_at_ms)) return error.InvalidRun;
        }
        return store.admitLeaseTime(input.now_ms);
    }

    fn admitLeaseTime(store: Store, reading: i64) RunStoreError!i64 {
        if (!model.validTime(reading) or reading > try store.currentTime() + model.ownership.heartbeat_skew_allowance_ms) return error.InvalidRun;
        return reading;
    }

    fn currentTime(store: Store) RunStoreError!i64 {
        try store.writer.io.checkCancel();
        const ms = try store.clock.now_ms(store.clock.context, store.writer.io);
        if (!model.validTime(ms)) return error.InvalidRun;
        return ms;
    }
};

const Operation = struct {
    store: Store,
    run_id: []const u8,
    command: Command,
    now: i64,
    result: ?Outcome = null,
    decode_failed: bool = false,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.result = null;
        op.decode_failed = false;
        op.result = op.applyCommand(tx) catch |err| switch (err) {
            error.DecodeFailed => {
                op.decode_failed = true;
                return error.InvalidStatement;
            },
            else => |cause| return cause,
        };
    }

    fn applyCommand(op: *const Operation, tx: *Tx) rows.WriteError!Outcome {
        const sql = if (tx.writer.client.dialect == .postgres) postgres else sqlite;
        if (op.command == .create) {
            try change(tx, sql.create, &.{ .{ .text = op.run_id }, .{ .integer = op.now }, .{ .text = op.command.create } });
            return .created;
        }
        var arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer arena.deinit();
        const current = try rows.lifecycle(tx, arena.allocator(), op.run_id);
        return switch (op.command) {
            .create => error.InvalidStatement,
            .claim => |input| .{ .claim = try op.claim(tx, sql, current, input) },
            .steal => |input| .{ .steal = try op.steal(tx, sql, current, input) },
            .claim_and_own => |input| .{ .claim_and_own = try op.claimAndOwn(tx, sql, current, input) },
            .activate => |input| .{ .activate = try op.activate(tx, sql, current, input) },
            .abandon => |token| .{ .abandon = try op.abandon(tx, sql, current, token) },
            .heartbeat => |input| .{ .heartbeat = try op.renew(tx, sql, current, input, false) },
            .reconfirm => |input| .{ .reconfirm = try op.renew(tx, sql, current, input, true) },
            .release => |input| .{ .release = try op.release(tx, sql, current, input) },
        };
    }

    fn claim(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: ClaimRequest) DbError!model.ClaimOutcome {
        const current = row orelse return .not_found;
        if ((current.snapshot.status != .pending and current.snapshot.status != .suspended) or
            !model.sameSnapshot(current.snapshot, input.expected) or current.claim != null) return classify(row, op.now);
        const strategy = op.store.consensus;
        const grant = try strategy.vtable.claim(strategy.context, tx, op.run_id, input.claimant, op.now);
        return op.mirrorGrant(tx, sql, row, input.claimant, grant, .claimed);
    }

    fn steal(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: StealRequest) DbError!model.TakeoverOutcome {
        const request = input.claim;
        const old = request.expected.owner orelse return .liveness_unconfirmed;
        if (!input.evidence.matches(old, request.claimant, op.now)) return .liveness_unconfirmed;
        const current = row orelse return .not_found;
        const heartbeat = current.snapshot.heartbeatAtMs;
        if (!model.sameSnapshot(current.snapshot, request.expected) or current.claim != null or heartbeat == null or
            (model.ownership.leaseFresh(heartbeat, op.now) and !input.evidence.provesDeath(request.claimant))) return takeover(classify(row, op.now));
        const strategy = op.store.consensus;
        const grant = try strategy.vtable.steal(strategy.context, tx, op.run_id, request.claimant, op.now, input.evidence);
        return takeover(try op.mirrorGrant(tx, sql, row, request.claimant, grant, .stolen));
    }

    fn claimAndOwn(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: OwnRequest) DbError!model.ClaimAndOwnOutcome {
        const request = input.claim;
        const current = row orelse return .not_found;
        const old = request.expected.owner;
        const proves_death = if (old) |owner| if (input.evidence) |evidence|
            evidence.matches(owner, request.claimant, op.now) and evidence.provesDeath(request.claimant)
        else
            false else false;
        if (old) |owner| {
            if (!owner.eql(request.claimant) and (input.evidence == null or !input.evidence.?.matches(owner, request.claimant, op.now))) {
                const loss = classify(row, op.now);
                return if (loss == .snapshot_changed and model.sameSnapshot(current.snapshot, request.expected)) .evidence_required else ownLoss(loss);
            }
        }
        if ((current.snapshot.status != .pending and current.snapshot.status != .suspended and current.snapshot.status != .running) or
            !model.sameSnapshot(current.snapshot, request.expected) or current.claim != null or
            (model.ownership.leaseFresh(current.snapshot.heartbeatAtMs, op.now) and !proves_death)) return ownLoss(classify(row, op.now));

        const strategy = op.store.consensus;
        var fact: model.Fact = .claimed;
        const grant = if (old) |owner| lease_grant: {
            if (owner.eql(request.claimant)) {
                try strategy.vtable.release(strategy.context, tx, op.run_id, owner, null);
                try op.record(tx, .released, owner, null);
                break :lease_grant try strategy.vtable.claim(strategy.context, tx, op.run_id, request.claimant, op.now);
            }
            const evidence = input.evidence orelse return error.InvalidStatement;
            fact = .stolen;
            break :lease_grant try strategy.vtable.steal(strategy.context, tx, op.run_id, request.claimant, op.now, evidence);
        } else try strategy.vtable.claim(strategy.context, tx, op.run_id, request.claimant, op.now);
        if (grant == .rejected) return ownLoss(classifyRefusal(grant.rejected, row, op.now));
        if (!model.validTime(grant.claimed)) return error.InvalidStatement;
        if (!try strategy.vtable.activate(strategy.context, tx, op.run_id, request.claimant, grant.claimed, op.now)) {
            try strategy.vtable.release(strategy.context, tx, op.run_id, request.claimant, null);
            return ownLoss(classify(row, op.now));
        }
        try op.record(tx, fact, request.claimant, grant.claimed);
        try op.record(tx, .activated, request.claimant, grant.claimed);
        try op.installOwner(tx, sql, request.claimant);
        return .activated;
    }

    fn mirrorGrant(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, owner: OwnerId, grant: lease.Grant, fact: model.Fact) DbError!model.ClaimOutcome {
        if (grant == .rejected) return classifyRefusal(grant.rejected, row, op.now);
        if (!model.validTime(grant.claimed)) return error.InvalidStatement;
        const values = lease.ownerValues(op.run_id, owner);
        try change(tx, sql.claim, &(values ++ [_]Value{.{ .integer = grant.claimed }}));
        try op.record(tx, fact, owner, grant.claimed);
        return .{ .claimed = grant.claimed };
    }

    fn activate(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: ActivateRequest) DbError!model.ActivateOutcome {
        const current = row orelse return .claim_lost;
        if (!matchesClaim(current.claim, input.claim)) return .claim_lost;
        const owner = input.claim.claimant;
        const stamp = input.claim.claimed_at_ms;
        const strategy = op.store.consensus;
        if (!model.sameSnapshot(current.snapshot, input.expected)) {
            try strategy.vtable.release(strategy.context, tx, op.run_id, owner, stamp);
            try op.record(tx, .released, owner, stamp);
            try op.clearClaim(tx, sql, input.claim);
            return .snapshot_changed;
        }
        if (!try strategy.vtable.activate(strategy.context, tx, op.run_id, owner, stamp, op.now)) {
            try op.clearClaim(tx, sql, input.claim);
            return .claim_lost;
        }
        try op.installOwner(tx, sql, owner);
        try op.record(tx, .activated, owner, stamp);
        return .activated;
    }

    fn abandon(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, token: ClaimToken) DbError!model.AbandonOutcome {
        if (row == null or !matchesClaim(row.?.claim, token)) return .claim_lost;
        try op.clearClaim(tx, sql, token);
        const strategy = op.store.consensus;
        try strategy.vtable.release(strategy.context, tx, op.run_id, token.claimant, token.claimed_at_ms);
        try op.record(tx, .released, token.claimant, token.claimed_at_ms);
        return .abandoned;
    }

    fn renew(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: Renewal, exclusive: bool) DbError!model.HeartbeatOutcome {
        const current = row orelse return .not_found;
        if (!owns(current, input.owner)) return .fence_lost;
        const strategy = op.store.consensus;
        const stamp = (try strategy.vtable.renew(strategy.context, tx, op.run_id, input.owner, op.now, exclusive)) orelse return .fence_lost;
        if (!model.validTime(stamp)) return error.InvalidStatement;
        const values = lease.ownerValues(op.run_id, input.owner);
        try change(tx, sql.heartbeat, &(values ++ [_]Value{.{ .integer = stamp }}));
        return .updated;
    }

    fn release(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: ReleaseRequest) DbError!model.ReleaseOutcome {
        const current = row orelse return .not_found;
        const strategy = op.store.consensus;
        if (!owns(current, input.owner) or !try strategy.vtable.guard(strategy.context, tx, op.run_id, input.owner)) return .fence_lost;
        const values = lease.ownerValues(op.run_id, input.owner);
        const finished: Value = if (input.to == .suspended) .null else .{ .integer = op.now };
        try change(tx, sql.release, &(values ++ [_]Value{ .{ .text = @tagName(input.to) }, finished }));
        try strategy.vtable.release(strategy.context, tx, op.run_id, input.owner, null);
        try op.record(tx, .released, input.owner, null);
        if (current.claim) |pending| {
            try strategy.vtable.release(strategy.context, tx, op.run_id, pending.owner, pending.granted_at_ms);
            try op.record(tx, .released, pending.owner, pending.granted_at_ms);
        }
        return .transitioned;
    }

    fn record(op: *const Operation, tx: *Tx, fact: model.Fact, owner: OwnerId, grant: ?i64) DbError!void {
        try op.store.transitions.record(op.store.transitions.context, tx, op.run_id, fact, owner, grant);
    }

    fn clearClaim(op: *const Operation, tx: *Tx, sql: Queries, token: ClaimToken) DbError!void {
        const values = lease.ownerValues(op.run_id, token.claimant);
        try change(tx, sql.clear_claim, &(values ++ [_]Value{.{ .integer = token.claimed_at_ms }}));
    }

    fn installOwner(op: *const Operation, tx: *Tx, sql: Queries, owner: OwnerId) DbError!void {
        const values = lease.ownerValues(op.run_id, owner);
        try change(tx, sql.activate, &(values ++ [_]Value{.{ .integer = op.now }}));
    }
};

fn publicError(err: TransactionError) RunStoreError {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.InvalidRun, error.NotFoundRow, error.Constraint, error.DecodeFailed => |cause| cause,
        else => error.PersistenceFailed,
    };
}

fn validateToken(token: ClaimToken) RunStoreError!void {
    if (!model.validOwner(token.claimant) or !model.validTime(token.claimed_at_ms)) return error.InvalidRun;
}

fn matchesClaim(current: ?model.Claim, token: ClaimToken) bool {
    const held = current orelse return false;
    return held.granted_at_ms == token.claimed_at_ms and held.owner.eql(token.claimant);
}

fn owns(row: rows.Lifecycle, owner: OwnerId) bool {
    const current = row.snapshot.owner orelse return false;
    return row.snapshot.status == .running and current.eql(owner);
}

fn classify(row: ?rows.Lifecycle, now: i64) model.ClaimOutcome {
    const current = row orelse return .not_found;
    if (current.claim != null) return .already_claimed;
    if (current.snapshot.status == .running and model.ownership.leaseFresh(current.snapshot.heartbeatAtMs, now)) return .heartbeat_fresh;
    return .snapshot_changed;
}

fn classifyRefusal(reason: lease.Rejection, row: ?rows.Lifecycle, now: i64) model.ClaimOutcome {
    return switch (reason) {
        .already_claimed => .already_claimed,
        .owner_held, .owner_live => .heartbeat_fresh,
        else => classify(row, now),
    };
}

fn takeover(loss: model.ClaimOutcome) model.TakeoverOutcome {
    return switch (loss) {
        .claimed => |stamp| .{ .claimed = stamp },
        .not_found => .not_found,
        .already_claimed => .already_claimed,
        .heartbeat_fresh => .heartbeat_fresh,
        .snapshot_changed => .snapshot_changed,
    };
}

fn ownLoss(loss: model.ClaimOutcome) model.ClaimAndOwnOutcome {
    return switch (loss) {
        .claimed => .activated,
        .not_found => .not_found,
        .already_claimed => .already_claimed,
        .heartbeat_fresh => .heartbeat_fresh,
        .snapshot_changed => .snapshot_changed,
    };
}

fn change(tx: *Tx, query: []const u8, args: []const Value) DbError!void {
    if (try lease.integer(tx, query, args) != 1) return error.InvalidTransaction;
}

const Queries = struct { create: []const u8, claim: []const u8, clear_claim: []const u8, activate: []const u8, heartbeat: []const u8, release: []const u8 };
const sqlite = queries("?", "MAX");
const postgres = queries("$", "GREATEST");

fn queries(comptime p: []const u8, comptime greatest: []const u8) Queries {
    const run = " WHERE run_id=" ++ p ++ "1";
    const claim = " AND claim_host_id=" ++ p ++ "2 AND claim_pid=" ++ p ++ "3 AND claim_nonce=" ++ p ++ "4 AND claimed_at_ms=" ++ p ++ "5";
    const owner = " AND status='running' AND owner_host_id=" ++ p ++ "2 AND owner_pid=" ++ p ++ "3 AND owner_nonce=" ++ p ++ "4";
    const clear_claim = "claim_host_id=NULL,claim_pid=NULL,claim_nonce=NULL,claimed_at_ms=NULL";
    return .{
        .create = "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES (" ++ p ++ "1,'pending'," ++ p ++ "2," ++ p ++ "3) RETURNING 1",
        .claim = "UPDATE flows_runs SET claim_host_id=" ++ p ++ "2,claim_pid=" ++ p ++ "3,claim_nonce=" ++ p ++ "4,claimed_at_ms=" ++ p ++ "5" ++ run ++ " RETURNING 1",
        .clear_claim = "UPDATE flows_runs SET " ++ clear_claim ++ run ++ claim ++ " RETURNING 1",
        .activate = "UPDATE flows_runs SET status='running',started_at_ms=COALESCE(started_at_ms," ++ p ++ "5),finished_at_ms=NULL," ++
            "owner_host_id=" ++ p ++ "2,owner_pid=" ++ p ++ "3,owner_nonce=" ++ p ++ "4,heartbeat_at_ms=" ++ p ++ "5," ++ clear_claim ++ run ++ " RETURNING 1",
        .heartbeat = "UPDATE flows_runs SET heartbeat_at_ms=" ++ greatest ++ "(heartbeat_at_ms," ++ p ++ "5)" ++ run ++ owner ++ " RETURNING 1",
        .release = "UPDATE flows_runs SET status=" ++ p ++ "5,finished_at_ms=" ++ p ++ "6,owner_host_id=NULL,owner_pid=NULL," ++
            "owner_nonce=NULL,heartbeat_at_ms=NULL," ++ clear_claim ++ run ++ owner ++ " RETURNING 1",
    };
}
