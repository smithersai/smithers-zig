//! Injected consensus strategy and pinned SQL lease transitions.
const std = @import("std");
const db = @import("../database.zig");
const model = @import("model.zig");

const Tx = db.Transaction;
const Error = db.DatabaseError;
const Value = db.Value;
const Owner = model.OwnerId;
const Evidence = model.ownership.LivenessEvidence;

pub const Rejection = enum { already_claimed, owner_held, owner_live, evidence_invalid, unavailable };
pub const Grant = union(enum) { claimed: i64, rejected: Rejection };
pub const RecoveryOutcome = enum { recovered, claim_fresh, claim_changed, evidence_invalid };
pub const Recovery = struct { claimant: Owner, stamp: i64, observer: Owner, now: i64, evidence: Evidence };

/// All calls join the run store's transaction and must serialize with other
/// users of this strategy. The SQL strategy shares the journal's lease table.
pub const Consensus = struct {
    context: ?*anyopaque,
    vtable: *const Vtable,
    /// All queries use the named run's lease partition.
    run_partitioned: bool = false,

    pub const Vtable = struct {
        claim: *const fn (?*anyopaque, *Tx, []const u8, Owner, i64) Error!Grant,
        steal: *const fn (?*anyopaque, *Tx, []const u8, Owner, i64, Evidence) Error!Grant,
        activate: *const fn (?*anyopaque, *Tx, []const u8, Owner, i64, i64) Error!bool,
        renew: *const fn (?*anyopaque, *Tx, []const u8, Owner, i64, bool) Error!?i64,
        release: *const fn (?*anyopaque, *Tx, []const u8, Owner, ?i64) Error!void,
        guard: *const fn (?*anyopaque, *Tx, []const u8, Owner) Error!bool,
        recover: ?*const fn (?*anyopaque, *Tx, []const u8, Recovery) Error!RecoveryOutcome = null,
    };

    pub const sql: Consensus = .{ .context = null, .vtable = &.{ .claim = claim, .steal = steal, .activate = activate, .renew = renew, .release = release, .guard = guard, .recover = recover }, .run_partitioned = true };
};

fn claim(_: ?*anyopaque, tx: *Tx, run: []const u8, owner: Owner, now: i64) Error!Grant {
    if (!model.validOwner(owner) or !model.validTime(now)) return error.InvalidStatement;
    const query = queriesFor(tx);
    const values = ownerValues(run, owner);
    if (try integer(tx, query.claim, &(values ++ [_]Value{.{ .integer = now }})) != null) return .{ .claimed = now };
    return .{ .rejected = if (try integer(tx, query.has_claim, &.{values[0]}) == 1) .already_claimed else .owner_held };
}

fn steal(_: ?*anyopaque, tx: *Tx, run: []const u8, claimant: Owner, now: i64, evidence: Evidence) Error!Grant {
    if (!model.validOwner(claimant) or !model.validOwner(evidence.expected_owner) or !model.validTime(now)) return error.InvalidStatement;
    if (!evidence.matches(evidence.expected_owner, claimant, now)) return .{ .rejected = .evidence_invalid };
    const query = queriesFor(tx);
    const values = ownerValues(run, claimant);
    const old = ownerValues(run, evidence.expected_owner);
    if (try integer(tx, query.steal, &(values ++ [_]Value{
        .{ .integer = now }, old[1], old[2], old[3], .{ .integer = @intFromBool(evidence.provesDeath(claimant)) }, .{ .integer = now - model.ownership.heartbeat_stale_after_ms },
    })) != null) return .{ .claimed = now };
    if (try integer(tx, query.has_claim, &.{values[0]}) == 1) return .{ .rejected = .already_claimed };
    if (try integer(tx, query.guard, &old) == null) return .{ .rejected = .evidence_invalid };
    return .{ .rejected = .owner_live };
}

fn activate(_: ?*anyopaque, tx: *Tx, run: []const u8, owner: Owner, grant: i64, now: i64) Error!bool {
    if (!model.validOwner(owner) or !model.validTime(grant) or !model.validTime(now)) return error.InvalidStatement;
    const values = ownerValues(run, owner);
    return try integer(tx, queriesFor(tx).activate, &(values ++ [_]Value{ .{ .integer = grant }, .{ .integer = now } })) != null;
}

fn renew(_: ?*anyopaque, tx: *Tx, run: []const u8, owner: Owner, now: i64, exclusive: bool) Error!?i64 {
    if (!model.validOwner(owner) or !model.validTime(now)) return error.InvalidStatement;
    const values = ownerValues(run, owner);
    const query = queriesFor(tx);
    return integer(tx, if (exclusive) query.reconfirm else query.renew, &(values ++ [_]Value{.{ .integer = now }}));
}

fn release(_: ?*anyopaque, tx: *Tx, run: []const u8, owner: Owner, grant: ?i64) Error!void {
    if (!model.validOwner(owner)) return error.InvalidStatement;
    const query = queriesFor(tx);
    const values = ownerValues(run, owner);
    if (grant) |exact| {
        if (!model.validTime(exact)) return error.InvalidStatement;
        _ = try tx.execute(query.release_exact, &(values ++ [_]Value{.{ .integer = exact }}), null);
    } else {
        _ = try tx.execute(query.release_claim, &values, null);
        _ = try tx.execute(query.release_owner, &values, null);
    }
    _ = try tx.execute(query.prune, &.{values[0]}, null);
}

fn guard(_: ?*anyopaque, tx: *Tx, run: []const u8, owner: Owner) Error!bool {
    if (!model.validOwner(owner)) return error.InvalidStatement;
    return try integer(tx, queriesFor(tx).guard, &ownerValues(run, owner)) != null;
}

fn recover(_: ?*anyopaque, tx: *Tx, run: []const u8, request: Recovery) Error!RecoveryOutcome {
    if (!model.validOwner(request.claimant) or !model.validOwner(request.observer) or
        !model.validTime(request.stamp) or !model.validTime(request.now)) return error.InvalidStatement;
    if (!request.evidence.matches(request.claimant, request.observer, request.now)) return .evidence_invalid;
    const query = queriesFor(tx);
    const values = ownerValues(run, request.claimant) ++ [_]Value{.{ .integer = request.stamp }};
    const cutoff: Value = .{ .integer = request.now - model.ownership.heartbeat_stale_after_ms };
    if (try integer(tx, query.recover, &(values ++ [_]Value{cutoff})) == 1) {
        _ = try tx.execute(query.prune, &.{values[0]}, null);
        return .recovered;
    }
    return if (try integer(tx, query.exact_claim, &values) == 1) .claim_fresh else .claim_changed;
}

pub fn ownerValues(run: []const u8, owner: Owner) [4]Value {
    return .{ .{ .text = run }, .{ .text = owner.host_id }, .{ .integer = @intCast(owner.pid) }, .{ .text = owner.nonce } };
}

pub fn integer(tx: *Tx, query: []const u8, values: []const Value) Error!?i64 {
    var result: ?i64 = null;
    _ = try tx.execute(query, values, .{ .context = &result, .row = decodeInteger });
    return result;
}

fn decodeInteger(context: ?*anyopaque, fields: []const db.Field) Error!void {
    const value: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (value.* != null or fields.len != 1 or fields[0].value != .integer or !model.validTime(fields[0].value.integer)) return error.InvalidStatement;
    value.* = fields[0].value.integer;
}

const Queries = struct {
    claim: []const u8,
    steal: []const u8,
    activate: []const u8,
    renew: []const u8,
    reconfirm: []const u8,
    release_claim: []const u8,
    release_exact: []const u8,
    release_owner: []const u8,
    prune: []const u8,
    has_claim: []const u8,
    guard: []const u8,
    recover: []const u8,
    exact_claim: []const u8,
};
const sqlite = queries("?", "MAX");
const postgres = queries("$", "GREATEST");

fn queriesFor(tx: *const Tx) Queries {
    return if (tx.writer.client.dialect == .postgres) postgres else sqlite;
}

fn queries(comptime p: []const u8, comptime greatest: []const u8) Queries {
    const by_run = " WHERE run_id=" ++ p ++ "1";
    const current_owner = by_run ++ " AND owner_host_id=" ++ p ++ "2 AND owner_pid=" ++ p ++ "3 AND owner_nonce=" ++ p ++ "4";
    const current_claim = by_run ++ " AND claim_host_id=" ++ p ++ "2 AND claim_pid=" ++ p ++ "3 AND claim_nonce=" ++ p ++ "4";
    const claim_null = "claim_host_id=NULL,claim_pid=NULL,claim_nonce=NULL,claimed_at_ms=NULL";
    const release_claim = "UPDATE flows_consensus_leases SET " ++ claim_null ++ current_claim;
    const heartbeat = "UPDATE flows_consensus_leases SET heartbeat_at_ms=" ++ greatest ++ "(heartbeat_at_ms," ++ p ++ "5)" ++ current_owner;
    return .{
        .claim = "INSERT INTO flows_consensus_leases (run_id,claim_host_id,claim_pid,claim_nonce,claimed_at_ms) VALUES (" ++ p ++ "1," ++ p ++ "2," ++ p ++ "3," ++ p ++ "4," ++ p ++ "5) " ++
            "ON CONFLICT(run_id) DO UPDATE SET claim_host_id=excluded.claim_host_id,claim_pid=excluded.claim_pid," ++
            "claim_nonce=excluded.claim_nonce,claimed_at_ms=excluded.claimed_at_ms " ++
            "WHERE flows_consensus_leases.claim_host_id IS NULL AND flows_consensus_leases.owner_host_id IS NULL RETURNING 1",
        .steal = "UPDATE flows_consensus_leases SET claim_host_id=" ++ p ++ "2,claim_pid=" ++ p ++ "3,claim_nonce=" ++ p ++ "4,claimed_at_ms=" ++ p ++ "5" ++ by_run ++
            " AND owner_host_id=" ++ p ++ "6 AND owner_pid=" ++ p ++ "7 AND owner_nonce=" ++ p ++ "8 AND (" ++ p ++ "9=1 OR heartbeat_at_ms < " ++ p ++ "10) AND claim_host_id IS NULL RETURNING 1",
        .activate = "UPDATE flows_consensus_leases SET owner_host_id=" ++ p ++ "2,owner_pid=" ++ p ++ "3,owner_nonce=" ++ p ++ "4,granted_at_ms=" ++ p ++ "5,heartbeat_at_ms=" ++ p ++ "6," ++ claim_null ++
            current_claim ++ " AND claimed_at_ms=" ++ p ++ "5 RETURNING 1",
        .renew = heartbeat ++ " RETURNING heartbeat_at_ms",
        .reconfirm = heartbeat ++ " AND claim_host_id IS NULL RETURNING heartbeat_at_ms",
        .release_claim = release_claim,
        .release_exact = release_claim ++ " AND claimed_at_ms=" ++ p ++ "5",
        .release_owner = "UPDATE flows_consensus_leases SET owner_host_id=NULL,owner_pid=NULL,owner_nonce=NULL,granted_at_ms=NULL,heartbeat_at_ms=NULL" ++ current_owner,
        .prune = "DELETE FROM flows_consensus_leases" ++ by_run ++ " AND owner_host_id IS NULL AND claim_host_id IS NULL",
        .has_claim = "SELECT CASE WHEN claim_host_id IS NULL THEN 0 ELSE 1 END FROM flows_consensus_leases" ++ by_run,
        .guard = "SELECT 1 FROM flows_consensus_leases" ++ current_owner,
        .recover = release_claim ++ " AND claimed_at_ms=" ++ p ++ "5 AND claimed_at_ms < " ++ p ++ "6 RETURNING 1",
        .exact_claim = "SELECT 1 FROM flows_consensus_leases" ++ current_claim ++ " AND claimed_at_ms=" ++ p ++ "5",
    };
}
