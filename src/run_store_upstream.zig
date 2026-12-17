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
const cancellation = @import("run_store_upstream/cancellation.zig");
const lineage_sql = @import("run_store_upstream/lineage.zig");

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
pub const RunStatus = model.RunStatus;
pub const CancellationAcknowledgment = model.CancellationAcknowledgment;
pub const CreateOptions = model.CreateOptions;
pub const CreateRequest = model.CreateRequest;
pub const LineageRead = model.LineageRead;
pub const LineageRow = model.LineageRow;
pub const Evidence = model.ownership.LivenessEvidence;
pub const OwnedAttempt = @import("run_store_upstream/owned_attempt.zig");
pub const owned = OwnedAttempt.owned;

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
pub const RecoverRequest = struct { claim: ClaimToken, observer: OwnerId, now_ms: i64, evidence: Evidence };
pub const TransitionGuard = struct {
    cancel_requested: ?enum { absent, present } = null,
    restore_pending: bool = false,
};
pub const TransitionRequest = struct {
    owner: OwnerId,
    to: RunStatus,
    state_json: ?[]const u8 = null,
    guard: TransitionGuard = .{},
};

pub const Command = union(enum) {
    create: []const u8,
    create_with_options: CreateRequest,
    claim: ClaimRequest,
    steal: StealRequest,
    claim_and_own: OwnRequest,
    activate: ActivateRequest,
    abandon: ClaimToken,
    recover_claim: RecoverRequest,
    heartbeat: Renewal,
    reconfirm: Renewal,
    request_cancel: i64,
    request_cancel_lineage: i64,
    acknowledge_cancel: Renewal,
    transition_owned: TransitionRequest,
    release: ReleaseRequest,
};

pub const LineageReadOptions = struct { include_state: bool = true };

pub const Outcome = union(enum) {
    created,
    claim: model.ClaimOutcome,
    steal: model.TakeoverOutcome,
    claim_and_own: model.ClaimAndOwnOutcome,
    activate: model.ActivateOutcome,
    abandon: model.AbandonOutcome,
    recover_claim: model.RecoverClaimOutcome,
    heartbeat: model.HeartbeatOutcome,
    reconfirm: model.HeartbeatOutcome,
    request_cancel: model.RequestCancelOutcome,
    request_cancel_lineage: model.RequestCancelOutcome,
    acknowledge_cancel: bool,
    transition_owned: model.TransitionOutcome,
    release: model.ReleaseOutcome,
};

pub const Store = struct {
    writer: *db.DurableWriter,
    clock: Clock,
    consensus: Consensus,
    transitions: TransitionSink,
    max_state_bytes: usize = model.default_state_bytes,
    /// A lineage snapshot above either bound fails with DecodeFailed.
    /// The state budget applies only when a read requests state.
    max_lineage_rows: usize = 4096,
    max_lineage_state_bytes: usize = 64 * 1024 * 1024,

    /// One statement observes the row, payload, revision and source high water.
    pub fn get(store: Store, allocator: Allocator, id: []const u8) RunStoreError!Read {
        try store.validateRead(id);
        return rows.get(store.writer, null, allocator, id, store.max_state_bytes, .single) catch |err| return publicError(err);
    }

    /// Flushes queued revision triggers before observing writes in this scope.
    pub fn getInTransaction(store: Store, tx: *Tx, allocator: Allocator, id: []const u8) TransactionError!Read {
        try store.validateRead(id);
        try store.validateScope(tx);
        try dialect.flushDeferredTriggers(tx, &schema.revision_triggers);
        return rows.get(store.writer, tx, allocator, id, store.max_state_bytes, .single);
    }

    /// Returns every persisted round in ordinal order from any member ID.
    /// A metadata-only read does not select or decode executable state.
    pub fn lineage(store: Store, allocator: Allocator, id: []const u8, options: LineageReadOptions) RunStoreError!LineageRead {
        return store.readLineage(null, allocator, id, options) catch |err| return publicError(err);
    }

    /// Reads tentative round changes for a caller's atomic lifecycle decision.
    pub fn lineageInTransaction(store: Store, tx: *Tx, allocator: Allocator, id: []const u8, options: LineageReadOptions) TransactionError!LineageRead {
        return store.readLineage(tx, allocator, id, options);
    }

    fn readLineage(store: Store, tx: ?*Tx, allocator: Allocator, id: []const u8, options: LineageReadOptions) TransactionError!LineageRead {
        try store.validateRead(id);
        if (store.max_lineage_rows == 0 or store.max_lineage_rows >= std.math.maxInt(i32) or
            store.max_lineage_state_bytes == 0 or store.max_lineage_state_bytes > std.math.maxInt(i32)) return error.InvalidRun;
        if (tx) |scope| {
            try store.validateScope(scope);
            try dialect.flushDeferredTriggers(scope, &schema.revision_triggers);
        }
        const mode: rows.Mode = if (options.include_state) .full_lineage else .metadata_lineage;
        return rows.list(store.writer, tx, allocator, id, mode, store.max_state_bytes, store.max_lineage_state_bytes, store.max_lineage_rows);
    }

    pub fn latestRound(store: Store, allocator: Allocator, id: []const u8) RunStoreError!Read {
        try store.validateRead(id);
        return rows.get(store.writer, null, allocator, id, store.max_state_bytes, .latest) catch |err| return publicError(err);
    }

    pub fn latestRoundInTransaction(store: Store, tx: *Tx, allocator: Allocator, id: []const u8) TransactionError!Read {
        try store.validateRead(id);
        try store.validateScope(tx);
        try dialect.flushDeferredTriggers(tx, &schema.revision_triggers);
        return rows.get(store.writer, tx, allocator, id, store.max_state_bytes, .latest);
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
        if (command == .recover_claim) {
            const input = command.recover_claim;
            if (!input.evidence.matches(input.claim.claimant, input.observer, millis)) {
                return .{ .recover_claim = .liveness_unconfirmed };
            }
        }
        var request: Operation = .{ .store = store, .run_id = id, .command = command, .now = millis };
        const body: db.Body = .{ .context = &request, .run = Operation.apply };
        const options: db.WriteOptions = .{ .partition = store.writePartition(id, command) };
        const outcome = if (tx) |scope| scope.savepointWithOptions(body, options) else store.writer.writeWithOptions(body, options);
        outcome catch |err| {
            if (err == error.InvalidStatement) if (request.refusal) |cause| return cause;
            return err;
        };
        return request.result orelse error.InvalidTransaction;
    }

    fn writePartition(store: Store, id: []const u8, command: Command) ?[]const u8 {
        return switch (command) {
            .request_cancel_lineage => null,
            .create, .request_cancel => id,
            .create_with_options => |input| if (input.options.parent_run_id == null and input.options.lineage_id == null) id else null,
            else => if (store.consensus.run_partitioned and store.transitions.run_partitioned) id else null,
        };
    }

    fn admit(store: Store, id: []const u8, command: Command) RunStoreError!i64 {
        switch (command) {
            .create => |state| return store.admitCreate(id, .{ .state_json = state }),
            .create_with_options => |input| return store.admitCreate(id, input),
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
            .recover_claim => |input| {
                try validateToken(input.claim);
                if (!model.validOwner(input.observer) or !model.validOwner(input.evidence.expected_owner) or
                    !model.validTime(input.evidence.checked_at_ms)) return error.InvalidRun;
                return store.admitLeaseTime(input.now_ms);
            },
            .heartbeat, .reconfirm => |input| {
                if (!model.validOwner(input.owner)) return error.InvalidRun;
                return store.admitLeaseTime(input.now_ms);
            },
            .request_cancel, .request_cancel_lineage => |at| {
                if (!model.validTime(at)) return error.InvalidRun;
                return at;
            },
            .acknowledge_cancel => |input| {
                if (!model.validOwner(input.owner) or !model.validTime(input.now_ms)) return error.InvalidRun;
                return input.now_ms;
            },
            .transition_owned => |input| {
                if (!model.validOwner(input.owner) or (input.to == .pending and
                    (!input.guard.restore_pending or input.state_json == null))) return error.InvalidRun;
                if (input.state_json) |state| {
                    try store.validateRead(id);
                    if (!try model.validState(store.writer.allocator, state, store.max_state_bytes)) return error.InvalidRun;
                }
                return store.currentTime();
            },
            .release => |input| {
                if (!model.validOwner(input.owner)) return error.InvalidRun;
                return store.currentTime();
            },
        }
    }

    fn admitCreate(store: Store, id: []const u8, input: CreateRequest) RunStoreError!i64 {
        try store.validateRead(id);
        if (journal.isCompanionRunId(id) or !lineage_sql.validOptions(id, input) or
            !try model.validState(store.writer.allocator, input.state_json, store.max_state_bytes)) return error.InvalidRun;
        return store.currentTime();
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
    refusal: ?error{ DecodeFailed, InvalidRun } = null,

    fn apply(context: ?*anyopaque, tx: *Tx) DbError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.result = null;
        op.refusal = null;
        op.result = op.applyCommand(tx) catch |err| switch (err) {
            error.DecodeFailed, error.InvalidRun => |cause| {
                op.refusal = cause;
                return error.InvalidStatement;
            },
            else => |cause| return cause,
        };
    }

    fn applyCommand(op: *const Operation, tx: *Tx) (rows.WriteError || error{InvalidRun})!Outcome {
        const sql = if (tx.writer.client.dialect == .postgres) postgres else sqlite;
        switch (op.command) {
            .create => |state| {
                try lineage_sql.create(tx, op.run_id, op.now, .{ .state_json = state }, op.store.max_state_bytes);
                return .created;
            },
            .create_with_options => |input| {
                try lineage_sql.create(tx, op.run_id, op.now, input, op.store.max_state_bytes);
                return .created;
            },
            .request_cancel => return .{ .request_cancel = try cancellation.request(tx, op.run_id, op.now, false) },
            .request_cancel_lineage => return .{ .request_cancel_lineage = try cancellation.request(tx, op.run_id, op.now, true) },
            else => {},
        }
        var arena: std.heap.ArenaAllocator = .init(tx.writer.allocator);
        defer arena.deinit();
        const current = try rows.lifecycle(tx, arena.allocator(), op.run_id);
        return switch (op.command) {
            .create, .create_with_options, .request_cancel, .request_cancel_lineage => error.InvalidStatement,
            .claim => |input| .{ .claim = try op.claim(tx, sql, current, input) },
            .steal => |input| .{ .steal = try op.steal(tx, sql, current, input) },
            .claim_and_own => |input| .{ .claim_and_own = try op.claimAndOwn(tx, sql, current, input) },
            .activate => |input| .{ .activate = try op.activate(tx, sql, current, input) },
            .abandon => |token| .{ .abandon = try op.abandon(tx, sql, current, token) },
            .recover_claim => |input| .{ .recover_claim = try op.recoverClaim(tx, sql, current, input) },
            .heartbeat => |input| .{ .heartbeat = try op.renew(tx, sql, current, input, false) },
            .reconfirm => |input| .{ .reconfirm = try op.renew(tx, sql, current, input, true) },
            .acknowledge_cancel => |input| .{ .acknowledge_cancel = try op.acknowledge(tx, arena.allocator(), current, input.owner) },
            .transition_owned => |input| .{ .transition_owned = try op.transition(tx, sql, current, input) },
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

    fn recoverClaim(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: RecoverRequest) DbError!model.RecoverClaimOutcome {
        const current = row orelse return .not_found;
        if (!matchesClaim(current.claim, input.claim)) return .claim_changed;
        if (model.ownership.leaseFresh(input.claim.claimed_at_ms, op.now)) return .claim_fresh;
        const strategy = op.store.consensus;
        const recover = strategy.vtable.recover orelse return error.UnsupportedBackend;
        const outcome = try recover(strategy.context, tx, op.run_id, .{
            .claimant = input.claim.claimant,
            .stamp = input.claim.claimed_at_ms,
            .observer = input.observer,
            .now = op.now,
            .evidence = input.evidence,
        });
        if (outcome != .recovered) return .claim_changed;
        try op.clearClaim(tx, sql, input.claim);
        try op.record(tx, .expired, input.claim.claimant, input.claim.claimed_at_ms);
        return .recovered;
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
        const to = switch (input.to) {
            inline else => |tag| @field(RunStatus, @tagName(tag)),
        };
        return switch (try op.transition(tx, sql, row, .{ .owner = input.owner, .to = to })) {
            .transitioned => .transitioned,
            .fence_lost => .fence_lost,
            .not_found => .not_found,
            .guard_failed => error.InvalidTransaction,
        };
    }

    fn acknowledge(op: *const Operation, tx: *Tx, scratch: Allocator, row: ?rows.Lifecycle, owner: OwnerId) DbError!bool {
        const current = row orelse return false;
        if (current.cancel_requested_at_ms == null or !owns(current, owner)) return false;
        const strategy = op.store.consensus;
        if (!try strategy.vtable.guard(strategy.context, tx, op.run_id, owner)) return false;
        return cancellation.acknowledge(tx, scratch, op.run_id, owner, op.now);
    }

    fn transition(op: *const Operation, tx: *Tx, sql: Queries, row: ?rows.Lifecycle, input: TransitionRequest) DbError!model.TransitionOutcome {
        const current = row orelse return .not_found;
        const strategy = op.store.consensus;
        if (!owns(current, input.owner) or !try strategy.vtable.guard(strategy.context, tx, op.run_id, input.owner)) return .fence_lost;
        if (input.guard.cancel_requested) |guard| {
            if ((guard == .present) != (current.cancel_requested_at_ms != null)) return .guard_failed;
        }
        const values = lease.ownerValues(op.run_id, input.owner);
        const state: Value = if (input.state_json) |json| .{ .text = json } else .null;
        if (input.to == .running) {
            try change(tx, sql.update_running, &(values ++ [_]Value{state}));
            return .transitioned;
        }
        const finished: Value = if (model.terminal(input.to)) .{ .integer = op.now } else .null;
        const changed = try lease.integer(tx, sql.leave_running, &(values ++ [_]Value{ .{ .text = @tagName(input.to) }, finished, state }));
        if (changed == null and input.to == .pending) return .guard_failed;
        if (changed != 1) return error.InvalidTransaction;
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

const Queries = struct {
    claim: []const u8,
    clear_claim: []const u8,
    activate: []const u8,
    heartbeat: []const u8,
    update_running: []const u8,
    leave_running: []const u8,
};
const sqlite = queries("?", "MAX");
const postgres = queries("$", "GREATEST");

fn queries(comptime p: []const u8, comptime greatest: []const u8) Queries {
    const run = " WHERE run_id=" ++ p ++ "1";
    const claim = " AND claim_host_id=" ++ p ++ "2 AND claim_pid=" ++ p ++ "3 AND claim_nonce=" ++ p ++ "4 AND claimed_at_ms=" ++ p ++ "5";
    const owner = " AND status='running' AND owner_host_id=" ++ p ++ "2 AND owner_pid=" ++ p ++ "3 AND owner_nonce=" ++ p ++ "4";
    const clear_claim = "claim_host_id=NULL,claim_pid=NULL,claim_nonce=NULL,claimed_at_ms=NULL";
    const unchanged_state = if (p[0] == '$') "pg_catalog.convert_to(state_json,'UTF8')=pg_catalog.convert_to($7,'UTF8')" else "state_json COLLATE BINARY=?7";
    return .{
        .claim = "UPDATE flows_runs SET claim_host_id=" ++ p ++ "2,claim_pid=" ++ p ++ "3,claim_nonce=" ++ p ++ "4,claimed_at_ms=" ++ p ++ "5" ++ run ++ " RETURNING 1",
        .clear_claim = "UPDATE flows_runs SET " ++ clear_claim ++ run ++ claim ++ " RETURNING 1",
        .activate = "UPDATE flows_runs SET status='running',started_at_ms=COALESCE(started_at_ms," ++ p ++ "5),finished_at_ms=NULL," ++
            "owner_host_id=" ++ p ++ "2,owner_pid=" ++ p ++ "3,owner_nonce=" ++ p ++ "4,heartbeat_at_ms=" ++ p ++ "5," ++ clear_claim ++ run ++ " RETURNING 1",
        .heartbeat = "UPDATE flows_runs SET heartbeat_at_ms=" ++ greatest ++ "(heartbeat_at_ms," ++ p ++ "5)" ++ run ++ owner ++ " RETURNING 1",
        .update_running = "UPDATE flows_runs SET finished_at_ms=NULL,state_json=COALESCE(" ++ p ++ "5,state_json)" ++ run ++ owner ++ " RETURNING 1",
        .leave_running = "UPDATE flows_runs SET status=" ++ p ++ "5,finished_at_ms=" ++ p ++ "6,owner_host_id=NULL,owner_pid=NULL," ++
            "owner_nonce=NULL,heartbeat_at_ms=NULL,state_json=COALESCE(" ++ p ++ "7,state_json)," ++ clear_claim ++ run ++ owner ++
            " AND (" ++ p ++ "5<>'pending' OR " ++ unchanged_state ++ ") RETURNING 1",
    };
}
