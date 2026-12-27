//! Finishes or rolls back rewinds that an earlier process left open.
const std = @import("std");
const journal = @import("../journal.zig");
const ownership = @import("../ownership.zig");
const travel = @import("../time_travel.zig");
const audits = @import("rewind_audit.zig");
const compensation = @import("compensation.zig");
const lease_port = @import("lease.zig");
const rewind_store = @import("rewind_store.zig");
const run_port = @import("runs.zig");
const services_port = @import("services.zig");

const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const OwnerId = ownership.OwnerId;
const Services = services_port.Services;

pub const Options = struct {
    owner: OwnerId,
    compensation_timeout_ms: u64 = compensation.default_timeout_ms,
};

pub const Refused = struct { err: Error, message: []const u8 };

pub const Outcome = struct {
    audit_id: []const u8,
    run_id: journal.RunId,
    result: union(enum) {
        completed,
        rolled_back,
        /// The audit stays open for the next startup.
        busy: Refused,
        /// The audit closed and needs an operator.
        failed: Refused,
    },
};

const rolled_back_text = "startup recovery rolled back an uncommitted rewind";

/// Settles every open audit in turn. One that cannot settle never stops the
/// audits after it.
pub fn recover(op: *Operation, services: Services, options: Options) Error![]const Outcome {
    const pending = try services.store.pendingAudits(op);
    const outcomes = try op.arena.alloc(Outcome, pending.len);
    for (outcomes, pending) |*outcome, audit| {
        // One audit settles as a unit, so a caller's deadline lands between two.
        try op.io.checkCancel();
        const caller = op.io.swapCancelProtection(.blocked);
        defer _ = op.io.swapCancelProtection(caller);
        op.refusal = .{};
        outcome.* = try recoverOne(op, services, options, audit);
    }
    return outcomes;
}

fn recoverOne(op: *Operation, services: Services, options: Options, audit: rewind_store.Audit) Error!Outcome {
    const detail = audits.Detail.fromJson(op.arena, audit.detail) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // The unreadable detail may be the only record of what was reversed, so
        // only the status changes.
        error.Malformed => {
            close(op, services, audit, .{ .status = .failed });
            const message = try op.text("audit {s} has no recoverable protocol detail", .{audit.id});
            return .{ .audit_id = audit.id, .run_id = audit.run_id, .result = .{ .failed = .{ .err = error.Unknown, .message = message } } };
        },
    };
    var lease = services.leaseOn(op, audit.run_id, options.owner);
    var pass: Pass = .{
        .op = op,
        .services = services,
        .options = options,
        .audit = audit,
        .detail = detail,
        .lease = &lease,
        .compensator = .{ .op = op, .registry = services.registry, .workspace = services.workspace, .timeout_ms = options.compensation_timeout_ms },
    };
    const committed = pass.run() catch |err| return pass.refuse(err);
    return .{ .audit_id = audit.id, .run_id = audit.run_id, .result = if (committed) .completed else .rolled_back };
}

fn close(op: *Operation, services: Services, audit: rewind_store.Audit, patch: rewind_store.AuditPatch) void {
    services.store.updateAudit(op, audit.id, patch) catch |err|
        std.log.warn("time travel could not close a recovery audit: {t}", .{err});
}

const Pass = struct {
    op: *Operation,
    services: Services,
    options: Options,
    audit: rewind_store.Audit,
    detail: audits.Detail,
    lease: *lease_port.Lease,
    compensator: compensation.Compensator,

    /// The row this pass owes back, as it was found.
    acquired: ?run_port.Row = null,
    /// After a commit the row holds state the archive removed, so the run goes
    /// back with the state derived at the frame.
    frame_state: ?[]const u8 = null,
    committed: bool = false,
    /// Set when a run went on past the frame of its own committed rewind.
    advanced: ?audits.RestStatus = null,
    /// Set while rollbacks ran that the audit does not show yet. Retrying then
    /// would repeat them.
    rollback_unrecorded: bool = false,
    release_problem: ?[]const u8 = null,

    /// Reports whether the rewind had committed.
    fn run(pass: *Pass) Error!bool {
        const op = pass.op;
        const row = try pass.acquire();
        if (run_port.terminal(row)) return pass.settleTerminal();
        pass.acquired = row;
        pass.lease.start(op) catch |err| {
            pass.release();
            return err;
        };
        defer pass.lease.stop();
        return pass.lease.guard(op, settle, .{pass}) catch |err| {
            pass.release();
            return err;
        };
    }

    /// A terminal run cannot execute again, so its row stays as an operator or
    /// the engine left it.
    fn settleTerminal(pass: *Pass) Error!bool {
        const committed = try pass.archiveCommitted();
        if (!committed) try pass.rollback();
        try pass.resolvePending(committed);
        pass.detail.phase = if (committed) .completed else .rolled_back;
        if (!committed) pass.detail.failure = rolled_back_text;
        try pass.update(if (committed) .completed else .failed);
        return committed;
    }

    fn settle(pass: *Pass) Error!bool {
        const op = pass.op;
        const runs = pass.services.runs;
        const audit = pass.audit;
        const found = pass.acquired.?;
        const position: travel.Position = .{ .run_id = audit.run_id, .frame = audit.frame };
        pass.committed = try pass.archiveCommitted();
        if (!pass.committed) {
            try pass.rollback();
            try pass.resolvePending(false);
            pass.lease.releasing();
            const outcome = try runs.transition(op, audit.run_id, run_port.restoration(pass.options.owner, status(pass.detail.original_status), found.state_json), "restore recovered run");
            if (outcome != .transitioned) return op.refuse(error.Busy, "run {s} lost its rollback fence", .{audit.run_id});
            pass.acquired = null;
            pass.detail.phase = .rolled_back;
            pass.detail.failure = rolled_back_text;
            try pass.update(.failed);
            return false;
        }
        if (try pass.liveSuffix("the journal above the rewind frame")) {
            // Writing the frame's state would reset the run behind its own
            // journal, so an operator has to decide.
            pass.advanced = if (found.snapshot.status == .pending) .pending else .suspended;
            return op.refuse(error.Busy, "run {s} advanced past rewind frame {d} after its commit", .{ audit.run_id, audit.frame.seq });
        }
        pass.frame_state = try pass.services.store.stateAt(op, position);
        try pass.resolvePending(true);
        pass.lease.releasing();
        const outcome = try runs.transition(op, audit.run_id, .{
            .owner = pass.options.owner,
            .to = .suspended,
            .state_json = pass.frame_state orelse found.state_json,
        }, "finish recovered suspension");
        if (outcome != .transitioned) return op.refuse(error.Busy, "run {s} lost its recovery fence", .{audit.run_id});
        pass.detail.phase = .completed;
        try pass.update(.completed);
        pass.acquired = null;
        return true;
    }

    fn update(pass: *Pass, next: rewind_store.AuditStatus) Error!void {
        const op = pass.op;
        return pass.services.store.updateAudit(op, pass.audit.id, .{ .status = next, .detail = try pass.detail.toJson(op.arena) });
    }

    fn acquire(pass: *Pass) Error!run_port.Row {
        const op = pass.op;
        const run_id = pass.audit.run_id;
        const owner = pass.options.owner;
        const row = try pass.services.runs.get(op, run_id, "read recovery run");
        if (run_port.terminal(row)) return row;
        const running = row.snapshot.status == .running;
        if (running) if (row.snapshot.owner) |holder| if (holder.eql(owner)) return row;
        if (row.claim != null) return op.refuse(error.Busy, "run {s} has an active claim", .{run_id});
        const now_ms = pass.services.now(op);
        const evidence = if (running)
            try pass.services.evidence(op, row, owner, now_ms) orelse return op.refuse(error.Busy, "run {s} is still live", .{run_id})
        else
            null;
        const contention = try run_port.claimAndActivate(pass.services.runs, op, .{
            .run_id = run_id,
            .expected = row.snapshot,
            .claimant = owner,
            .now_ms = now_ms,
            .evidence = evidence,
            .operations = .{ .claim = if (running) "steal recovery run" else "claim recovery run", .activate = "activate recovery run" },
        }) orelse return row;
        return if (contention == .lost)
            op.refuse(error.Busy, "run {s} lost its recovery claim", .{run_id})
        else
            op.refuse(error.Busy, "run {s} could not be claimed for recovery", .{run_id});
    }

    /// Only this rewind's commit writes an archive row with its tail and
    /// generation, so that row alone proves the commit. A resumed run appends
    /// again, which says nothing. An audit without a generation needs an empty
    /// live suffix too, because an earlier rewind could own the row.
    fn archiveCommitted(pass: *Pass) Error!bool {
        const detail = pass.detail;
        if (detail.phase == .archive_committed or detail.phase == .completed) return true;
        if (detail.suffix_count == 0) return false;
        const tail = detail.suffix_tail_seq orelse {
            _ = try pass.liveSuffix("archive commit");
            return false;
        };
        if (detail.generation == null and try pass.liveSuffix("archive commit")) return false;
        return pass.services.store.archivedAt(pass.op, pass.audit.run_id, tail, detail.generation);
    }

    fn liveSuffix(pass: *Pass, comptime purpose: []const u8) Error!bool {
        const failure = try pass.op.text("could not inspect " ++ purpose ++ " for {s}", .{pass.audit.id});
        return pass.services.history.extendsPast(pass.op, pass.audit.run_id, pass.audit.frame.seq, failure);
    }

    /// The reversal and its record are one step. A lost lease cancels this
    /// task, and stopping between the two would repeat the reversal later.
    fn rollback(pass: *Pass) Error!void {
        const op = pass.op;
        const applied = pass.detail.compensation orelse return;
        const caller = op.io.swapCancelProtection(.blocked);
        defer _ = op.io.swapCancelProtection(caller);
        var stripped = pass.detail;
        stripped.compensation = null;
        const recorded = try stripped.toJson(op.arena);
        pass.rollback_unrecorded = true;
        try pass.compensator.rollback(applied);
        pass.detail = stripped;
        try pass.services.store.updateAudit(op, pass.audit.id, .{ .detail = recorded });
        pass.rollback_unrecorded = false;
    }

    /// Cancels the children a committed rewind planned to cancel, or frees the
    /// ones an uncommitted rewind had claimed. A child that will not settle
    /// leaves the whole plan in the audit for the next pass.
    fn resolvePending(pass: *Pass, committed: bool) Error!void {
        const op = pass.op;
        const planned = pass.detail.pending_children orelse return;
        if (planned.len == 0) return;
        var cancelled: std.ArrayList(journal.RunId) = .empty;
        try cancelled.appendSlice(op.arena, pass.detail.cancelled_children);
        try cancelled.ensureUnusedCapacity(op.arena, planned.len);
        for (planned) |child| if (try pass.resolveChild(child, committed)) cancelled.appendAssumeCapacity(child);
        pass.detail.cancelled_children = cancelled.items;
        pass.detail.pending_children = &.{};
    }

    /// Reports whether this pass cancelled the child.
    fn resolveChild(pass: *Pass, child: journal.RunId, committed: bool) Error!bool {
        const op = pass.op;
        const services = pass.services;
        const row = try services.runs.find(op, child, try op.text("read pending child {s}", .{child})) orelse return false;
        if (run_port.terminal(row)) return false;
        const holder = row.snapshot.owner;
        const claimant = if (row.claim) |claim| claim.owner else null;
        if (!committed and !protocolOwned(holder, child) and !protocolOwned(claimant, child)) return false;
        var owner = pass.options.owner;
        owner.nonce = try op.text("{s}:recovery-child:{s}", .{ owner.nonce, child });
        if (row.claim) |claim| {
            if (!protocolOwned(claim.owner, child)) return op.refuse(error.Busy, "child {s} has an active claim", .{child});
            // A claim that never activated has its own identity and age, apart
            // from whoever owned the run before it.
            var claimed = row;
            claimed.snapshot.owner = claim.owner;
            claimed.snapshot.heartbeatAtMs = claim.granted_at_ms;
            const now_ms = services.now(op);
            const recovered = try services.runs.apply(op, child, .{ .recover_claim = .{
                .claim = .{ .claimant = claim.owner, .claimed_at_ms = claim.granted_at_ms },
                .observer = owner,
                .now_ms = now_ms,
                .evidence = try pass.childEvidence(claimed, owner, now_ms),
            } }, try op.text("recover pending child claim {s}", .{child}));
            if (recovered.recover_claim != .recovered) return op.refuse(error.Busy, "child {s} could not release its stale claim", .{child});
        }
        // Without a commit, a child that this protocol never activated keeps
        // the owner and status it had.
        if (!committed and !protocolOwned(holder, child)) return false;
        const running = row.snapshot.status == .running;
        if (running and !protocolOwned(holder, child)) return op.refuse(error.Busy, "child {s} is owned outside rewind recovery", .{child});
        const now_ms = services.now(op);
        const contention = try run_port.claimAndActivate(services.runs, op, .{
            .run_id = child,
            .expected = row.snapshot,
            .claimant = owner,
            .now_ms = now_ms,
            .evidence = if (running) try pass.childEvidence(row, owner, now_ms) else null,
            .operations = .{
                .claim = try op.text("{s} pending child {s}", .{ if (running) "steal" else "claim", child }),
                .activate = try op.text("activate pending child {s}", .{child}),
            },
        });
        if (contention) |cause| return if (cause == .lost)
            op.refuse(error.Busy, "child {s} lost its cancellation claim", .{child})
        else
            op.refuse(error.Busy, "child {s} could not be claimed for cancellation", .{child});
        const outcome = try services.runs.transition(op, child, .{ .owner = owner, .to = if (committed) .cancelled else .suspended }, try op.text("cancel pending child {s}", .{child}));
        if (outcome != .transitioned) return op.refuse(error.Busy, "child {s} lost its cancellation fence", .{child});
        return committed;
    }

    fn childEvidence(pass: *Pass, row: run_port.Row, claimant: OwnerId, now_ms: i64) Error!ownership.LivenessEvidence {
        return try pass.services.evidence(pass.op, row, claimant, now_ms) orelse pass.op.refuse(error.Busy, "child {s} is still owned", .{row.run_id});
    }

    /// Gives the run back after a pass that could not settle it.
    fn release(pass: *Pass) void {
        const row = pass.acquired orelse return;
        const op = pass.op;
        const refusal = op.refusal;
        defer op.refusal = refusal;
        const target: audits.RestStatus = pass.advanced orelse if (pass.committed) .suspended else pass.detail.original_status;
        const request = run_port.restoration(pass.options.owner, status(target), pass.frame_state orelse row.state_json);
        const outcome = pass.services.runs.transition(op, pass.audit.run_id, request, "restore recovery run") catch |err| {
            pass.release_problem = op.describe(err);
            return;
        };
        pass.release_problem = switch (outcome) {
            .transitioned => null,
            .fence_lost => "ownership release returned FenceLost",
            .guard_failed => "ownership release returned GuardFailed",
            .not_found => "ownership release returned NotFound",
        };
    }

    /// Decides whether another startup may try again. Contention, a failed
    /// store, and a lapsed lease say nothing about the audit itself.
    fn refuse(pass: *Pass, err: Error) Error!Outcome {
        const op = pass.op;
        const audit = pass.audit;
        const message = op.describe(err);
        if (pass.release_problem) |reason| {
            const text = try op.text("{s}; could not give ownership back: {s}", .{ message, reason });
            return .{ .audit_id = audit.id, .run_id = audit.run_id, .result = .{ .busy = .{ .err = err, .message = text } } };
        }
        const retryable = switch (err) {
            error.Busy, error.Unknown, error.FenceLost, error.OutOfMemory, error.Canceled => true,
            else => false,
        };
        const refused: Refused = .{ .err = err, .message = message };
        if (retryable and !pass.rollback_unrecorded) return .{ .audit_id = audit.id, .run_id = audit.run_id, .result = .{ .busy = refused } };
        pass.detail.phase = .terminal_failure;
        pass.detail.failure = message;
        close(op, pass.services, audit, .{ .status = .failed, .detail = try pass.detail.toJson(op.arena) });
        return .{ .audit_id = audit.id, .run_id = audit.run_id, .result = .{ .failed = refused } };
    }
};

/// A nonce this protocol minted proves that a rewind or an earlier recovery
/// made the claim, even after the parent run changed hands.
fn protocolOwned(owner: ?OwnerId, child: []const u8) bool {
    const nonce = if (owner) |present| present.nonce else return false;
    for ([_][]const u8{ ":rewind-child:", ":recovery-child:" }) |infix| {
        if (std.mem.endsWith(u8, nonce, child) and std.mem.endsWith(u8, nonce[0 .. nonce.len - child.len], infix)) return true;
    }
    return false;
}

fn status(resting: audits.RestStatus) run_port.Status {
    return switch (resting) {
        .pending => .pending,
        .suspended => .suspended,
    };
}
