//! The storage contract that fork, rewind, and startup recovery run over.
const std = @import("std");
const journal = @import("../journal.zig");
const travel = @import("../time_travel.zig");
const rewind_store = @import("rewind_store.zig");

const Json = std.json.Value;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const Position = travel.Position;

/// The workspace pointer recorded for one frame.
pub const Snapshot = struct {
    run_id: journal.RunId,
    frame: travel.Frame,
    change_id: []const u8,
    /// The repository operation that was current when the pointer was taken.
    operation_id: ?[]const u8 = null,
    plan_digest: ?[]const u8 = null,
};

pub const AttemptRef = struct { step_key_digest: []const u8, attempt: u64 };
pub const StepOverride = struct { step_key_digest: []const u8, result: Json };
pub const CarriedChild = struct { from: journal.RunId, to: journal.RunId, payload: ?Json = null };
pub const Rebinding = struct { payload: ?Json = null, children: []const CarriedChild = &.{} };
pub const ArchiveResult = struct { archived: u64, orphaned: []const travel.LineageEdge };
pub const ForkRecord = struct { run_id: journal.RunId, edge: travel.LineageEdge };
pub const ChildOwner = struct { run_id: journal.RunId, owner: journal.OwnerId };

pub const ArchiveCommit = struct {
    position: Position,
    receipts: []const rewind_store.Receipt = &.{},
    /// The archive commits only while this owner still holds the run.
    owner: journal.OwnerId,
    /// Every live attached child must be held by the owner named here.
    child_owners: []const ChildOwner = &.{},
};

pub const ForkCommit = struct {
    parent: Position,
    child_run_id: journal.RunId,
    override: ?StepOverride = null,
    rebinding: ?Rebinding = null,
};

pub fn forkFrameMessage(op: *Operation, position: Position) Error {
    return op.refuse(error.NotFound, "frame {s}@{d} is not a record of {s}", .{ position.frame.lineage_id, position.frame.seq, position.run_id });
}

pub fn forkChildTaken(op: *Operation, child_run_id: []const u8) Error {
    return op.refuse(error.Invalid, "fork child run {s} already exists", .{child_run_id});
}

/// Each call is atomic. Returned values live in the operation arena, and a
/// failure may explain itself through `Operation.refuse`.
pub const HistoryStore = struct {
    context: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        snapshot_at: *const fn (*anyopaque, *Operation, Position) Error!?Snapshot,
        record_snapshots: *const fn (*anyopaque, *Operation, []const Snapshot) Error!void,
        latest_snapshots: *const fn (*anyopaque, *Operation, journal.RunId) Error![]const Snapshot,
        state_at: *const fn (*anyopaque, *Operation, Position) Error!?[]const u8,
        attempts_at: *const fn (*anyopaque, *Operation, Position) Error![]const AttemptRef,
        descendants: *const fn (*anyopaque, *Operation, Position) Error!travel.Descendants,
        write_audit: *const fn (*anyopaque, *Operation, rewind_store.Audit) Error!void,
        update_audit: *const fn (*anyopaque, *Operation, []const u8, rewind_store.AuditPatch) Error!void,
        pending_audits: *const fn (*anyopaque, *Operation) Error![]const rewind_store.Audit,
        archive_and_truncate: *const fn (*anyopaque, *Operation, ArchiveCommit) Error!ArchiveResult,
        archived_at: *const fn (*anyopaque, *Operation, journal.RunId, journal.Seq, ?u64) Error!bool,
        next_fork_id: *const fn (*anyopaque, *Operation, Position) Error![]const u8,
        renew_fork_intent: *const fn (*anyopaque, *Operation, journal.RunId) Error!void,
        abandon_fork_intents: *const fn (*anyopaque, *Operation, u64) Error![]const travel.ForkIntent,
        forget_fork_intent: *const fn (*anyopaque, *Operation, journal.RunId, u64) Error!void,
        create_fork: *const fn (*anyopaque, *Operation, ForkCommit) Error!ForkRecord,
    };

    /// The nearest pointer at or before the frame on its lineage.
    pub fn snapshotAt(store: HistoryStore, op: *Operation, position: Position) Error!?Snapshot {
        return store.vtable.snapshot_at(store.context, op, position);
    }

    pub fn recordSnapshots(store: HistoryStore, op: *Operation, batch: []const Snapshot) Error!void {
        return store.vtable.record_snapshots(store.context, op, batch);
    }

    /// The newest pointer of every lineage the run anchored, oldest first.
    pub fn latestSnapshots(store: HistoryStore, op: *Operation, run_id: journal.RunId) Error![]const Snapshot {
        return store.vtable.latest_snapshots(store.context, op, run_id);
    }

    /// The executable state the run's decisions recorded at the frame.
    pub fn stateAt(store: HistoryStore, op: *Operation, position: Position) Error!?[]const u8 {
        return store.vtable.state_at(store.context, op, position);
    }

    pub fn attemptsAt(store: HistoryStore, op: *Operation, position: Position) Error![]const AttemptRef {
        return store.vtable.attempts_at(store.context, op, position);
    }

    pub fn descendants(store: HistoryStore, op: *Operation, position: Position) Error!travel.Descendants {
        return store.vtable.descendants(store.context, op, position);
    }

    pub fn writeAudit(store: HistoryStore, op: *Operation, audit: rewind_store.Audit) Error!void {
        return store.vtable.write_audit(store.context, op, audit);
    }

    pub fn updateAudit(store: HistoryStore, op: *Operation, id: []const u8, patch: rewind_store.AuditPatch) Error!void {
        return store.vtable.update_audit(store.context, op, id, patch);
    }

    pub fn pendingAudits(store: HistoryStore, op: *Operation) Error![]const rewind_store.Audit {
        return store.vtable.pending_audits(store.context, op);
    }

    /// Moves the suffix and every attached descendant's journal to the archive,
    /// and records the receipts, in one commit.
    pub fn archiveAndTruncate(store: HistoryStore, op: *Operation, commit: ArchiveCommit) Error!ArchiveResult {
        return store.vtable.archive_and_truncate(store.context, op, commit);
    }

    pub fn archivedAt(store: HistoryStore, op: *Operation, run_id: journal.RunId, seq: journal.Seq, generation: ?u64) Error!bool {
        return store.vtable.archived_at(store.context, op, run_id, seq, generation);
    }

    pub fn nextForkId(store: HistoryStore, op: *Operation, parent: Position) Error![]const u8 {
        return store.vtable.next_fork_id(store.context, op, parent);
    }

    pub fn renewForkIntent(store: HistoryStore, op: *Operation, child_run_id: journal.RunId) Error!void {
        return store.vtable.renew_fork_intent(store.context, op, child_run_id);
    }

    pub fn abandonForkIntents(store: HistoryStore, op: *Operation, stale_before_ms: u64) Error![]const travel.ForkIntent {
        return store.vtable.abandon_fork_intents(store.context, op, stale_before_ms);
    }

    pub fn forgetForkIntent(store: HistoryStore, op: *Operation, child_run_id: journal.RunId, stamp: u64) Error!void {
        return store.vtable.forget_fork_intent(store.context, op, child_run_id, stamp);
    }

    pub fn createFork(store: HistoryStore, op: *Operation, commit: ForkCommit) Error!ForkRecord {
        return store.vtable.create_fork(store.context, op, commit);
    }
};
