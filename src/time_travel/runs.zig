//! The run ownership operations that fork, rewind, and recovery perform.
const std = @import("std");
const run_store = @import("../run_store_upstream.zig");
const travel = @import("../time_travel.zig");

const Allocator = std.mem.Allocator;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const OwnerId = run_store.OwnerId;

pub const Row = run_store.Row;
pub const Status = run_store.RunStatus;
pub const Command = run_store.Command;
pub const Outcome = run_store.Outcome;

pub const Runs = struct {
    context: *const anyopaque,
    get_fn: *const fn (*const anyopaque, std.Io, Allocator, []const u8) run_store.RunStoreError!run_store.Read,
    apply_fn: *const fn (*const anyopaque, std.Io, []const u8, Command) run_store.RunStoreError!Outcome,

    pub fn fromStore(store: *const run_store.Store) Runs {
        return .{ .context = store, .get_fn = Bound.get, .apply_fn = Bound.apply };
    }

    const Bound = struct {
        fn get(context: *const anyopaque, _: std.Io, allocator: Allocator, id: []const u8) run_store.RunStoreError!run_store.Read {
            const store: *const run_store.Store = @ptrCast(@alignCast(context));
            return store.get(allocator, id);
        }

        fn apply(context: *const anyopaque, _: std.Io, id: []const u8, command: Command) run_store.RunStoreError!Outcome {
            const store: *const run_store.Store = @ptrCast(@alignCast(context));
            return store.apply(id, command);
        }
    };

    /// Returns null when the run has no row. The row lives in the arena, and
    /// `operation` names the read in a refusal.
    pub fn find(runs: Runs, op: *Operation, id: []const u8, operation: []const u8) Error!?Row {
        // The operation arena owns the row, so the read itself is not freed.
        const read = runs.get_fn(runs.context, op.io, op.arena, id) catch |err| {
            if (err == error.NotFoundRow) return null;
            return failed(op, err, operation);
        };
        return read.row;
    }

    pub fn get(runs: Runs, op: *Operation, id: []const u8, operation: []const u8) Error!Row {
        return try runs.find(op, id, operation) orelse failed(op, error.NotFoundRow, operation);
    }

    pub fn apply(runs: Runs, op: *Operation, id: []const u8, command: Command, operation: []const u8) Error!Outcome {
        return runs.apply_fn(runs.context, op.io, id, command) catch |err| failed(op, err, operation);
    }

    /// Moves a run this owner holds and reports whether the fence allowed it.
    pub fn transition(runs: Runs, op: *Operation, id: []const u8, request: run_store.TransitionRequest, operation: []const u8) Error!TransitionOutcome {
        const outcome = try runs.apply(op, id, .{ .transition_owned = request }, operation);
        return outcome.transition_owned;
    }
};

pub const TransitionOutcome = @FieldType(Outcome, "transition_owned");

/// The outcome names that audits and refusals record.
pub fn transitionName(outcome: TransitionOutcome) []const u8 {
    return switch (outcome) {
        .transitioned => "Transitioned",
        .fence_lost => "FenceLost",
        .guard_failed => "GuardFailed",
        .not_found => "NotFound",
    };
}

fn failed(op: *Operation, err: run_store.RunStoreError, operation: []const u8) Error {
    return op.wrap(err, if (err == error.NotFoundRow) error.NotFound else error.Unknown, "{s} failed", .{operation});
}

/// A run at rest goes back with its state. `pending` needs an explicit guard,
/// because an ordinary transition never returns a run to it.
pub fn restoration(owner: OwnerId, to: run_store.RunStatus, state_json: []const u8) run_store.TransitionRequest {
    return .{ .owner = owner, .to = to, .state_json = state_json, .guard = .{ .restore_pending = to == .pending } };
}

pub fn live(row: Row) bool {
    return row.snapshot.status == .running or row.claim != null or row.snapshot.owner != null;
}

pub fn terminal(row: Row) bool {
    return switch (row.snapshot.status) {
        .completed, .failed, .cancelled => true,
        .pending, .running, .suspended => false,
    };
}

pub const Claim = struct {
    run_id: []const u8,
    expected: run_store.Snapshot,
    claimant: OwnerId,
    now_ms: i64,
    /// Present to take the run from a dead owner, absent to claim an idle one.
    evidence: ?run_store.Evidence = null,
    /// Names both steps in a refusal.
    operations: struct { claim: []const u8, activate: []const u8 },
};

/// How a claim that found the run in another state is reported.
pub const Contention = enum { missing, refused, lost };

/// Claims a run and activates it as one uncancelable step. A claim that cannot
/// activate is abandoned, so no failure leaves one that nobody remembers.
pub fn claimAndActivate(runs: Runs, op: *Operation, claim: Claim) Error!?Contention {
    const caller = op.io.swapCancelProtection(.blocked);
    defer _ = op.io.swapCancelProtection(caller);
    const request: run_store.ClaimRequest = .{ .expected = claim.expected, .claimant = claim.claimant, .now_ms = claim.now_ms };
    const command: Command = if (claim.evidence) |evidence| .{ .steal = .{ .claim = request, .evidence = evidence } } else .{ .claim = request };
    const claimed_at_ms = switch (try runs.apply(op, claim.run_id, command, claim.operations.claim)) {
        inline .claim, .steal => |outcome| switch (outcome) {
            .claimed => |at_ms| at_ms,
            .not_found => return .missing,
            else => return .refused,
        },
        else => return .refused,
    };
    const token: run_store.ClaimToken = .{ .claimant = claim.claimant, .claimed_at_ms = claimed_at_ms };
    const outcome = runs.apply(op, claim.run_id, .{ .activate = .{ .claim = token, .expected = claim.expected } }, claim.operations.activate) catch |err| {
        abandon(runs, op, claim.run_id, token);
        return err;
    };
    if (outcome.activate == .activated) return null;
    abandon(runs, op, claim.run_id, token);
    return .lost;
}

fn abandon(runs: Runs, op: *Operation, run_id: []const u8, token: run_store.ClaimToken) void {
    _ = runs.apply_fn(runs.context, op.io, run_id, .{ .abandon = token }) catch |err|
        std.log.warn("time travel could not abandon a claim it lost: {t}", .{err});
}
