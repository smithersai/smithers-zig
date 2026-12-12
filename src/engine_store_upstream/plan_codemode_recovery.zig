//! Original-owner recovery for a bound placed Code Mode attempt.
const std = @import("std");
const runs = @import("../run_store_upstream.zig");
const admission = @import("attempt_admission.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const escrow = @import("step_boundary_copy_back_escrow.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const evidence = @import("step_cache_replay_evidence.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Stamp = receipt.commitments.Stamp;
pub const Error = escrow.Error || admission.Error;

pub const Request = struct {
    boundary_request: boundary.Request,
    /// Optional original locator from an earlier recovery command. A running
    /// attempt must have the same durable binding. A terminal attempt can use
    /// the locator to verify the exact historical outcome after an uncertain
    /// acknowledgement erased the running metadata.
    reference: ?escrow.Reference = null,
};

pub const Hold = enum {
    admission_unavailable,
    missing_attempt,
    legacy_unbound,
    terminal_without_reference,
    fence_changed,
    evidence_unavailable,
    evidence_mismatch,
    workspace_conflict,
    interrupted_copy_back,
    settlement_unconfirmed,
};

pub const Completed = struct {
    ticket: copy_back.Ticket,
    destination: snapshot.Identity,
    dispatch: Stamp,
    manifest: Stamp,
    result: ?Stamp,
};

pub const Decision = union(enum) {
    held: Hold,
    completed: Completed,
};

pub const Store = struct {
    /// The same gate the configured scheduler uses to exclude live drives.
    gate: *admission.Gate,
    /// The current coordinator's authenticated incarnation. RunStore and
    /// the capsule must both name this exact owner, including its nonce.
    owner: runs.OwnerId,
    placement: escrow.Placement,
    escrow_store: escrow.Store,
    controller: copy_back.Controller,

    /// This port owns the attempt gate across reconciliation. It never
    /// launches a runner and has no authority to claim or adopt another owner.
    pub fn drive(store: Store, allocator: Allocator, command: Request) Error!Decision {
        const request = command.boundary_request;
        if (store.invalidRequest(request)) |reason| return .{ .held = reason };
        var lease = try store.gate.acquire(allocator, request.invocation.run, request.invocation.key);
        defer lease.release();
        return store.driveHeld(allocator, command);
    }

    /// Reuses the scheduler's live permit for the exact original attempt.
    /// Neither this function nor the recovery service releases the borrow.
    pub fn driveAdmitted(store: Store, allocator: Allocator, command: Request, lease: *const admission.Lease) Error!Decision {
        const request = command.boundary_request;
        if (store.invalidRequest(request)) |reason| return .{ .held = reason };
        if (!try lease.matches(allocator, store.gate, request.invocation.run, request.invocation.key))
            return .{ .held = .admission_unavailable };
        return store.driveHeld(allocator, command);
    }

    fn invalidRequest(store: Store, request: boundary.Request) ?Hold {
        if (!store.owner.eql(request.fence.scope.owner)) return .fence_changed;
        if (!same(request.invocation.run, request.fence.scope.execution) or !same(request.invocation.flow, request.fence.scope.flow) or
            request.invocation.tier != .sealed or request.descriptor.mode != .hard) return .evidence_mismatch;
        return null;
    }

    fn driveHeld(store: Store, allocator: Allocator, command: Request) Error!Decision {
        const request = command.boundary_request;
        const settlement = store.controller.settlement;
        const attempts = settlement.boundary_store.attempts;
        const io = attempts.history.store.writer.io;
        try io.checkCancel();
        const current = settlement.boundary_store.publisher.capture(request.fence.scope) catch |err| return refusal(err);
        if (current.generation != request.fence.generation) return .{ .held = .fence_changed };
        var seen = attempts.apply(allocator, request.invocation, .observe) catch |err| return refusal(err);
        defer seen.deinit();
        const row = boundary.recordOf(seen.value) orelse return .{ .held = .missing_attempt };
        const reference = switch (row.state) {
            .running => bound: {
                const saved = row.copy_back orelse return .{ .held = .legacy_unbound };
                if (command.reference) |supplied| {
                    if (!attempt.boundary.CopyBackReference.sameOptional(saved, supplied.binding())) return .{ .held = .evidence_mismatch };
                }
                break :bound escrow.Reference{ .ticket = .{ .id = saved.ticket }, .capsule_digest = saved.capsule_digest };
            },
            .succeeded => command.reference orelse return .{ .held = .terminal_without_reference },
            .failed, .suspended => return .{ .held = .evidence_mismatch },
        };

        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        var capsule = store.escrow_store.loadVerified(allocator, settlement, reference) catch |err| return refusal(err);
        defer capsule.deinit();
        const original = capsule.input();
        if (!samePlacement(store.placement, capsule.metadata().placement) or
            !sameInvocation(request.invocation, original.request.invocation)) return .{ .held = .evidence_mismatch };
        if (!store.owner.eql(original.request.fence.scope.owner) or original.request.fence.generation != request.fence.generation)
            return .{ .held = .fence_changed };
        const descriptor = settlement.boundary_store.descriptorDigest(scratch, request.descriptor) catch |err| return refusal(err);
        const destination = settlement.capture.workspace.identity(io) catch |err| return refusal(err);
        if (!same(&descriptor, &original.prepared.descriptor_digest) or !std.meta.eql(destination, original.destination))
            return .{ .held = .evidence_mismatch };
        const claims = settlement.describe(scratch, io, original) catch |err| return refusal(err);
        var physical = store.controller;
        if (physical.escrow) |configured| {
            if (!attempt.boundary.CopyBackReference.sameOptional(configured, reference.binding())) return .{ .held = .evidence_mismatch };
        }
        physical.escrow = reference.binding();
        if (row.state == .succeeded) return proveTerminal(scratch, physical, capsule, reference, claims);
        const prepared = row.preparation orelse return .{ .held = .evidence_mismatch };
        if (!prepared.eql(original.prepared)) return .{ .held = .evidence_mismatch };

        // Recovery takes the durable private pre/postimages first. If a bind
        // was acknowledged ambiguously before reservation, apply can reserve
        // this same ticket from the capsule. Its transactional guard also
        // refuses any active ticket without a matching verified plan.
        const installed = physical.recover(allocator, original.request, prepared, reference.ticket) catch |err| switch (err) {
            error.CopyBackTicketUnknown => store.escrow_store.beginCopyBack(allocator, physical, reference) catch |failure| return refusal(failure),
            else => return refusal(err),
        };
        if (!same(&installed.id, &reference.ticket.id)) return .{ .held = .evidence_mismatch };
        var finish = settlement;
        finish.verifiers = physical.verifiers();
        var committed = finish.settle(allocator, .{
            .input = original,
            .references = .{
                .mediation = capsule.metadata().mediation_ref,
                .preflight = &installed.id,
                .copy_back = &installed.id,
            },
            .escrow = reference.binding(),
        }) catch |err| switch (err) {
            error.SettlementAlreadyRecorded, error.DatabaseIo, error.UnknownDatabaseFailure, error.RollbackFailed, error.PublicationFailed => return proveTerminal(scratch, physical, capsule, reference, claims),
            else => return refusal(err),
        };
        defer committed.deinit();
        return proveTerminal(scratch, physical, capsule, reference, claims);
    }
};

/// The recovered result is never acknowledged from an operation's local
/// return value. Reopen the committed attempt and exact completed ticket.
fn proveTerminal(arena: Allocator, physical: copy_back.Controller, capsule: escrow.OwnedCapsule, reference: escrow.Reference, claims: receipt.Claims) Error!Decision {
    const original = capsule.input();
    const request = original.request;
    const boundary_store = physical.settlement.boundary_store;
    const attempts = boundary_store.attempts;
    var observed = attempts.apply(arena, request.invocation, .{
        .boundary_check = .{
            .authority = .{ .owner = request.fence.scope.owner, .generation = request.fence.generation },
            .prepared = original.prepared,
        },
    }) catch |err| switch (err) {
        error.Busy, error.DatabaseIo, error.RollbackFailed, error.PublicationFailed, error.UnknownDatabaseFailure => return .{ .held = .settlement_unconfirmed },
        else => return refusal(err),
    };
    defer observed.deinit();
    const row = boundary.recordOf(observed.value) orelse return .{ .held = .settlement_unconfirmed };
    if (row.state == .running) return .{ .held = .settlement_unconfirmed };
    if (row.state != .succeeded or row.number != request.invocation.number or row.finished_at_ms == null or row.preparation != null or
        row.copy_back != null or !sameOptional(row.state.succeeded, original.result_json)) return .{ .held = .evidence_mismatch };
    const raw = row.metadata_json;
    var parsed = attempt.cause.parseJson(arena, raw, false) catch |err| return refusal(err);
    defer parsed.deinit();
    if (parsed.value != .object or !parsed.value.object.contains("readSetVerified")) return .{ .held = .evidence_mismatch };
    const checked = try evidence.admit(arena, request.descriptor, boundary_store.canonical_path, parsed.value);
    if (checked != .approved or checked.approved.abstract or checked.approved.trees.len != 0) return .{ .held = .evidence_mismatch };
    const fields = checked.approved.boundary.object;
    const identity = fields.get("diffIdentity") orelse return .{ .held = .evidence_mismatch };
    const outputs = fields.get("declaredOutputs") orelse return .{ .held = .evidence_mismatch };
    const digest = attempts.history.services.digest;
    const manifest = try receipt.commitments.manifest(arena, digest, .{ .declared_outputs = outputs, .diff_identity = identity.string, .proof = .complete });
    if (!same(&manifest, &claims.manifest)) return .{ .held = .evidence_mismatch };
    const verifier = physical.verifiers();
    const installed = verifier.copy_back(verifier.context, arena, attempts.history.store.writer.io, &reference.ticket.id) catch |err| return refusal(err);
    if (!same(&installed.dispatch, &claims.mediation.dispatch) or !same(&installed.manifest, &claims.manifest) or
        !std.meta.eql(installed.destination, original.destination)) return .{ .held = .evidence_mismatch };
    return .{ .completed = .{
        .ticket = reference.ticket,
        .destination = original.destination,
        .dispatch = claims.mediation.dispatch,
        .manifest = claims.manifest,
        .result = claims.mediation.result,
    } };
}

fn refusal(err: Error) Error!Decision {
    return switch (err) {
        error.FenceLost, error.GenerationChanged => .{ .held = .fence_changed },
        error.RecoveryCapsuleUnavailable, error.ReceiptUnavailable, error.UnverifiedArtifact, error.UnsupportedBoundary => .{ .held = .evidence_unavailable },
        error.RecoveryCapsuleMismatch,
        error.InvalidRecoveryCapsule,
        error.InvalidCopyBackTicket,
        error.UnauthenticatedReceipt,
        error.MediationReceiptMismatch,
        error.CopyBackReceiptMismatch,
        error.PreflightReceiptMismatch,
        error.PreparationNotAdmitted,
        error.CopyBackEscrowChanged,
        error.BoundaryPreparationChanged,
        error.InvalidReceiptRequest,
        error.CopyBackNotAdmitted,
        error.IneligibleAssessment,
        error.InvalidBoundaryEvidence,
        error.AttemptConflict,
        error.DecodeFailed,
        => .{ .held = .evidence_mismatch },
        error.MaterializationConflict, error.ConcurrentReplay, error.MissingOutputParent, error.PostimageMismatch, error.UnsafePath => .{ .held = .workspace_conflict },
        error.RecoveryRequired, error.WorkspaceCommitBusy, error.Busy => .{ .held = .interrupted_copy_back },
        else => err,
    };
}

fn samePlacement(expected: escrow.Placement, original: escrow.Placement) bool {
    return same(expected.profile, original.profile) and same(&expected.script_digest, &original.script_digest) and
        same(&expected.environment.hash, &original.environment.hash);
}

fn sameInvocation(expected: attempt.Invocation, original: attempt.Invocation) bool {
    return same(expected.run, original.run) and same(expected.flow, original.flow) and same(&expected.key.hash, &original.key.hash) and
        expected.number == original.number and expected.tier == original.tier and expected.nondeterministic == original.nondeterministic and
        std.meta.eql(expected.cache_key, original.cache_key);
}

fn sameOptional(left: ?[]const u8, right: ?[]const u8) bool {
    if (left) |first| return if (right) |second| same(first, second) else false;
    return right == null;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
