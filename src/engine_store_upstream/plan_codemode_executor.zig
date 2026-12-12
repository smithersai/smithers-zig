//! Scoped workspace Code Mode over the scheduler's measured boundary lane.
const std = @import("std");
const db = @import("../database.zig");
const keys = @import("../keys.zig");
const plan_dispatch = @import("../engine_plan_dispatch.zig");
const plans = @import("../plan.zig");
const runner = @import("../codemode/runner.zig");
const linux = @import("../codemode/linux.zig");
const attempt = @import("action_attempt.zig");
const admission = @import("attempt_admission.zig");
const model = @import("plan_codemode_admission.zig");
const plan = @import("plan_boundary_executor.zig");
const scheduler = @import("plan_scheduler.zig");
const boundary = @import("action_boundary.zig");
const native = @import("step_boundary_native.zig");
const artifacts = @import("../artifacts.zig");
const replay = @import("step_boundary_native_replay.zig");
const cache = @import("step_cache_replay.zig");
const evidence = @import("step_cache_replay_evidence.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const mediation = @import("step_boundary_mediation.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const code = @import("step_boundary_codemode.zig");
const copy_back = @import("step_boundary_copy_back.zig");
const copy_back_escrow = @import("step_boundary_copy_back_escrow.zig");
const recovery = @import("plan_codemode_recovery.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Error = scheduler.Error;

pub const Seed = struct {
    workspace: native.Workspace,
    exclusivity: mediation.Exclusivity,
    limits: snapshot.Limits = .{},
    context: ?*anyopaque,
    /// Release the exclusive private seed after the broker and all borrowed
    /// frozen evidence are gone. The caller owns cleanup of the seed root.
    release: *const fn (?*anyopaque, Io) void,
};

pub const SeedProvider = struct {
    context: ?*anyopaque,
    /// Called only for the fresh, already prepared attempt. The provider
    /// leases a private seed inaccessible to the guest and other writers.
    open: *const fn (?*anyopaque, Allocator, Io, plan.Work, boundary.Prepared) Error!Seed,
};

pub const Runtime = struct {
    profile: []const u8,
    environment: keys.StoredKey,
    sandbox: *const linux.Sandbox,
    script: runner.Script,
    authorizer: code.Authorizer,
    seed: SeedProvider,
    destination: *const native.Native,
    ledger: *const mediation.Ledger,
    staging: Dir,
    checkpoint: *artifacts.filesystem.FileStore,
    escrow: ?copy_back_escrow.Store = null,
    /// Selects recovery of an existing bound ticket in place of guest entry.
    recover_bound: bool = false,
    reserved_paths: []const []const u8 = &.{},
    rename: checkout.Rename = .{},
    sync: checkout.SyncDirectory = .{},
    restore: ?*const replay.Replay = null,
    cache_policy: ?plan.Cache = null,
};

pub const Host = struct {
    context: ?*anyopaque,
    /// Admits the placed profile, environment and pinned source to the
    /// measurement scope before it can read the workspace.
    admit_measurement: *const fn (?*anyopaque, Allocator, Io, plan_dispatch.BoundaryRequest, model.Selection) plan_dispatch.SchedulerError!void,
    /// Resolves the approved placed profile, script and scoped services.
    /// This lookup must perform no workflow or workspace mutations. The
    /// scheduler can resolve it when replaying a completed attempt.
    resolve: *const fn (?*anyopaque, Allocator, Io, scheduler.Invocation, model.Selection) Error!?Runtime,
};

pub const Executor = struct {
    fallback: scheduler.Executor,
    measured: plan.Executor,
    host: Host,
    measurement: plan_dispatch.Policy,

    /// Install both scheduler ports together. An explicitly placed native
    /// node proves its grant before the configured filesystem reader runs.
    pub fn services(executor: *const Executor, base: scheduler.Services) scheduler.Services {
        var scoped = base;
        scoped.executor = .{ .context = @constCast(executor), .run = dispatch };
        scoped.boundary = .{
            .environment = executor.measurement.environment,
            .measure = .{ .context = @constCast(executor), .measure = measure },
        };
        return scoped;
    }

    fn measure(context: ?*anyopaque, arena: Allocator, io: Io, request: plan_dispatch.BoundaryRequest) plan_dispatch.SchedulerError![]const plans.dispatch_identity.Hermetic.Read {
        const executor: *const Executor = @ptrCast(@alignCast(context orelse return error.BoundaryUnavailable));
        try io.checkCancel();
        const selected = model.admitDeclared(arena, request.step, request.authority) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidBoundary => return error.InvalidBoundary,
            else => return error.BoundaryUnavailable,
        };
        if (selected) |placed| try executor.host.admit_measurement(executor.host.context, arena, io, request, placed);
        try io.checkCancel();
        const underlying = executor.measurement.measure;
        return underlying.measure(underlying.context, arena, io, request);
    }

    fn dispatch(context: ?*anyopaque, arena: Allocator, io: Io, invocation: scheduler.Invocation) Error!scheduler.Outcome {
        const executor: *const Executor = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        const selected = (try model.select(arena, invocation)) orelse
            return executor.fallback.run(executor.fallback.context, arena, io, invocation);
        const runtime = (try executor.host.resolve(executor.host.context, arena, io, invocation, selected)) orelse
            return error.BoundaryUnavailable;
        const digest = executor.measured.store.history.services.digest;
        const script = runtime.script;
        const pinned = runner.Script.make(digest, script.text) catch |err| return map(err);
        if (!same(runtime.profile, selected.profile) or !same(&runtime.environment.hash, &invocation.run.environment.hash) or
            !same(&runtime.environment.hash, &invocation.dispatch.environment_digest.hash) or
            !same(&script.digest, &pinned.digest) or !same(&script.digest, &selected.script_digest))
            return error.BoundaryUnavailable;
        if (runtime.restore) |restore| if (restore.capture != runtime.destination) return error.BoundaryUnavailable;
        if (runtime.escrow) |escrow| if (escrow.ledger != runtime.ledger) return error.BoundaryUnavailable;
        if (runtime.recover_bound and runtime.escrow == null) return error.BoundaryUnavailable;

        var scoped: Scoped = .{ .selection = selected, .runtime = runtime, .ordinary = executor.measured.host, .gate = executor.measured.attempt_gate };
        var measured = executor.measured;
        measured.host = .{
            .context = &scoped,
            .boundary_host = Scoped.bind,
            .run = Scoped.ordinaryHost,
            .run_receipted = if (runtime.recover_bound) null else Scoped.run,
            .recover_receipted = if (runtime.recover_bound) Scoped.recover else null,
            .restore_missing = if (runtime.recover_bound or runtime.restore == null) null else Scoped.restore,
        };
        measured.cache = runtime.cache_policy;
        // Generic adoption may relaunch an orphan's body. The scoped
        // recovery callback owns the only placed re-drive path.
        measured.recover = null;
        const lane = measured.service();
        return lane.run(lane.context, arena, io, invocation);
    }
};

pub fn verify(writer: *db.DurableWriter, private: Dir, sandbox: ?*const linux.Sandbox) !void {
    try @import("plan_codemode_executor_conformance.zig").verify(writer, private, sandbox);
}

const Scoped = struct {
    selection: model.Selection,
    runtime: Runtime,
    ordinary: plan.Host,
    gate: *admission.Gate,

    fn bind(context: ?*anyopaque, _: Allocator, _: plan.Work) Error!boundary.Host {
        return (try get(context)).runtime.destination.service();
    }

    fn ordinaryHost(context: ?*anyopaque, arena: Allocator, io: Io, work: plan.Work, prepared: boundary.Prepared) Error!attempt.Settlement {
        const scoped = try get(context);
        if (scoped.runtime.recover_bound) return error.AttemptAdmissionRejected;
        return scoped.ordinary.run(scoped.ordinary.context, arena, io, work, prepared);
    }

    fn recover(context: ?*anyopaque, arena: Allocator, io: Io, work: plan.Work, attempt_store: boundary.Store, admission_proof: plan.Recovery) Error!plan.Receipt {
        const scoped = try get(context);
        const live = scoped.runtime;
        const escrow_store = live.escrow orelse return error.AttemptAdmissionRejected;
        const request = work.boundary_request;
        const prepared = admission_proof.record.preparation orelse return error.InvalidSettlement;
        const reference = admission_proof.record.copy_back orelse return error.AttemptAdmissionRejected;
        const destination = live.destination.workspace.identity(io) catch |err| return map(err);
        const authorizer = live.authorizer;
        authorizer.check(authorizer.context, io, .{
            .binding = .{ .request = request, .prepared = prepared, .destination = destination },
            .script_digest = live.script.digest,
            .capabilities = scoped.selection.capabilities,
        }) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.BoundaryUnavailable,
        };
        const store: recovery.Store = .{
            .gate = scoped.gate,
            .owner = request.fence.scope.owner,
            .placement = .{ .profile = live.profile, .script_digest = live.script.digest, .environment = live.environment },
            .escrow_store = escrow_store,
            .controller = controller(live, attempt_store),
        };
        const decision = store.driveAdmitted(arena, .{
            .boundary_request = request,
            .reference = .{ .ticket = .{ .id = reference.ticket }, .capsule_digest = reference.capsule_digest },
        }, admission_proof.lease) catch |err| return map(err);
        return switch (decision) {
            .held => |reason| switch (reason) {
                .fence_changed => error.Canceled,
                else => error.AttemptAdmissionRejected,
            },
            .completed => |completed| .{
                .destination = completed.destination,
                .dispatch = completed.dispatch,
                .manifest = completed.manifest,
                .result = completed.result,
            },
        };
    }

    fn restore(context: ?*anyopaque, arena: Allocator, io: Io, work: plan.Work, approved: evidence.Approved) Error!cache.Materialization {
        const scoped = try get(context);
        const bound = scoped.runtime.restore orelse return error.BoundaryUnavailable;
        return replay.Replay.restoreMissing(@constCast(bound), arena, io, work, approved);
    }

    fn run(context: ?*anyopaque, arena: Allocator, io: Io, work: plan.Work, attempt_store: boundary.Store, prepared: boundary.Prepared) Error!plan.ReceiptedRun {
        const scoped = try get(context);
        const live = scoped.runtime;
        if (!prepared.read_set_verified) return error.InvalidBoundary;
        const request = work.boundary_request;
        const destination = live.destination.workspace.identity(io) catch |err| return map(err);
        const bridge = live.seed;
        const seed = try bridge.open(bridge.context, arena, io, work, prepared);
        defer seed.release(seed.context, io);
        const seed_identity = seed.workspace.identity(io) catch |err| return map(err);
        if (std.meta.eql(seed_identity, destination)) return error.BoundaryUnavailable;
        const hash = attempt_store.attempts.history.services.digest;
        const key = request.invocation.key.encode() catch return error.InvalidBoundary;
        const step = try hash.digest(&key);
        var placement: SeedGate = .{
            .allocator = arena,
            .seed = seed,
            .store = attempt_store,
            .descriptor = request.descriptor,
            .scope = .{ .dispatch_digest = step, .generation = request.fence.generation, .attempt = request.invocation.number },
        };
        const physical = controller(live, attempt_store);
        var settlement = physical.settlement;
        const options: code.Options = .{
            .mediator = .{
                .workspace = seed.workspace,
                .exclusivity = .{ .context = &placement, .check = SeedGate.check },
                .limits = seed.limits,
                .settlement = settlement,
                .ledger = live.ledger,
            },
            .capabilities = scoped.selection.capabilities,
            .authorizer = live.authorizer,
        };
        var guest = code.execute(arena, io, live.sandbox, options, .{ .request = request, .prepared = prepared, .destination = destination }, live.script) catch |err| {
            if (placement.refusal) |refusal| return refusal;
            return switch (err) {
                error.Compile,
                error.Runtime,
                error.InvalidFrame,
                error.InvalidOutcome,
                error.ToolDenied,
                error.ToolFailed,
                error.ResourceLimit,
                error.NonterminalCodeModeOutcome,
                => ordinaryFailure(arena, err),
                else => map(err),
            };
        };
        defer guest.deinit();

        const evidence_input = guest.sealed.input;
        const mediation_ref = &guest.sealed.reference;
        const claims = settlement.describe(arena, io, evidence_input) catch |err| return map(err);
        const reference: ?copy_back_escrow.Reference = if (live.escrow) |escrow| retained: {
            const reference = escrow.retain(arena, settlement, evidence_input, mediation_ref, .{
                .profile = live.profile,
                .script_digest = live.script.digest,
                .environment = live.environment,
            }) catch |err| return map(err);
            // Until this transactional bind succeeds, no physical ticket is
            // reserved, and an uncertain acknowledgement cannot start a guest.
            escrow.bind(arena, settlement, reference) catch |err| return switch (err) {
                error.DatabaseIo, error.RollbackFailed, error.PublicationFailed => error.AttemptAdmissionRejected,
                else => map(err),
            };
            break :retained reference;
        } else null;
        const applied = if (reference) |bound|
            live.escrow.?.beginCopyBack(arena, physical, bound)
        else
            physical.apply(arena, evidence_input, mediation_ref);
        const copied = applied catch |err| return switch (err) {
            error.MaterializationConflict => if (reference == null) conflictFailure(arena) else error.AttemptAdmissionRejected,
            // Beyond preflight an interrupted or uncertain application owns
            // its ticket, regardless of whether this caller obtained its ID.
            else => map(err),
        };
        settlement.verifiers = physical.verifiers();
        var committed = settlement.settle(arena, .{
            .input = evidence_input,
            .references = .{ .mediation = mediation_ref, .preflight = &copied.id, .copy_back = &copied.id },
            .escrow = if (reference) |bound| bound.binding() else null,
        }) catch |err| return map(err);
        defer committed.deinit();
        if (committed.value != .finished or committed.value.finished.state != .succeeded) return error.InvalidSettlement;
        return .{ .completed = .{
            .destination = destination,
            .dispatch = claims.mediation.dispatch,
            .manifest = claims.manifest,
            .result = claims.mediation.result,
        } };
    }

    fn controller(live: Runtime, attempt_store: boundary.Store) copy_back.Controller {
        return .{
            .settlement = .{
                .boundary_store = attempt_store,
                .capture = live.destination,
                .verifiers = .{ .context = @constCast(live.ledger), .mediation = mediation.Ledger.verify, .preflight = beforeCopy, .copy_back = beforeSettlement },
            },
            .staging = live.staging,
            .checkpoint = live.checkpoint,
            .reserved_paths = live.reserved_paths,
            .rename = live.rename,
            .sync = live.sync,
        };
    }

    fn get(context: ?*anyopaque) Error!*const Scoped {
        return @ptrCast(@alignCast(context orelse return error.DispatchFailed));
    }
};

const SeedGate = struct {
    allocator: Allocator,
    seed: Seed,
    store: boundary.Store,
    descriptor: boundary.Descriptor,
    scope: snapshot.Scope,
    verified: ?snapshot.Identity = null,
    opening: ?receipt.commitments.Stamp = null,
    refusal: ?Error = null,

    fn check(context: ?*anyopaque, io: Io, dir: Dir, dispatch: receipt.commitments.Stamp, phase: mediation.Phase) (Io.Cancelable || error{MediationAuthorityLost})!void {
        const gate: *SeedGate = @ptrCast(@alignCast(context orelse return error.MediationAuthorityLost));
        if (dir.handle != gate.seed.workspace.root.handle) return error.MediationAuthorityLost;
        const lease = gate.seed.exclusivity;
        try lease.check(lease.context, io, dir, dispatch, phase);
        if (gate.verified) |verified| {
            const current = gate.seed.workspace.identity(io) catch |err| return gate.deny(err);
            if (!std.meta.eql(verified, current) or !same(&(gate.opening orelse return error.MediationAuthorityLost), &dispatch))
                return error.MediationAuthorityLost;
            return;
        }
        if (phase != .opening) return error.MediationAuthorityLost;
        gate.opening = dispatch;
        const view: snapshot.View = .{
            .workspace = gate.seed.workspace,
            .lease = .{ .context = gate, .check = recheck },
            .limits = gate.seed.limits,
            .digest = gate.store.attempts.history.services.digest,
        };
        var seeded = view.capture(gate.allocator, io, gate.scope, .before) catch |err| return gate.deny(err);
        defer seeded.deinit();
        model.checkSeed(gate.allocator, seeded, gate.descriptor) catch |err| return gate.deny(err);
        gate.verified = seeded.root;
    }

    fn recheck(context: ?*anyopaque, io: Io, dir: Dir, scope: snapshot.Scope, phase: snapshot.Phase) (Io.Cancelable || error{UnsupportedBoundary})!void {
        const gate: *const SeedGate = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
        if (phase != .before or !std.meta.eql(scope, gate.scope) or dir.handle != gate.seed.workspace.root.handle)
            return error.UnsupportedBoundary;
        const dispatch = gate.opening orelse return error.UnsupportedBoundary;
        const lease = gate.seed.exclusivity;
        lease.check(lease.context, io, dir, dispatch, .opening) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.MediationAuthorityLost => error.UnsupportedBoundary,
        };
    }

    fn deny(gate: *SeedGate, err: anyerror) (Io.Cancelable || error{MediationAuthorityLost}) {
        switch (err) {
            error.OutOfMemory => gate.refusal = error.OutOfMemory,
            error.Canceled => return error.Canceled,
            else => gate.refusal = error.BoundaryUnavailable,
        }
        return error.MediationAuthorityLost;
    }
};

fn ordinaryFailure(arena: Allocator, err: anyerror) Error!plan.ReceiptedRun {
    const script_failure: []const u8 = switch (err) {
        error.Compile => "compile",
        error.InvalidFrame, error.InvalidOutcome, error.NonterminalCodeModeOutcome => "invalid_outcome",
        else => "runtime",
    };
    const failure = try std.json.Stringify.valueAlloc(arena, .{ .reasons = .{.{
        ._tag = "Fail",
        .@"error" = .{ ._tag = "/chain/ScriptFailure", .code = script_failure, .message = @errorName(err) },
    }} }, .{});
    return .{ .ordinary = .{ .failed = failure } };
}

fn conflictFailure(arena: Allocator) Error!plan.ReceiptedRun {
    const failure = try std.json.Stringify.valueAlloc(arena, .{ .reasons = .{.{
        ._tag = "Fail",
        .@"error" = .{
            ._tag = "@smthrs/engine-store/MaterializationConflict",
            .paths = [0][]const u8{},
            .message = "Workspace state changed after the transaction's base snapshot was taken",
        },
    }} }, .{});
    return .{ .ordinary = .{ .failed = failure } };
}

fn beforeCopy(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.Preflight {
    return error.ReceiptUnavailable;
}

fn beforeSettlement(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8) receipt.VerifyError!receipt.commitments.CopyBack {
    return error.ReceiptUnavailable;
}

fn map(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled, error.FenceLost, error.GenerationChanged => error.Canceled,
        error.ApprovalRequired,
        error.AuthorizeUnavailable,
        error.RunnerUnavailable,
        error.UnsupportedBoundary,
        error.MediationAuthorityLost,
        error.IneligibleAssessment,
        => error.BoundaryUnavailable,
        error.BoundaryPreparationChanged,
        error.CopyBackEscrowChanged,
        error.PreparationNotAdmitted,
        error.RecoveryRequired,
        error.WorkspaceCommitBusy,
        => error.AttemptAdmissionRejected,
        error.InvalidReceiptRequest,
        error.InvalidManifest,
        error.CopyBackNotAdmitted,
        error.InvalidCopyBackTicket,
        => error.InvalidBoundary,
        error.InvalidOutcome, error.DecodeFailed => error.InvalidSettlement,
        else => error.DispatchFailed,
    };
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
