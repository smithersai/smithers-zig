//! Drives engine.Runtime under the durable RunStore ownership revision.
const std = @import("std");
const engine = @import("engine.zig");
const capability = @import("capability.zig");
const storage = @import("engine_store.zig");
const runs = @import("run_store.zig");
const plan = @import("plan.zig");
const retry = @import("retry_policy.zig");

const Allocator = std.mem.Allocator;
const max_state_bytes = 8 * 1024 * 1024;

pub const Error = runs.RunStoreError || engine.RuntimeError || error{ Busy, EvidenceRequired, FenceLost, Quarantined, ControlPaused, CancellationRequested };
pub const testing = if (@import("builtin").is_test) @import("claimed_runtime/conformance.zig") else void;

pub const Claim = struct {
    owner: runs.OwnerId,
    /// A takeover is subject to RunStore's exact-owner and observation-time checks.
    evidence: ?runs.ownership.LivenessEvidence = null,
    evidence_source: ?EvidenceSource = null,
};

pub const EvidenceSource = struct {
    context: ?*anyopaque,
    /// The evidence must describe the observed owner and the supplied clock sample.
    probe: *const fn (?*anyopaque, Allocator, std.Io, []const u8, runs.OwnerId, runs.ownership.LivenessContext) Error!?runs.ownership.LivenessEvidence,
};

pub const ClaimedRuntime = struct {
    run_store: runs.RunStore,
    actions: engine.Actions,
    observer: engine.Observer,
    random: std.Random,
    policy: retry.RetryPolicy,
    lease_ms: i64 = 30_000,
    authority: ?*const capability.CapabilitySet = null,
    dispatch_policy: ?engine.plan_dispatch.Policy = null,
    transient_retries: ?engine.action_retry.Defaults = null,
    replay_diagnostics: engine.action_replay.Diagnostics = .{},

    pub fn admit(host: ClaimedRuntime, id: []const u8, compiled: plan.Plan, payload: std.json.Value) Error!engine.Status {
        return host.admitDiagnosed(id, compiled, payload, null);
    }

    pub fn admitDiagnosed(host: ClaimedRuntime, id: []const u8, compiled: plan.Plan, payload: std.json.Value, diagnostic: ?*engine.AdmissionDiagnostic) Error!engine.Status {
        return host.admitUsing(id, compiled, payload, null, null, diagnostic);
    }

    /// The trusted Control host binds the launch attribution to the same
    /// initial record as the executable graph and payload.
    pub fn admitLaunched(host: ClaimedRuntime, id: []const u8, compiled: plan.Plan, payload: std.json.Value, launch: runs.Launch, diagnostic: ?*engine.AdmissionDiagnostic) Error!engine.Status {
        if (!launch.valid() or std.mem.startsWith(u8, id, "plan:")) return error.InvalidRun;
        return host.admitUsing(id, compiled, payload, launch, null, diagnostic);
    }

    pub fn admitRetry(host: ClaimedRuntime, id: []const u8, compiled: plan.Plan, payload: std.json.Value, launch: runs.Launch, seed: engine.RetrySeed) Error!engine.Status {
        if (!launch.valid() or launch.review == null or std.mem.startsWith(u8, id, "plan:")) return error.InvalidRun;
        return host.admitUsing(id, compiled, payload, launch, seed, null);
    }

    fn admitUsing(host: ClaimedRuntime, id: []const u8, compiled: plan.Plan, payload: std.json.Value, launch: ?runs.Launch, seed: ?engine.RetrySeed, diagnostic: ?*engine.AdmissionDiagnostic) Error!engine.Status {
        var progress: Progress = .{};
        var operation: Operation = .{ .host = host, .id = id, .progress = &progress, .admit = true, .launch = launch };
        const runtime = operation.runtime();
        if (seed) |retry_seed|
            return runtime.admitRetry(id, compiled, payload, retry_seed) catch |err| return progress.refusal orelse err;
        return runtime.admitDiagnosed(id, compiled, payload, diagnostic) catch |err| return progress.refusal orelse err;
    }

    pub fn poll(host: ClaimedRuntime, id: []const u8) Error!engine.Execution {
        var progress: Progress = .{};
        var operation: Operation = .{ .host = host, .id = id, .progress = &progress };
        var execution = try operation.runtime().poll(id);
        execution.cancellation_requested = progress.cancellation_requested;
        return execution;
    }

    /// Drives at most one step. Repeated driver calls can use the same holder's owner ID.
    pub fn advance(host: ClaimedRuntime, id: []const u8, compiled: plan.Plan, claim: Claim) Error!engine.Status {
        var checked = try plan.verify(compiled, host.run_store.allocator, host.run_store.digest);
        defer checked.deinit();
        var initial = try host.poll(id);
        defer initial.deinit();
        if (!std.mem.eql(u8, initial.state.planDigest, &checked.digest.text()) or
            !std.mem.eql(u8, initial.state.flowName, checked.flow)) return error.ExecutionIdentityConflict;
        var progress: Progress = .{};
        var operation = host.begin(id, claim, &progress) catch |err| switch (err) {
            error.ControlPaused => return .suspended,
            else => return err,
        };
        const result = if (initial.cancellation_requested)
            operation.runtime().cancel(id)
        else
            operation.runtime().advance(id, checked);
        return operation.finish(engine.Status, result);
    }

    pub fn wake(host: ClaimedRuntime, id: []const u8, token: []const u8, value: std.json.Value, claim: Claim) Error!void {
        var progress: Progress = .{};
        var operation = try host.begin(id, claim, &progress);
        const result = operation.runtime().wake(id, token, value);
        return operation.finish(void, result);
    }

    pub fn cancel(host: ClaimedRuntime, id: []const u8, claim: Claim) Error!engine.Status {
        var progress: Progress = .{};
        var operation = host.begin(id, claim, &progress) catch |err| paused: {
            if (err != error.ControlPaused) return err;
            const store = host.run_store;
            _ = try store.requestCancel(id, store.clock.now_ms(store.clock.context, store.io));
            break :paused try host.begin(id, claim, &progress);
        };
        const result = operation.runtime().cancel(id);
        return operation.finish(engine.Status, result);
    }

    fn begin(host: ClaimedRuntime, id: []const u8, claim: Claim, progress: *Progress) Error!Operation {
        var operation: Operation = .{ .host = host, .id = id, .owner = claim.owner, .progress = progress };
        var current = host.run_store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return error.FlowExecutionNotFound,
            else => |reason| return reason,
        };
        defer current.deinit();
        const row = current.row();
        if (row.rewindAuditId != null) return error.Quarantined;
        if (row.controlPaused and row.cancelRequestedAtMs == null) return error.ControlPaused;
        const snapshot = row.snapshot;
        if (runs.terminal(snapshot.status)) return operation;
        if (owns(row.*, claim.owner)) return operation;

        const now = host.run_store.clock.now_ms(host.run_store.clock.context, host.run_store.io);
        var evidence = claim.evidence;
        if (evidence == null and row.claim == null) {
            if (snapshot.owner) |previous| if (claim.evidence_source) |source| {
                evidence = try source.probe(source.context, host.run_store.allocator, host.run_store.io, id, previous, .{
                    .claimant = claim.owner,
                    .heartbeat_at_ms = snapshot.heartbeatAtMs,
                    .now_ms = now,
                });
            };
        }
        switch (try host.run_store.claimAndOwn(id, snapshot, claim.owner, now, evidence)) {
            .activated => {},
            .not_found => return error.FlowExecutionNotFound,
            .quarantined => return error.Quarantined,
            .evidence_required => return error.EvidenceRequired,
            else => return error.Busy,
        }
        if (snapshot.status == .pending or snapshot.status == .suspended) operation.prior = snapshot;
        return operation;
    }
};

const Progress = struct {
    wrote: bool = false,
    cancellation_requested: bool = false,
    dispatch_revision: ?u64 = null,
    refusal: ?Error = null,
};

const Operation = struct {
    host: ClaimedRuntime,
    id: []const u8,
    progress: *Progress,
    owner: ?runs.OwnerId = null,
    prior: ?runs.RunSnapshot = null,
    admit: bool = false,
    launch: ?runs.Launch = null,

    fn runtime(operation: *Operation) engine.Runtime {
        const store = operation.host.run_store;
        return .{
            .allocator = store.allocator,
            .io = store.io,
            .store = .{ .context = operation, .vtable = &.{ .load = load, .commit = commit } },
            .actions = .{ .context = operation, .run = dispatch },
            .clock = .{ .context = store.clock.context, .now_ms = store.clock.now_ms },
            .digest = store.digest,
            .policy = operation.host.policy,
            .random = operation.host.random,
            .observer = operation.host.observer,
            .lease_ms = operation.host.lease_ms,
            .authority = operation.host.authority,
            .dispatch_policy = operation.host.dispatch_policy,
            .transient_retries = operation.host.transient_retries,
            .replay_diagnostics = operation.host.replay_diagnostics,
        };
    }

    fn finish(operation: *const Operation, comptime T: type, result: Error!T) Error!T {
        if (result) |_| {} else |err| if (err == error.CommitUncertain) return err;
        if (!operation.progress.wrote) {
            if (operation.prior) |previous| try operation.release(previous);
        }
        return result catch |err| return operation.progress.refusal orelse err;
    }

    fn release(operation: *const Operation, previous: runs.RunSnapshot) Error!void {
        const store = operation.host.run_store;
        const protection = store.io.swapCancelProtection(.blocked);
        defer _ = store.io.swapCancelProtection(protection);
        const owner = operation.owner orelse return error.FenceLost;
        var record = store.get(operation.id) catch |err| switch (err) {
            error.NotFoundRow => return error.FenceLost,
            else => |reason| return reason,
        };
        defer record.deinit();
        const row = record.row();
        if (row.rewindAuditId != null) return error.Quarantined;
        if (!owns(row.*, owner)) return error.FenceLost;
        // A second operation with the same owner may already have staged dispatch.
        // Releasing the host's temporary claim may only restore a quiet engine row.
        const state = try decode(store.allocator, row.stateJson);
        defer state.deinit();
        if (state.value.status == .running) return;
        if (state.value.status != storedStatus(previous.status)) return error.Busy;
        row.snapshot = previous;
        _ = save(store, operation.id, record.revision, row.*) catch |err| {
            return if (err == error.RevisionConflict) error.Busy else err;
        };
    }

    fn load(context: *const anyopaque, allocator: Allocator, io: std.Io, id: []const u8) storage.StoreError!?storage.Snapshot {
        const operation: *const Operation = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, operation.id, id)) return error.InvalidExecutionId;
        var store = operation.host.run_store;
        store.allocator = allocator;
        store.io = io;
        var record = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return null,
            else => |reason| return storeError(reason),
        };
        defer record.deinit();
        const row = record.row();
        if (operation.launch) |launch| {
            const existing = row.launch orelse return operation.refuse(error.ExecutionIdentityConflict);
            if (!launch.eql(existing)) return operation.refuse(error.ExecutionIdentityConflict);
        }
        operation.progress.cancellation_requested = row.cancelRequestedAtMs != null;
        if (row.stateJson.len > max_state_bytes) return error.StateTooLarge;
        const bytes = try allocator.dupe(u8, row.stateJson);
        return .{ .revision = record.revision, .bytes = bytes, .storage = bytes };
    }

    fn commit(context: *const anyopaque, allocator: Allocator, io: std.Io, id: []const u8, expected: ?u64, bytes: []const u8) storage.StoreError!u64 {
        const operation: *const Operation = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, operation.id, id)) return error.InvalidExecutionId;
        var store = operation.host.run_store;
        store.allocator = allocator;
        store.io = io;
        const state = try decode(allocator, bytes);
        defer state.deinit();
        const revision = expected orelse {
            if (!operation.admit or state.value.status != .pending) return error.InvalidExecutionId;
            return save(store, id, null, .{ .runId = id, .createdAtMs = try time(store), .stateJson = bytes, .launch = operation.launch });
        };
        const owner = operation.owner orelse return operation.refuse(error.FenceLost);
        var current = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return operation.refuse(error.FenceLost),
            else => |reason| return storeError(reason),
        };
        defer current.deinit();
        const row = current.row();
        if (row.rewindAuditId != null) return operation.refuse(error.Quarantined);
        if (!owns(row.*, owner)) return operation.refuse(error.FenceLost);
        if (row.cancelRequestedAtMs != null and state.value.status != .cancelled)
            return operation.refuse(error.CancellationRequested);
        if (current.revision != revision) return operation.refuse(error.Busy);
        row.stateJson = bytes;
        if (state.value.status != .running) {
            const status = runStatus(state.value.status);
            row.snapshot = .{ .status = status };
            row.waiting = state.value.waiting;
            if (runs.terminal(status)) {
                row.controlPaused = false;
                row.finishedAtMs = try time(store);
            }
        } else {
            row.waiting = null;
        }
        const persisted = save(store, id, revision, row.*) catch |err| {
            if (err != error.RevisionConflict) return err;
            return operation.revisionRefusal(store, id, owner);
        };
        operation.progress.wrote = true;
        operation.progress.dispatch_revision = if (state.value.status == .running) persisted else null;
        return persisted;
    }

    fn dispatch(context: ?*anyopaque, allocator: Allocator, io: std.Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        const owner = operation.owner orelse return operation.refuse(error.FenceLost);
        const revision = operation.progress.dispatch_revision orelse return operation.refuse(error.FenceLost);
        if (!std.mem.eql(u8, operation.id, request.execution_id)) return error.InvalidExecutionId;
        var store = operation.host.run_store;
        store.allocator = allocator;
        store.io = io;
        var current = store.get(request.execution_id) catch |err| switch (err) {
            error.NotFoundRow => return operation.refuse(error.FenceLost),
            else => |reason| return storeError(reason),
        };
        defer current.deinit();
        const row = current.row();
        if (row.rewindAuditId != null) return operation.refuse(error.Quarantined);
        if (!owns(row.*, owner)) return operation.refuse(error.FenceLost);
        if (row.cancelRequestedAtMs != null) return operation.refuse(error.CancellationRequested);
        if (current.revision != revision) return operation.refuse(error.Busy);
        try io.checkCancel();
        // Once invoked, external effects remain the handler's responsibility. The result still needs the owning CAS.
        const actions = operation.host.actions;
        var fenced = request;
        fenced.fence = .{ .owner = owner, .revision = revision };
        return actions.run(actions.context, allocator, io, fenced);
    }

    fn refuse(operation: *const Operation, err: Error) storage.StoreError {
        operation.progress.refusal = err;
        return error.RevisionConflict;
    }

    fn revisionRefusal(operation: *const Operation, store: runs.RunStore, id: []const u8, owner: runs.OwnerId) storage.StoreError {
        var current = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return operation.refuse(error.FenceLost),
            else => |reason| return storeError(reason),
        };
        defer current.deinit();
        if (current.row().rewindAuditId != null) return operation.refuse(error.Quarantined);
        return operation.refuse(if (owns(current.row().*, owner)) error.Busy else error.FenceLost);
    }
};

const EngineProjection = struct { status: engine.Status, waiting: ?runs.Waiting };

fn decode(allocator: Allocator, bytes: []const u8) storage.StoreError!std.json.Parsed(EngineProjection) {
    if (bytes.len > max_state_bytes) return error.StateTooLarge;
    const result = std.json.parseFromSlice(EngineProjection, allocator, bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.IntegrityMismatch,
    };
    errdefer result.deinit();
    if ((result.value.status == .suspended) != (result.value.waiting != null)) return error.IntegrityMismatch;
    return result;
}

fn time(store: runs.RunStore) storage.StoreError!i64 {
    const now = store.clock.now_ms(store.clock.context, store.io);
    if (now < 0) return error.StoreUnavailable;
    return now;
}

fn save(store: runs.RunStore, id: []const u8, prior: ?u64, row: runs.RunRow) storage.StoreError!u64 {
    const key = store.key(id) catch |err| return storeError(err);
    const bytes = try std.json.Stringify.valueAlloc(store.allocator, row, .{});
    defer store.allocator.free(bytes);
    return store.backend.commit(store.allocator, store.io, &key, prior, bytes);
}

fn owns(row: runs.RunRow, owner: runs.OwnerId) bool {
    const recorded = row.snapshot.owner orelse return false;
    return row.snapshot.status == .running and row.claim == null and recorded.eql(owner);
}

pub fn runStatus(status: engine.Status) runs.RunStatus {
    return switch (status) {
        inline else => |tag| @field(runs.RunStatus, @tagName(tag)),
    };
}

fn storedStatus(status: runs.RunStatus) engine.Status {
    return switch (status) {
        inline else => |tag| @field(engine.Status, @tagName(tag)),
    };
}

fn storeError(err: runs.RunStoreError) storage.StoreError {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.CommitUncertain => |reason| reason,
        error.DecodeFailed => error.IntegrityMismatch,
        error.InvalidRun => error.InvalidExecutionId,
        else => error.StoreUnavailable,
    };
}

test {
    _ = testing;
}
