//! A durable, checkpointed driver for compiled Smithers plans.
const std = @import("std");
const canonical = @import("canonical.zig");
const capability = @import("capability.zig");
const crypto = @import("crypto.zig");
const keys = @import("keys.zig");
const ownership = @import("ownership.zig");
const plan = @import("plan.zig");
const retry = @import("retry_policy.zig");
pub const action_retry = @import("engine_retry.zig");
pub const action_replay = @import("action_replay.zig");
const action_bounds = @import("action_bounds.zig");
const action_key = @import("action_key.zig");
const storage = @import("engine_store.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Ceiling = capability.CapabilitySet;
pub const proxy = @import("flow_proxy.zig");
pub const plan_dispatch = @import("engine_plan_dispatch.zig");

test {
    _ = action_retry;
}

pub const RuntimeError = storage.StoreError || plan.Error || plan_dispatch.SchedulerError || error{
    ActionDispatchFailed,
    UnresolvedAction,
    ImplementationVersionMismatch,
    CapabilityOutsideGrant,
    ExecutionIdentityConflict,
    FlowExecutionNotFound,
    InvalidClock,
    InvalidRunState,
    InvalidInterruptRetrySchedule,
    InvalidWaitingAnnotation,
    StaleWait,
} || action_retry.Error;

pub const Status = enum { pending, running, suspended, completed, failed, cancelled };
pub const AdmissionDiagnostic = struct {
    allocator: Allocator,
    conflict: ?Conflict = null,

    pub const Conflict = struct {
        field: enum { flow, payload, capabilities, plan },
        expected: []const u8,
        actual: []const u8,
        status: Status,
    };

    pub fn deinit(diagnostic: *AdmissionDiagnostic) void {
        if (diagnostic.conflict) |conflict| {
            diagnostic.allocator.free(conflict.actual);
            diagnostic.allocator.free(conflict.expected);
        }
        diagnostic.conflict = null;
    }
};

pub const WaitingAnnotation = struct {
    reason: []const u8,
    wakeAt: ?i64 = null,
    token: ?[]const u8 = null,
    request: ?[]const u8 = null,
};

pub const State = struct {
    version: u32 = 1,
    flowName: []const u8,
    planDigest: []const u8,
    payload: Json,
    payloadDigest: []const u8,
    status: Status = .pending,
    settled: []const Json = &.{},
    result: ?Json = null,
    failure: ?Json = null,
    defect: ?Json = null,
    lastAttemptTimeout: ?Json = null,
    attempt: u64 = 1,
    firstAttemptAt: ?i64 = null,
    leaseUntil: ?i64 = null,
    waiting: ?WaitingAnnotation = null,
    resumeValue: ?Json = null,
    hasResumeValue: bool = false,
    capabilityCeilings: ?[]const Ceiling.Group = null,
    retryOf: ?RetryOrigin = null,
    retryDigest: ?[]const u8 = null,
    environmentDigest: ?[]const u8 = null,
    actionInvocationKey: ?[]const u8 = null,
    actionResults: []const action_replay.Result = &.{},

    /// Checks inherited outputs before they feed a dispatch or another retry.
    pub fn verifyRetryPrefix(state: State, allocator: Allocator, digest: crypto.Digest, id: []const u8, compiled: plan.Plan) RuntimeError!void {
        const origin = state.retryOf orelse {
            if (state.retryDigest != null) return error.InvalidRunState;
            return;
        };
        const length = for (compiled.nodes, 0..) |node, index| {
            if (same(node.id, origin.step)) break index;
        } else return error.InvalidRunState;
        if (state.settled.len < length or same(origin.runId, id)) return error.InvalidRunState;
        const seed: RetrySeed = .{ .origin = origin, .settled = state.settled[0..length] };
        const fingerprint = try seed.fingerprint(allocator, digest);
        if (!same(state.retryDigest orelse return error.InvalidRunState, &fingerprint)) return error.InvalidRunState;
    }

    pub fn jsonStringify(state: State, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        inline for (@typeInfo(State).@"struct".field_names) |field| {
            const value = @field(state, field);
            if (comptime std.mem.eql(u8, field, "actionResults")) {
                if (value.len != 0) {
                    try writer.objectField(field);
                    try writer.write(value);
                }
            } else if (comptime std.mem.eql(u8, field, "capabilityCeilings") or
                std.mem.eql(u8, field, "retryOf") or std.mem.eql(u8, field, "retryDigest") or
                std.mem.eql(u8, field, "environmentDigest") or std.mem.eql(u8, field, "defect") or
                std.mem.eql(u8, field, "actionInvocationKey") or std.mem.eql(u8, field, "lastAttemptTimeout"))
            {
                if (value != null) {
                    try writer.objectField(field);
                    try writer.write(value.?);
                }
            } else {
                try writer.objectField(field);
                try writer.write(value);
            }
        }
        try writer.endObject();
    }
};

pub const RetryOrigin = struct { runId: []const u8, step: []const u8 };
pub const RetrySeed = struct {
    origin: RetryOrigin,
    settled: []const Json,

    pub fn fingerprint(seed: RetrySeed, allocator: Allocator, digest: crypto.Digest) RuntimeError![64]u8 {
        const bytes = try std.json.Stringify.valueAlloc(allocator, seed, .{});
        defer allocator.free(bytes);
        const decoded = std.json.parseFromSlice(Json, allocator, bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRunState,
        };
        defer decoded.deinit();
        return canonicalKey(allocator, digest, decoded.value);
    }
};

pub const Execution = struct {
    arena: *std.heap.ArenaAllocator,
    revision: u64,
    state: State,
    cancellation_requested: bool = false,

    pub fn deinit(execution: *Execution) void {
        const allocator = execution.arena.child_allocator;
        execution.arena.deinit();
        allocator.destroy(execution.arena);
        execution.* = undefined;
    }
};

pub const ActionOutcome = union(enum) { success: Json, failure: Json, defect: Json, park: WaitingAnnotation };

pub const ActionRequest = struct {
    execution_id: []const u8,
    step: *const plan.PlanNode,
    attempt: u64,
    lease_until_ms: i64,
    payload: Json,
    input: []const ?Json,
    resume_value: ?Json,
    authority: ?*const Ceiling = null,
    fence: ?DispatchFence = null,
    dispatch: ?plan_dispatch.Dispatch = null,
    invocation_key: ?keys.StoredKey = null,
    heartbeat: action_bounds.Heartbeat = .{},
};

pub const DispatchFence = struct { owner: ownership.OwnerId, revision: u64 };

pub const Actions = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, std.Io, ActionRequest) RuntimeError!ActionOutcome,
};

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) i64,

    fn now(clock: Clock, io: std.Io) RuntimeError!i64 {
        const ms = clock.now_ms(clock.context, io);
        if (ms < 0) return error.InvalidClock;
        return ms;
    }
};

pub const Observer = struct {
    context: ?*anyopaque,
    transition: *const fn (?*anyopaque, execution: []const u8, revision: u64, status: Status, step: usize) void,
};

pub const Runtime = struct {
    allocator: Allocator,
    io: std.Io,
    store: storage.Store,
    actions: Actions,
    clock: Clock,
    digest: crypto.Digest,
    random: std.Random,
    policy: retry.RetryPolicy,
    observer: Observer,
    lease_ms: i64 = 30_000,
    authority: ?*const Ceiling = null,
    dispatch_policy: ?plan_dispatch.Policy = null,
    transient_retries: ?action_retry.Defaults = null,
    replay_diagnostics: action_replay.Diagnostics = .{},

    /// Admit a pinned plan. Repeated admission with identical inputs returns the current status.
    pub fn admit(runtime: Runtime, id: []const u8, compiled: plan.Plan, payload: Json) RuntimeError!Status {
        return runtime.admitDiagnosed(id, compiled, payload, null);
    }

    pub fn admitDiagnosed(runtime: Runtime, id: []const u8, compiled: plan.Plan, payload: Json, diagnostic: ?*AdmissionDiagnostic) RuntimeError!Status {
        return runtime.admitSeeded(id, compiled, payload, null, diagnostic);
    }

    /// The host supplies a verified terminal execution prefix from the same plan.
    pub fn admitRetry(runtime: Runtime, id: []const u8, compiled: plan.Plan, payload: Json, seed: RetrySeed) RuntimeError!Status {
        return runtime.admitSeeded(id, compiled, payload, seed, null);
    }

    fn admitSeeded(runtime: Runtime, id: []const u8, compiled: plan.Plan, payload: Json, seed: ?RetrySeed, diagnostic: ?*AdmissionDiagnostic) RuntimeError!Status {
        if (diagnostic) |detail| detail.deinit();
        var checked = try plan.verify(compiled, runtime.allocator, runtime.digest);
        defer checked.deinit();
        const payload_digest = try canonicalKey(runtime.allocator, runtime.digest, payload);
        const plan_digest = checked.digest.text();
        const environment_digest: ?plan_dispatch.KeyText = if (try runtime.environmentKey(id)) |key| key.text() else null;
        var sealed = if (runtime.authority) |authority| try copyCeiling(runtime.allocator, authority.groups) else null;
        defer if (sealed) |*ceiling| ceiling.deinit();
        var state: State = .{
            .flowName = checked.flow,
            .planDigest = &plan_digest,
            .payload = payload,
            .payloadDigest = &payload_digest,
            .capabilityCeilings = if (sealed) |ceiling| ceiling.groups else null,
            .environmentDigest = if (environment_digest) |*text| text else null,
        };
        var retry_digest: [64]u8 = undefined;
        if (seed) |retry_seed| {
            const origin = retry_seed.origin;
            if (origin.runId.len == 0 or origin.runId.len > 4096 or same(origin.runId, id) or
                std.mem.indexOfScalar(u8, origin.runId, 0) != null or !std.unicode.utf8ValidateSlice(origin.runId) or
                retry_seed.settled.len >= checked.nodes.len or !same(origin.step, checked.nodes[retry_seed.settled.len].id))
                return error.InvalidRunState;
            retry_digest = try retry_seed.fingerprint(runtime.allocator, runtime.digest);
            state.retryOf = origin;
            state.retryDigest = &retry_digest;
            state.settled = retry_seed.settled;
        }
        _ = runtime.persist(id, null, state) catch |err| switch (err) {
            error.RevisionConflict => {
                var previous = try runtime.poll(id);
                defer previous.deinit();
                return runtime.sameAdmission(previous.state, state, diagnostic);
            },
            else => |other| return other,
        };
        return state.status;
    }

    fn sameAdmission(runtime: Runtime, saved: State, requested: State, diagnostic: ?*AdmissionDiagnostic) RuntimeError!Status {
        if (!same(saved.retryDigest orelse "", requested.retryDigest orelse "")) return error.ExecutionIdentityConflict;
        if (!same(saved.environmentDigest orelse "", requested.environmentDigest orelse "")) return error.ExecutionIdentityConflict;
        const relationship: AdmissionDiagnostic.Conflict = if (!same(saved.flowName, requested.flowName))
            .{ .field = .flow, .expected = saved.flowName, .actual = requested.flowName, .status = saved.status }
        else if (!same(saved.payloadDigest, requested.payloadDigest))
            .{ .field = .payload, .expected = saved.payloadDigest, .actual = requested.payloadDigest, .status = saved.status }
        else if (!try admissionWithin(runtime.allocator, saved.capabilityCeilings, requested.capabilityCeilings)) {
            const detail = diagnostic orelse return error.ExecutionIdentityConflict;
            const saved_digest = try runtime.hashCeiling(saved.capabilityCeilings);
            const requested_digest = try runtime.hashCeiling(requested.capabilityCeilings);
            try recordAdmission(detail, .{ .field = .capabilities, .expected = &saved_digest, .actual = &requested_digest, .status = saved.status });
            return error.ExecutionIdentityConflict;
        } else if (!same(saved.planDigest, requested.planDigest))
            .{ .field = .plan, .expected = saved.planDigest, .actual = requested.planDigest, .status = saved.status }
        else
            return saved.status;
        if (diagnostic) |detail| try recordAdmission(detail, relationship);
        return error.ExecutionIdentityConflict;
    }

    fn environmentKey(runtime: Runtime, id: []const u8) RuntimeError!?keys.StoredKey {
        const policy = runtime.dispatch_policy orelse return null;
        return try plan_dispatch.environmentKey(runtime.allocator, runtime.digest, policy.capture(id));
    }

    fn hashCeiling(runtime: Runtime, ceiling: ?[]const Ceiling.Group) RuntimeError![64]u8 {
        const bytes = try std.json.Stringify.valueAlloc(runtime.allocator, ceiling, .{});
        defer runtime.allocator.free(bytes);
        return runtime.digest.digest(bytes);
    }

    fn recordAdmission(diagnostic: *AdmissionDiagnostic, value: AdmissionDiagnostic.Conflict) Allocator.Error!void {
        const expected = try diagnostic.allocator.dupe(u8, value.expected);
        errdefer diagnostic.allocator.free(expected);
        const actual = try diagnostic.allocator.dupe(u8, value.actual);
        diagnostic.conflict = .{
            .field = value.field,
            .expected = expected,
            .actual = actual,
            .status = value.status,
        };
    }

    pub fn poll(runtime: Runtime, id: []const u8) RuntimeError!Execution {
        var snapshot = (try runtime.store.load(runtime.allocator, runtime.io, id)) orelse return error.FlowExecutionNotFound;
        defer snapshot.deinit(runtime.allocator);
        const arena = try runtime.allocator.create(std.heap.ArenaAllocator);
        arena.* = .init(runtime.allocator);
        errdefer {
            arena.deinit();
            runtime.allocator.destroy(arena);
        }
        const state = std.json.parseFromSliceLeaky(State, arena.allocator(), snapshot.bytes, .{
            .allocate = .alloc_always,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRunState,
        };
        if (state.version != 1 or state.attempt == 0) return error.InvalidRunState;
        if ((state.retryOf != null) != (state.retryDigest != null)) return error.InvalidRunState;
        if (state.retryDigest) |digest| _ = crypto.parseDigest(digest) catch return error.InvalidRunState;
        if (state.environmentDigest) |digest| _ = keys.StoredKey.parse(digest) catch return error.InvalidRunState;
        if (state.actionInvocationKey) |key| _ = keys.StoredKey.parse(key) catch return error.InvalidRunState;
        if (!action_replay.valid(state.actionResults, state.settled.len)) return error.InvalidRunState;
        if ((state.status == .running) != (state.leaseUntil != null)) return error.InvalidRunState;
        if ((state.status == .suspended) != (state.waiting != null)) return error.InvalidRunState;
        if (state.defect != null and (state.status != .failed or state.failure != null)) return error.InvalidRunState;
        return .{ .arena = arena, .revision = snapshot.revision, .state = state };
    }

    /// Drive at most one step. A suspended step is eligible when its timer is due or wake wins its CAS.
    pub fn advance(runtime: Runtime, id: []const u8, compiled: plan.Plan) RuntimeError!Status {
        var run = try runtime.poll(id);
        defer run.deinit();
        const state = &run.state;
        if (!same(state.planDigest, &compiled.digest.text()) or !same(state.flowName, compiled.flow)) {
            return error.ExecutionIdentityConflict;
        }
        if (terminal(state.status)) return state.status;
        const environment = try runtime.environmentKey(id);
        if (environment) |key| {
            if (!same(state.environmentDigest orelse return error.ExecutionIdentityConflict, &key.text()))
                return error.ExecutionIdentityConflict;
        } else if (state.environmentDigest != null) return error.ExecutionIdentityConflict;
        if (state.settled.len > compiled.nodes.len or runtime.lease_ms <= 0) return error.InvalidRunState;
        try state.verifyRetryPrefix(runtime.allocator, runtime.digest, id, compiled);
        const now = try runtime.clock.now(runtime.io);
        if (state.waiting) |waiting| {
            const due = waiting.wakeAt orelse return .suspended;
            if (now < due) return .suspended;
        }
        if (state.leaseUntil) |lease| {
            if (now < lease) return .running;
        }
        if (state.settled.len == compiled.nodes.len) {
            state.status = .completed;
            state.result = if (state.settled.len == 0) .null else state.settled[state.settled.len - 1];
            _ = try runtime.persist(id, run.revision, state.*);
            return .completed;
        }
        const node = &compiled.nodes[state.settled.len];
        if (state.status == .running and node.material.kind == .irreversible) {
            state.status = .suspended;
            state.leaseUntil = null;
            state.waiting = .{ .reason = "quarantine" };
            _ = try runtime.persist(id, run.revision, state.*);
            return .suspended;
        }
        var scoped = try runtime.dispatchCeiling(run.state.capabilityCeilings);
        defer if (scoped) |*ceiling| ceiling.deinit();
        return runtime.dispatch(id, compiled, &run, node, now, if (scoped) |*ceiling| ceiling else null, environment);
    }

    pub fn wake(runtime: Runtime, id: []const u8, token: []const u8, value: Json) RuntimeError!void {
        var run = try runtime.poll(id);
        defer run.deinit();
        const waiting = run.state.waiting orelse return error.StaleWait;
        const expected = waiting.token orelse return error.StaleWait;
        if (!same(token, expected)) return error.StaleWait;
        run.state.status = .pending;
        run.state.waiting = null;
        try validateJson(runtime.allocator, value);
        run.state.resumeValue = value;
        run.state.hasResumeValue = true;
        _ = try runtime.persist(id, run.revision, run.state);
    }

    pub fn cancel(runtime: Runtime, id: []const u8) RuntimeError!Status {
        var run = try runtime.poll(id);
        defer run.deinit();
        if (terminal(run.state.status)) return run.state.status;
        run.state.status = .cancelled;
        run.state.leaseUntil = null;
        run.state.waiting = null;
        _ = try runtime.persist(id, run.revision, run.state);
        return .cancelled;
    }

    fn dispatchCeiling(runtime: Runtime, saved: ?[]const Ceiling.Group) RuntimeError!?Ceiling {
        const stored = saved orelse {
            if (runtime.authority) |current| return try copyCeiling(runtime.allocator, current.groups);
            return null;
        };
        var ceiling = try copyCeiling(runtime.allocator, stored);
        const current = runtime.authority orelse return ceiling;
        defer ceiling.deinit();
        try validateCeilings(current.groups);
        if (stored.len + current.groups.len > 256) return error.CapabilityOutsideGrant;
        const narrowed = ceiling.attenuate(runtime.allocator, current.groups) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.CapabilityOutsideGrant,
        };
        return narrowed;
    }

    fn dispatch(
        runtime: Runtime,
        id: []const u8,
        compiled: plan.Plan,
        execution: *Execution,
        node: *const plan.PlanNode,
        now: i64,
        authority: ?*const Ceiling,
        environment: ?keys.StoredKey,
    ) RuntimeError!Status {
        if (authority) |ceiling| {
            for (node.material.capabilities) |declaration| {
                const required = capability.parsePattern(declaration) catch return error.CapabilityOutsideGrant;
                if (!ceiling.allowsPattern(required)) return error.CapabilityOutsideGrant;
            }
        }
        const arena = execution.arena.allocator();
        const state = &execution.state;
        const declaration = if (runtime.transient_retries) |defaults|
            try defaults.resolve(arena, runtime.io, node)
        else
            action_retry.Selection{ .choice = .{ .configured = runtime.policy } };
        const invocation_key = switch (try runtime.pinInvocation(arena, id, node, state, declaration)) {
            .key => |key| key,
            .refused => |refusal| {
                applyActionDefect(state, try refusal.document(arena));
                _ = try runtime.persist(id, execution.revision, state.*);
                return state.status;
            },
        };
        if (declaration.choice.refusal(state.attempt)) |refusal| {
            try recordRetryRefusal(arena, state, refusal);
            _ = try runtime.persist(id, execution.revision, state.*);
            return state.status;
        }
        const prior: PriorResults = .{ .compiled = compiled, .settled = state.settled };
        const input = try prior.resolve(arena, node.material.inputs, environment == null);
        const dispatch_identity: ?plan_dispatch.Dispatch = if (runtime.dispatch_policy) |policy|
            try plan_dispatch.prepare(arena, runtime.io, runtime.digest, policy, .{
                .execution_id = id,
                .compiled = &compiled,
                .step = node,
                .environment_digest = environment orelse return error.ExecutionIdentityConflict,
                .authority = authority,
            }, .{ .context = &prior, .find = PriorResults.find }, null)
        else
            null;
        const reusable = if (node.material.kind == .sealed and declaration.invocation != null and
            declaration.invocation.?.idempotency_key != null) invocation_key else null;
        if (reusable) |key| {
            if (action_replay.find(state.actionResults, key)) |index| {
                const codec = declaration.outcome_codec orelse return runtime.refuseReplay(arena, id, execution, declaration.invocation.?.name);
                const recorded = state.settled[index];
                codec.validate(codec.context, arena, runtime.io, recorded) catch |err| switch (err) {
                    error.Canceled, error.OutOfMemory => |cause| return cause,
                    else => return runtime.refuseReplay(arena, id, execution, declaration.invocation.?.name),
                };
                try runtime.recordOutcome(arena, state, .{ .success = recorded }, compiled.nodes.len, declaration.choice, null);
                _ = try runtime.persist(id, execution.revision, state.*);
                return state.status;
            }
        }
        const lease = std.math.add(i64, now, runtime.lease_ms) catch return error.InvalidClock;
        state.firstAttemptAt = state.firstAttemptAt orelse now;
        state.status = .running;
        state.waiting = null;
        state.leaseUntil = lease;
        const revision = try runtime.persist(id, execution.revision, state.*);
        const request: ActionRequest = .{
            .execution_id = id,
            .step = node,
            .attempt = state.attempt,
            .lease_until_ms = lease,
            .payload = state.payload,
            .input = input,
            .resume_value = if (state.hasResumeValue) state.resumeValue orelse .null else null,
            .authority = authority,
            .dispatch = dispatch_identity,
            .invocation_key = invocation_key,
        };
        const bounded = try action_bounds.run(runtime.io, declaration.bounds, runAction, .{ runtime.actions, arena, runtime.io, request });
        switch (bounded) {
            .complete => |outcome| try runtime.recordOutcome(arena, state, try outcome, compiled.nodes.len, declaration.choice, reusable),
            .expired => |expiry| try runtime.recordTimeout(arena, state, node, declaration, expiry),
        }
        _ = try runtime.persist(id, revision, state.*);
        return state.status;
    }

    fn runAction(actions: Actions, arena: Allocator, io: std.Io, incoming: ActionRequest, heartbeat: action_bounds.Heartbeat) RuntimeError!ActionOutcome {
        var request = incoming;
        request.heartbeat = heartbeat;
        return actions.run(actions.context, arena, io, request);
    }

    const InvocationAdmission = union(enum) {
        key: ?keys.StoredKey,
        refused: action_key.UncanonicalIdempotencyKey,
    };

    fn pinInvocation(runtime: Runtime, arena: Allocator, id: []const u8, node: *const plan.PlanNode, state: *State, selection: action_retry.Selection) RuntimeError!InvocationAdmission {
        const action = selection.invocation orelse {
            if (state.actionInvocationKey != null) return error.ExecutionIdentityConflict;
            return .{ .key = null };
        };
        var issue: ?keys.KeyDerivationFailure = null;
        const scope = action.ordinalScopeDiagnosed(arena, runtime.digest, node.id, &issue) catch |err| return actionIdentityRefusal(action.name, err, issue);
        defer arena.free(scope);
        // A static-plan node owns its structural scope and dispatches once
        // within it. Retries and durable wake-ups occupy that same position.
        const key = action.invocationKey(arena, runtime.digest, id, scope, 1, .v4) catch |err| return actionIdentityRefusal(action.name, err, null);
        const text = key.text();
        if (state.actionInvocationKey) |saved| {
            if (!same(saved, &text)) return error.ExecutionIdentityConflict;
        } else {
            state.actionInvocationKey = try arena.dupe(u8, &text);
        }
        return .{ .key = key };
    }

    fn actionIdentityRefusal(name: []const u8, err: action_key.Error, issue: ?keys.KeyDerivationFailure) RuntimeError!InvocationAdmission {
        if (action_key.UncanonicalIdempotencyKey.fromDerivation(name, err, issue)) |failure| return .{ .refused = failure };
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.KeyUncomputable,
        };
    }

    fn refuseReplay(runtime: Runtime, arena: Allocator, id: []const u8, execution: *Execution, action: []const u8) RuntimeError!Status {
        const failure = runtime.replay_diagnostics.failure(action);
        const state = &execution.state;
        applyActionDefect(state, try failure.wire(arena));
        _ = try runtime.persist(id, execution.revision, state.*);
        return state.status;
    }

    fn recordOutcome(runtime: Runtime, arena: Allocator, state: *State, outcome: ActionOutcome, count: usize, retries: action_retry.Choice, reusable: ?keys.StoredKey) RuntimeError!void {
        clearAttemptWait(state);
        switch (outcome) {
            .success => |value| {
                try validateJson(runtime.allocator, value);
                const settled = try arena.alloc(Json, state.settled.len + 1);
                @memcpy(settled[0..state.settled.len], state.settled);
                settled[settled.len - 1] = value;
                if (reusable) |key| state.actionResults = try action_replay.append(arena, state.actionResults, key, state.settled.len);
                state.settled = settled;
                state.attempt = 1;
                state.firstAttemptAt = null;
                state.actionInvocationKey = null;
                state.lastAttemptTimeout = null;
                state.status = if (settled.len == count) .completed else .pending;
                if (state.status == .completed) state.result = value;
            },
            .failure => |failure| {
                try validateJson(runtime.allocator, failure);
                state.lastAttemptTimeout = null;
                if (!try runtime.reschedule(arena, state, retries, failure)) {
                    state.status = .failed;
                    state.failure = failure;
                }
            },
            .defect => |defect| {
                try validateJson(runtime.allocator, defect);
                applyActionDefect(state, defect);
            },
            .park => |wait| {
                if (wait.reason.len == 0 or (wait.wakeAt orelse 0) < 0) return error.InvalidWaitingAnnotation;
                state.status = .suspended;
                state.waiting = wait;
            },
        }
    }

    fn recordTimeout(runtime: Runtime, arena: Allocator, state: *State, node: *const plan.PlanNode, declaration: action_retry.Selection, expiry: @FieldType(action_bounds.Result(RuntimeError!ActionOutcome), "expired")) RuntimeError!void {
        const ms = switch (expiry.bound) {
            .attempt => declaration.bounds.attempt_ms,
            .heartbeat => declaration.bounds.heartbeat_ms,
        } orelse return error.InvalidRunState;
        const timeout: action_bounds.AttemptTimedOut = .{
            .action_name = declaration.name orelse node.id,
            .attempt = std.math.cast(u53, state.attempt) orelse return error.InvalidRunState,
            .bound = expiry.bound,
            .timeout_ms = std.math.cast(u53, ms) orelse return error.InvalidRunState,
        };
        const defect = try timeout.wire(arena);
        const cleanup: ?TimeoutCleanup = if (expiry.body) |outcome| switch (outcome) {
            .failure => |failure| .{ .failure = failure },
            .defect => |reason| .{ .defect = reason },
            else => null,
        } else |err| if (err == error.Canceled) null else .{ .defect = .{ .string = @errorName(err) } };
        if (cleanup) |reason| {
            try validateJson(runtime.allocator, switch (reason) {
                .failure => |value| value,
                .defect => |value| value,
            });
            applyActionDefect(state, try timeoutCause(arena, defect, reason));
            return;
        }
        clearAttemptWait(state);
        if (!try runtime.reschedule(arena, state, declaration.choice, defect)) {
            applyActionDefect(state, defect);
        } else if (state.status == .suspended) {
            state.lastAttemptTimeout = defect;
        }
    }

    fn reschedule(runtime: Runtime, arena: Allocator, state: *State, retries: action_retry.Choice, failure: Json) RuntimeError!bool {
        const now = try runtime.clock.now(runtime.io);
        const elapsed = now -| (state.firstAttemptAt orelse now);
        const decision = try retries.decide(state.attempt, failure, @floatFromInt(@max(elapsed, 0)), runtime.random);
        if (decision == .give_up) return false;
        const next = std.math.add(u64, state.attempt, 1) catch return error.InvalidRunState;
        if (retries.refusal(next)) |refusal| {
            try recordRetryRefusal(arena, state, refusal);
            return true;
        }
        const delay = decision.retry_after;
        if (delay >= @as(f64, @floatFromInt(std.math.maxInt(i64)))) return error.InvalidClock;
        const wake_at = std.math.add(i64, now, @intFromFloat(@ceil(delay))) catch return error.InvalidClock;
        state.status = .suspended;
        state.waiting = .{ .reason = "retry", .wakeAt = wake_at };
        state.attempt = next;
        return true;
    }

    fn persist(runtime: Runtime, id: []const u8, expected: ?u64, state: State) RuntimeError!u64 {
        const bytes = std.json.Stringify.valueAlloc(runtime.allocator, state, .{}) catch return error.OutOfMemory;
        defer runtime.allocator.free(bytes);
        const revision = try runtime.store.commit(runtime.allocator, runtime.io, id, expected, bytes);
        runtime.observer.transition(runtime.observer.context, id, revision, state.status, state.settled.len);
        return revision;
    }
};

const TimeoutCleanup = union(enum) { failure: Json, defect: Json };

fn timeoutCause(arena: Allocator, timeout: Json, cleanup: TimeoutCleanup) Allocator.Error!Json {
    const wire = @import("plan/wire.zig");
    const reasons = try wire.array(arena, 2);
    reasons.array.items[0] = try wire.object(arena, &.{
        .{ .name = "_tag", .value = wire.str("Die") },
        .{ .name = "defect", .value = timeout },
    });
    reasons.array.items[1] = switch (cleanup) {
        .failure => |value| try wire.object(arena, &.{
            .{ .name = "_tag", .value = wire.str("Fail") },
            .{ .name = "error", .value = value },
        }),
        .defect => |value| try wire.object(arena, &.{
            .{ .name = "_tag", .value = wire.str("Die") },
            .{ .name = "defect", .value = value },
        }),
    };
    return wire.object(arena, &.{.{ .name = "reasons", .value = reasons }});
}

fn recordRetryRefusal(arena: Allocator, state: *State, refusal: action_retry.IrreversibleRetryRequiresIdempotencyKey) RuntimeError!void {
    applyActionDefect(state, try refusal.wire(arena));
}

fn applyActionDefect(state: *State, defect: Json) void {
    state.defect = defect;
    state.lastAttemptTimeout = null;
    state.status = .failed;
    clearAttemptWait(state);
}

fn clearAttemptWait(state: *State) void {
    state.leaseUntil = null;
    state.waiting = null;
    state.resumeValue = null;
    state.hasResumeValue = false;
}

fn validateCeilings(groups: []const Ceiling.Group) RuntimeError!void {
    if (groups.len > 256) return error.CapabilityOutsideGrant;
    var remaining: usize = 16_384;
    for (groups) |group| {
        if (group.len > 256 or group.len > remaining) return error.CapabilityOutsideGrant;
        remaining -= group.len;
    }
}

fn copyCeiling(allocator: Allocator, groups: []const Ceiling.Group) RuntimeError!Ceiling {
    try validateCeilings(groups);
    return Ceiling.fromGroups(allocator, groups) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.CapabilityOutsideGrant,
    };
}

/// Legacy unscoped runs were admitted without an explicit restriction.
pub fn admissionWithin(allocator: Allocator, saved: ?[]const Ceiling.Group, requested: ?[]const Ceiling.Group) RuntimeError!bool {
    const requested_groups = requested orelse return true;
    if (requested_groups.len == 0) return true;
    var outer = try copyCeiling(allocator, requested_groups);
    defer outer.deinit();
    var inner = try copyCeiling(allocator, saved orelse &.{});
    defer inner.deinit();
    return inner.within(&outer);
}

fn canonicalKey(allocator: Allocator, digest: crypto.Digest, payload: Json) RuntimeError![64]u8 {
    const bytes = canonical.serialize(allocator, payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRunState,
    };
    defer allocator.free(bytes);
    return digest.digest(bytes);
}

fn validateJson(allocator: Allocator, value: Json) RuntimeError!void {
    const bytes = canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRunState,
    };
    allocator.free(bytes);
}

const PriorResults = struct {
    compiled: plan.Plan,
    settled: []const Json,

    fn resolve(prior: PriorResults, arena: Allocator, inputs: []const plan.InputRef, legacy: bool) RuntimeError![]const ?Json {
        const values = try arena.alloc(?Json, inputs.len);
        for (values, inputs) |*out, input| out.* = switch (input) {
            .literal => |value| value,
            .pending => |name| blk: {
                const value = prior.get(name) orelse return error.InvalidRunState;
                break :blk if (legacy) value else null;
            },
            .ref => |ref| plan.project(prior.get(ref.from) orelse return error.InvalidRunState, ref.path),
        };
        return values;
    }

    fn get(prior: PriorResults, id: []const u8) ?Json {
        for (prior.compiled.nodes[0..prior.settled.len], prior.settled) |node, value| {
            if (same(node.id, id)) return value;
        }
        return null;
    }

    fn find(context: ?*const anyopaque, id: []const u8) plan.dispatch_identity.Results.Lookup {
        const prior: *const PriorResults = @ptrCast(@alignCast(context orelse return .absent));
        return if (prior.get(id)) |value| .{ .settled = value } else .absent;
    }
};

fn terminal(status: Status) bool {
    return switch (status) {
        .pending, .running, .suspended => false,
        .completed, .failed, .cancelled => true,
    };
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

test "a reopened driver retries, waits, fences stale wakes and replays a settled result" {
    const Harness = struct {
        now: i64 = 160,
        calls: usize = 0,

        fn clock(context: ?*anyopaque, _: std.Io) i64 {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            return harness.now;
        }

        fn events(_: ?*anyopaque, _: []const u8, _: u64, _: Status, _: usize) void {}

        fn dispatch(context: ?*anyopaque, _: Allocator, _: std.Io, action: ActionRequest) RuntimeError!ActionOutcome {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            harness.calls += 1;
            if (same(action.step.id, "first")) {
                if (action.attempt == 1) return .{ .failure = .{ .string = "transient" } };
                return .{ .success = .{ .integer = 7 } };
            }
            if (action.input.len != 1 or action.input[0].?.integer != 7) return error.ActionDispatchFailed;
            if (action.resume_value == null) return .{ .park = .{ .reason = "approval", .token = "approve" } };
            if (action.resume_value.? != .null) return error.ActionDispatchFailed;
            return .{ .success = .{ .integer = 33 } };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var prng = std.Random.DefaultPrng.init(0);
    var harness: Harness = .{};
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "p1",
        .flow = "process",
        .nodes = &.{
            .{ .id = "first", .material = .{ .body = .null } },
            .{ .id = "second", .material = .{ .body = .null, .inputs = &.{.{ .ref = .{ .from = "first" } }} } },
        },
    });
    defer compiled.deinit();
    var runtime: Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = .{ .context = &harness, .run = Harness.dispatch },
        .clock = .{ .context = &harness, .now_ms = Harness.clock },
        .digest = .standard,
        .random = prng.random(),
        .policy = .{ .initial_ms = 10, .factor = 1, .max_ms = 10, .max_attempts = 2 },
        .observer = .{ .context = null, .transition = Harness.events },
    };
    try std.testing.expectEqual(.pending, try runtime.admit("run", compiled, .null));
    try std.testing.expectEqual(.suspended, try runtime.advance("run", compiled));
    try std.testing.expectEqual(.suspended, try runtime.advance("run", compiled));
    try std.testing.expectEqual(@as(usize, 1), harness.calls);
    const reopened: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    runtime.store = reopened.service();
    harness.now += 10;
    try std.testing.expectEqual(.pending, try runtime.advance("run", compiled));
    try std.testing.expectEqual(.suspended, try runtime.advance("run", compiled));
    try std.testing.expectError(error.StaleWait, runtime.wake("run", "other", .null));
    try runtime.wake("run", "approve", .null);
    try std.testing.expectError(error.StaleWait, runtime.wake("run", "approve", .null));
    try std.testing.expectEqual(.completed, try runtime.advance("run", compiled));
    try std.testing.expectEqual(.completed, try runtime.advance("run", compiled));
    try std.testing.expectEqual(.completed, try runtime.admit("run", compiled, .null));
    try std.testing.expectError(error.ExecutionIdentityConflict, runtime.admit("run", compiled, .{ .bool = true }));
    try std.testing.expectEqual(@as(usize, 4), harness.calls);
    var finished = try runtime.poll("run");
    defer finished.deinit();
    try std.testing.expectEqual(@as(i64, 33), finished.state.result.?.integer);
}

test "durable admission seals authority into a run and dispatch intersects any current ceiling" {
    const Fixture = struct {
        calls: usize = 0,

        fn action(context: ?*anyopaque, _: Allocator, _: std.Io, request: ActionRequest) RuntimeError!ActionOutcome {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const authority = request.authority orelse return error.CapabilityOutsideGrant;
            if (!authority.allows(.{ .action = .@"fs:read", .resource = "fixture/allowed" }) or
                authority.allows(.{ .action = .@"fs:read", .resource = "fixture/foreign" })) return error.CapabilityOutsideGrant;
            self.calls += 1;
            return .{ .success = .{ .integer = 1 } };
        }

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 100;
        }

        fn changed(_: ?*anyopaque, _: []const u8, _: u64, _: Status, _: usize) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    const files: storage.FileStore = .{ .directory = scratch.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var random = std.Random.DefaultPrng.init(1);
    var allowed = try Ceiling.fromPatterns(allocator, &.{try capability.parsePattern("fs:read:fixture/allowed")});
    defer allowed.deinit();
    var denied = try Ceiling.fromPatterns(allocator, &.{});
    defer denied.deinit();
    var runtime: Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = files.service(),
        .digest = .standard,
        .actions = .{ .context = &fixture, .run = Fixture.action },
        .clock = .{ .context = null, .now_ms = Fixture.now },
        .observer = .{ .context = null, .transition = Fixture.changed },
        .random = random.random(),
        .policy = retry.default_policy,
        .authority = &allowed,
    };
    var permitted = try plan.compile(allocator, .standard, .{
        .plan_id = "permitted",
        .flow = "permitted",
        .nodes = &.{.{ .id = "step", .material = .{ .body = .null, .capabilities = &.{"fs:read:fixture/allowed"} } }},
    });
    defer permitted.deinit();
    var refused = try plan.compile(allocator, .standard, .{
        .plan_id = "refused",
        .flow = "refused",
        .nodes = &.{.{ .id = "step", .material = .{ .body = .null, .capabilities = &.{"fs:read:fixture/**"} } }},
    });
    defer refused.deinit();

    try std.testing.expectEqual(.pending, try runtime.admit("first", permitted, .null));
    try std.testing.expectEqual(.pending, try runtime.admit("second", refused, .null));
    runtime.authority = &denied;
    try std.testing.expectError(error.ExecutionIdentityConflict, runtime.admit("first", permitted, .null));
    try std.testing.expectError(error.CapabilityOutsideGrant, runtime.advance("first", permitted));
    runtime.authority = null;
    try std.testing.expectError(error.CapabilityOutsideGrant, runtime.advance("second", refused));
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    var snapshot = try runtime.poll("second");
    defer snapshot.deinit();
    try std.testing.expectEqual(.pending, snapshot.state.status);
    try std.testing.expectEqual(@as(u64, 1), snapshot.revision);
    try std.testing.expectEqual(.completed, try runtime.advance("first", permitted));
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
}

test "a measured native dispatch pins the environment and keys from observed inputs" {
    const Harness = struct {
        key: ?keys.StoredKey = null,
        reads: []const plan.dispatch_identity.Hermetic.Read = &.{.{ .path = "source.txt", .digest = "abc" }},
        calls: usize = 0,
        measurements: usize = 0,

        fn measure(context: ?*anyopaque, _: Allocator, _: std.Io, request: plan_dispatch.BoundaryRequest) plan_dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.measurements += 1;
            if (same(request.step.id, "collect")) return &.{};
            if (!same(request.compiled.flow, "measured") or !same(request.step.id, "use"))
                return error.InvalidBoundary;
            return self.reads;
        }

        fn run(context: ?*anyopaque, _: Allocator, _: std.Io, request: ActionRequest) RuntimeError!ActionOutcome {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const dispatch_identity = request.dispatch orelse return error.ActionDispatchFailed;
            self.calls += 1;
            if (same(request.step.id, "collect")) return .{ .success = .{ .integer = 7 } };
            if (request.input.len != 2 or request.input[0].?.integer != 7 or request.input[1] != null)
                return error.ActionDispatchFailed;
            if (dispatch_identity.boundary.write_set.len != 1 or
                !same(dispatch_identity.boundary.write_set[0].path, "output.txt") or
                dispatch_identity.boundary.read_set.len != 1 or
                !same(dispatch_identity.boundary.read_set[0].digest, self.reads[0].digest))
                return error.ActionDispatchFailed;
            self.key = dispatch_identity.key;
            return .{ .success = .{ .integer = 8 } };
        }

        fn clock(_: ?*anyopaque, _: std.Io) i64 {
            return 100;
        }

        fn transition(_: ?*anyopaque, _: []const u8, _: u64, _: Status, _: usize) void {}
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    var prng = std.Random.DefaultPrng.init(0);
    var harness: Harness = .{};
    var drafts: [2]plan.NodeDraft = .{
        .{ .id = "collect", .material = .{ .body = .{ .integer = 1 } } },
        .{
            .id = "use",
            .material = .{ .body = .null, .inputs = &.{ .{ .ref = .{ .from = "collect" } }, .{ .pending = "collect" } } },
            .effects = .{ .reads = &.{.{ .path = "source.txt" }}, .writes = &.{.{ .path = "output.txt" }} },
        },
    };
    var first = try plan.compile(allocator, .standard, .{ .plan_id = "original", .flow = "measured", .nodes = &drafts });
    defer first.deinit();
    drafts[0].material.body = .{ .integer = 2 };
    var second = try plan.compile(allocator, .standard, .{ .plan_id = "revised", .flow = "measured", .nodes = &drafts });
    defer second.deinit();
    try std.testing.expect(!same(&first.nodes[1].key.hash, &second.nodes[1].key.hash));
    const policy: plan_dispatch.Policy = .{
        .measure = .{ .context = &harness, .measure = Harness.measure },
        .environment = .{ .declared = true, .layers = &.{"fixture/v1"} },
    };
    var runtime: Runtime = .{
        .allocator = allocator,
        .io = io,
        .store = store.service(),
        .actions = .{ .context = &harness, .run = Harness.run },
        .clock = .{ .context = null, .now_ms = Harness.clock },
        .digest = .standard,
        .random = prng.random(),
        .policy = retry.default_policy,
        .observer = .{ .context = null, .transition = Harness.transition },
        .dispatch_policy = policy,
    };
    try std.testing.expectEqual(.pending, try runtime.admit("first", first, .null));
    try std.testing.expectEqual(.pending, try runtime.advance("first", first));
    var reopened: Runtime = runtime;
    reopened.dispatch_policy = null;
    try std.testing.expectError(error.ExecutionIdentityConflict, reopened.advance("first", first));
    reopened.dispatch_policy = policy;
    reopened.dispatch_policy.?.environment.layers = &.{"fixture/v2"};
    try std.testing.expectError(error.ExecutionIdentityConflict, reopened.advance("first", first));
    try std.testing.expectEqual(@as(usize, 1), harness.measurements);
    try std.testing.expectEqual(.completed, try runtime.advance("first", first));
    const key = harness.key orelse return error.ActionDispatchFailed;

    try std.testing.expectEqual(.pending, try runtime.admit("second", second, .null));
    try std.testing.expectEqual(.pending, try runtime.advance("second", second));
    try std.testing.expectEqual(.completed, try runtime.advance("second", second));
    try std.testing.expectEqual(key, harness.key.?);

    try std.testing.expectEqual(.pending, try runtime.admit("third", second, .null));
    try std.testing.expectEqual(.pending, try runtime.advance("third", second));
    harness.reads = &.{.{ .path = "../source.txt", .digest = "abc" }};
    try std.testing.expectError(error.InvalidBoundary, runtime.advance("third", second));
    var saved = try runtime.poll("third");
    defer saved.deinit();
    try std.testing.expectEqual(.pending, saved.state.status);
    try std.testing.expectEqual(@as(usize, 5), harness.calls);
    harness.reads = &.{.{ .path = "source.txt", .digest = "new-content" }};
    try std.testing.expectEqual(.completed, try runtime.advance("third", second));
    try std.testing.expect(!same(&key.hash, &harness.key.?.hash));
}

test "admission diagnostic stays empty when its second copy fails" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1 });
    var diagnostic: AdmissionDiagnostic = .{ .allocator = failing.allocator() };
    defer diagnostic.deinit();
    try std.testing.expectError(error.OutOfMemory, Runtime.recordAdmission(&diagnostic, .{
        .field = .payload,
        .expected = "saved",
        .actual = "requested",
        .status = .pending,
    }));
    try std.testing.expect(diagnostic.conflict == null);
}

test "an interrupted dispatch holds its lease then replays sealed work and quarantines irreversible work" {
    const Harness = struct {
        now: i64 = 100,
        calls: usize = 0,

        fn clock(context: ?*anyopaque, _: std.Io) i64 {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            return harness.now;
        }

        fn events(_: ?*anyopaque, _: []const u8, _: u64, _: Status, _: usize) void {}

        fn dispatch(context: ?*anyopaque, _: Allocator, _: std.Io, action: ActionRequest) RuntimeError!ActionOutcome {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            harness.calls += 1;
            if (action.attempt != 1) return error.InvalidRunState;
            if (harness.calls == 1) return error.ActionDispatchFailed;
            return .{ .success = .null };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    for ([_]bool{ false, true }) |irreversible| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const store: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
        var prng = std.Random.DefaultPrng.init(0);
        var harness: Harness = .{};
        var compiled = try plan.compile(allocator, .standard, .{
            .plan_id = "p1",
            .flow = "process",
            .nodes = &.{.{ .id = "only", .material = .{ .body = .null, .kind = if (irreversible) .irreversible else .sealed } }},
        });
        defer compiled.deinit();
        const runtime: Runtime = .{
            .allocator = allocator,
            .io = io,
            .store = store.service(),
            .actions = .{ .context = &harness, .run = Harness.dispatch },
            .clock = .{ .context = &harness, .now_ms = Harness.clock },
            .digest = .standard,
            .random = prng.random(),
            .policy = .{ .initial_ms = 10, .factor = 1, .max_ms = 10, .max_attempts = 2 },
            .observer = .{ .context = null, .transition = Harness.events },
            .lease_ms = 50,
        };
        _ = try runtime.admit("run", compiled, .null);
        try std.testing.expectError(error.ActionDispatchFailed, runtime.advance("run", compiled));
        harness.now = 149;
        try std.testing.expectEqual(.running, try runtime.advance("run", compiled));
        try std.testing.expectEqual(@as(usize, 1), harness.calls);
        harness.now = 150;
        const expected: Status = if (irreversible) .suspended else .completed;
        try std.testing.expectEqual(expected, try runtime.advance("run", compiled));
        try std.testing.expectEqual(expected, try runtime.advance("run", compiled));
        try std.testing.expectEqual(@as(usize, if (irreversible) 1 else 2), harness.calls);
        var run = try runtime.poll("run");
        defer run.deinit();
        try std.testing.expect(run.state.leaseUntil == null);
        if (irreversible) {
            try std.testing.expectEqualStrings("quarantine", run.state.waiting.?.reason);
            try std.testing.expectError(error.StaleWait, runtime.wake("run", "any", .null));
        }
    }
}
