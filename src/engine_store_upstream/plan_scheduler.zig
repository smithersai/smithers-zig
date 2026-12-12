//! Parallel scheduling of a verified plan through injected dispatch and journal ports.
const std = @import("std");
const action_context = @import("../action_context.zig");
const canonical = @import("../canonical.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const json_clone = @import("../json_clone.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const plan_model = @import("../plan/model.zig");
const run_model = @import("../run_store_upstream/model.zig");
const deviations = @import("plan_deviations.zig");
const merges = @import("plan_merge_graph.zig");
const reconciliation = @import("reconciliation.zig");
const selection = @import("plan_selection.zig");
const runtime = @import("runtime_graph.zig");
const writer_fences = @import("writer_fences.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = plan.Error || plan.scheduling.Error || runtime.Error || dispatch.SchedulerError ||
    merges.Error || reconciliation.Error || deviations.Error || selection.Error || Io.ConcurrentError || error{
    CapabilityOutsideGrant,
    DispatchFailed,
    AttemptAdmissionRejected,
    AttemptSuspended,
    CacheCorruptionDetected,
    IrreversibleRetryRequiresIdempotencyKey,
    ReplayRequired,
    ScheduleRecordFailed,
    InvalidSettlement,
    SchedulerInvariant,
    PlanEvolutionFailed,
    PlanChanged,
};

pub const ResolvedInput = struct {
    from: []const u8,
    path: []const []const u8,
    value: ?Json,
};

pub const Invocation = struct {
    run: RunIdentity,
    node: *const plan.PlanNode,
    attempt: u32,
    dispatch: dispatch.Dispatch,
    inputs: []const ResolvedInput,
    authority: ?*const capability.CapabilitySet,
    action_context: action_context.Attempt = .{},

    /// The executor supplies the digest from the admitted attempt row.
    pub fn withAttemptFence(original: Invocation, step_key_digest: [64]u8, redispatch: bool) Invocation {
        var invocation = original;
        invocation.action_context = .{
            .fence = .{
                .run_id = original.run.run_id,
                .step_key_digest = step_key_digest,
                .attempt = original.attempt,
                .owner = original.run.owner,
            },
            .redispatch = redispatch,
        };
        return invocation;
    }
};

pub const Outcome = union(enum) {
    built: ?Json,
    clean: ?Json,
    failed,
    conflicted,

    fn tag(outcome: Outcome) runtime.Outcome {
        return switch (outcome) {
            .built => .built,
            .clean => .clean,
            .failed, .conflicted => .failed,
        };
    }
};

pub const Executor = struct {
    context: ?*anyopaque,
    /// Owns durable attempt replay and validates the physical execution or
    /// cache read before returning. A normal action failure is a failed outcome.
    run: *const fn (?*anyopaque, Allocator, Io, Invocation) Error!Outcome,
};

pub const Settlement = struct {
    node_id: []const u8,
    plan_key: keys.StoredKey,
    dispatch_key: ?keys.StoredKey,
    outcome: runtime.Outcome,
    attempts: u32,
    rebases: u32 = 0,
    action: ?[]const u8 = null,
};

pub const Event = union(enum) {
    admission: struct { ready: usize, admitted: usize, agents: usize },
    scheduled: struct {
        node_id: []const u8,
        kind: plan.NodeKind,
        plan_key: keys.StoredKey,
        dispatch_key: keys.StoredKey,
        attempt: u32,
        priority: i64,
        waited: usize,
        action: ?[]const u8,
    },
    settled: Settlement,
    reconciled: struct { decision: Decision, ordinal: usize },
    selection_observed: selection.Observation,
    selection_deferred: struct { node_id: []const u8, debt: selection.Deferral },
};

pub const Decision = struct {
    node_id: []const u8,
    trigger: enum { deviation, @"materialization-conflict" },
    verdict: reconciliation.Verdict,
};

pub const Recorder = struct {
    context: ?*anyopaque,
    /// Called only by the coordinator. Durable implementations fence writes to
    /// the exact run and make repeated addressable records idempotent.
    record: *const fn (?*anyopaque, Allocator, Io, RunIdentity, Event) Error!void,
};

pub const RunIdentity = struct {
    run_id: []const u8,
    flow: []const u8,
    source_id: []const u8,
    owner: run_model.OwnerId,
    plan_id: []const u8,
    plan_key: keys.StoredKey,
    base_key: ?keys.StoredKey = null,
    environment: keys.StoredKey,
};

/// Durable plan growth is supplied by the host that owns the plan and the
/// frozen source world. Read and append ports return only committed data.
pub const Evolution = struct {
    context: ?*anyopaque,
    list: *const fn (?*anyopaque, Allocator, Io, RunIdentity) Error![]const merges.Decision,
    open: *const fn (?*anyopaque, Allocator, Io, RunIdentity, plan.Plan, ?*const capability.CapabilitySet) Error!void,
    intend: *const fn (?*anyopaque, Allocator, Io, RunIdentity, merges.Intent) Error!merges.Intent,
    commit: *const fn (?*anyopaque, Allocator, Io, RunIdentity, plan.Plan, merges.Intent, merges.Prepared, ?*const capability.CapabilitySet) Error!void,
};

pub const Services = struct {
    digest: crypto.Digest,
    boundary: dispatch.Policy,
    executor: Executor,
    recorder: Recorder,
    evolution: ?Evolution = null,
    reconciler: reconciliation.Service = .deterministic,
    deviations: ?deviations.Reader = null,
    selector: selection.Selector = .noop,
};

pub const Options = struct {
    run_id: []const u8,
    source_id: []const u8,
    owner: run_model.OwnerId,
    steps: ?usize = null,
    agents: ?usize = null,
    rebase_limit: u32 = 3,
    selection: selection.Options = .{},
    authority: ?*const capability.CapabilitySet = null,
};

pub const Report = struct {
    arena: *std.heap.ArenaAllocator,
    compiled: plan.Plan,
    jobs: []?Job = &.{},
    retired: []Generation = &.{},
    settlements: []const Settlement = &.{},
    values: []const ?Json = &.{},
    appended: []const []const u8 = &.{},
    verdicts: []const Decision = &.{},

    fn init(allocator: Allocator, digest: crypto.Digest, source: plan.Plan) Error!Report {
        const arena = try allocator.create(std.heap.ArenaAllocator);
        errdefer allocator.destroy(arena);
        arena.* = .init(allocator);
        return .{ .arena = arena, .compiled = try plan.verify(source, allocator, digest) };
    }

    pub fn deinit(report: *Report) void {
        for (report.jobs) |*slot| if (slot.*) |*job| job.arena.deinit();
        for (report.retired) |*generation| if (generation.plan) |*old| old.deinit();
        report.compiled.deinit();
        const allocator = report.arena.child_allocator;
        report.arena.deinit();
        allocator.destroy(report.arena);
        report.* = undefined;
    }
};

const Job = struct {
    arena: std.heap.ArenaAllocator,
    invocation: Invocation,
    generation: u32,
};
const Generation = struct { plan: ?plan.Plan = null, active: usize = 0 };
const Completion = union(enum) {
    node: struct { index: usize, outcome: Error!Outcome },
};

/// The caller keeps shared service contexts alive and injects an allocator
/// that supports concurrent child arenas when more than one action may run.
pub fn run(allocator: Allocator, io: Io, source: plan.Plan, options: Options, services: Services) Error!Report {
    if (!run_model.identifier(options.run_id) or !run_model.identifier(options.source_id) or
        !run_model.validOwner(options.owner)) return error.InvalidPlan;
    const limits = try plan.scheduling.Policy.make(options.steps, options.agents);
    var report = try Report.init(allocator, services.digest, source);
    errdefer report.deinit();
    const arena = report.arena.allocator();
    var identity: RunIdentity = .{
        .run_id = options.run_id,
        .flow = try arena.dupe(u8, report.compiled.flow),
        .source_id = options.source_id,
        .owner = options.owner,
        .plan_id = try arena.dupe(u8, report.compiled.plan_id),
        .plan_key = report.compiled.digest,
        .base_key = report.compiled.base_digest,
        .environment = try dispatch.environmentKey(allocator, services.digest, services.boundary.capture(options.run_id)),
    };
    const recovered = if (services.evolution) |evolution| restored: {
        const decisions = try evolution.list(evolution.context, arena, io, identity);
        if (decisions.len != 0) {
            const rebuilt = try merges.recover(allocator, services.digest, report.compiled, decisions);
            report.compiled.deinit();
            report.compiled = rebuilt;
            identity.plan_key = rebuilt.digest;
        }
        try evolution.open(evolution.context, allocator, io, identity, report.compiled, options.authority);
        break :restored decisions;
    } else &.{};
    var consulted = try selection.consult(allocator, io, report.compiled, services.selector, options.selection);
    defer consulted.deinit();
    for (consulted.observations) |observation| {
        try services.recorder.record(services.recorder.context, allocator, io, identity, .{ .selection_observed = observation });
    }
    if (report.compiled.nodes.len == 0) return report;
    const capacity = if (services.evolution != null) plan_model.maximum_nodes else report.compiled.nodes.len;
    if (services.evolution != null) {
        report.retired = try arena.alloc(Generation, plan_model.maximum_nodes + 1);
        @memset(report.retired, .{});
    }
    const jobs = try arena.alloc(?Job, capacity);
    @memset(jobs, null);
    report.jobs = jobs;
    const results = try arena.alloc(?Settlement, capacity);
    @memset(results, null);
    const values = try arena.alloc(?Json, capacity);
    @memset(values, null);

    var graph = runtime.Graph.init(allocator);
    defer graph.deinit();
    const fences = writer_fences.infer(allocator, io, &.{}, report.compiled.nodes) catch |err| switch (err) {
        error.InvalidText => return error.InvalidPlan,
        else => |reason| return reason,
    };
    defer allocator.free(fences);
    try graph.append(io, report.compiled.nodes, fences);

    const mailbox = try allocator.alloc(Completion, @min(limits.limits.steps, capacity));
    defer allocator.free(mailbox);
    var workers: Io.Select(Completion) = .init(io, mailbox);
    defer workers.cancelDiscard();
    var memo = plan.dispatch_identity.DigestMemo.init(allocator, io);
    defer memo.deinit();
    var scheduler: Scheduler = .{
        .allocator = allocator,
        .io = io,
        .identity = identity,
        .limits = limits,
        .compiled = &report.compiled,
        .graph = &graph,
        .workers = &workers,
        .jobs = jobs,
        .results = results,
        .values = values,
        .memo = &memo,
        .authority = options.authority,
        .rebase_limit = options.rebase_limit,
        .arena = arena,
        .retired = report.retired,
        .selection = &consulted,
        .services = services,
    };
    if (services.deviations != null) try scheduler.deviations.indexWriters(arena, report.compiled.nodes);
    try scheduler.recover(recovered);
    try scheduler.coordinate();
    if (report.retired.len != 0) {
        for (report.retired) |generation| if (generation.active != 0 or generation.plan != null) return error.SchedulerInvariant;
    }
    const size = report.compiled.nodes.len;
    const entries = try arena.alloc(Settlement, size);
    for (entries, results[0..size]) |*entry, settled| entry.* = settled orelse return error.SchedulerInvariant;
    report.settlements = entries;
    report.values = values[0..size];
    report.appended = scheduler.appended.items;
    report.verdicts = scheduler.verdicts.items;
    return report;
}

const Scheduler = struct {
    allocator: Allocator,
    io: Io,
    identity: RunIdentity,
    limits: plan.scheduling.Policy,
    compiled: *plan.Plan,
    graph: *runtime.Graph,
    workers: *Io.Select(Completion),
    jobs: []?Job,
    results: []?Settlement,
    values: []?Json,
    memo: *plan.dispatch_identity.DigestMemo,
    authority: ?*const capability.CapabilitySet,
    rebase_limit: u32,
    arena: Allocator,
    retired: []Generation,
    selection: *const selection.Consulted,
    services: Services,
    active: plan.scheduling.Usage = .{},
    pending_merges: std.ArrayList(merges.Intent) = .empty,
    appended: std.ArrayList([]const u8) = .empty,
    verdicts: std.ArrayList(Decision) = .empty,
    deviations: deviations.State = .{},

    fn coordinate(scheduler: *Scheduler) Error!void {
        while (true) {
            try scheduler.io.checkCancel();
            try scheduler.advance();
            if (scheduler.graph.remaining == 0) {
                if (scheduler.pending_merges.items.len != 0) return error.CorruptState;
                return;
            }
            try scheduler.admit();
            if (scheduler.active.steps == 0) return error.SchedulerInvariant;
            const completed = (try scheduler.workers.await()).node;
            const outcome = try completed.outcome;
            const index = completed.index;
            const job = if (scheduler.jobs[index]) |*entry| entry else return error.SchedulerInvariant;
            const node = scheduler.graph.nodeAt(index) orelse return error.SchedulerInvariant;
            const key = job.invocation.dispatch.key;
            const attempt = job.invocation.attempt;
            const value = switch (outcome) {
                .built, .clean => |result| if (result) |json| try scheduler.captureResult(json) else null,
                .failed, .conflicted => null,
            };
            try scheduler.releaseJob(index, job);
            if (outcome == .conflicted and try scheduler.rebase(index, node, attempt)) continue;
            scheduler.active.steps -= 1;
            if (node.kind == .agent) scheduler.active.agents -= 1;
            if (outcome == .conflicted and node.kind != .merge and node.material.kind != .irreversible and
                runtimeStrategy(node) == .@"stop-merge")
            {
                if (scheduler.services.evolution) |evolution| {
                    try scheduler.stopForMerge(index, node, key, attempt, evolution);
                    scheduler.graph.reconcile();
                    continue;
                }
            }
            try scheduler.graph.stage(node.id, outcome.tag());
            if (outcome == .conflicted and node.material.kind != .irreversible)
                try scheduler.reconcileConflict(node, key, attempt);
            if (scheduler.services.deviations) |reader| try scheduler.drainDeviations(reader);
            const final = scheduler.graph.state(node.id) orelse return error.SchedulerInvariant;
            try scheduler.settle(index, final.outcome, key, attempt, if (final.outcome == .failed) null else value);
            scheduler.graph.reconcile();
        }
    }

    fn drainDeviations(scheduler: *Scheduler, reader: deviations.Reader) Error!void {
        while (true) {
            const more = try scheduler.deviations.readPage(reader, scheduler.allocator, scheduler.arena, scheduler.io, scheduler.identity.run_id, scheduler.graph);
            var index: usize = 0;
            while (index < scheduler.deviations.pending.items.len) {
                const node_index = scheduler.deviations.pending.items[index].node;
                const node = scheduler.graph.nodeAt(node_index) orelse return error.SchedulerInvariant;
                const state = scheduler.graph.state(node.id) orelse return error.SchedulerInvariant;
                if (state.status != .settled) {
                    index += 1;
                    continue;
                }
                try scheduler.reconcileDeviation(node_index, index);
                _ = scheduler.deviations.pending.orderedRemove(index);
            }
            if (!more) return;
        }
    }

    fn reconcileDeviation(scheduler: *Scheduler, node: usize, entry: usize) Error!void {
        var scratch: std.heap.ArenaAllocator = .init(scheduler.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const evidence = try scheduler.deviations.deviation(arena, scheduler.io, scheduler.graph, scheduler.compiled.*, entry);
        const reconciler = scheduler.services.reconciler;
        const verdict = try reconciler.on_deviation(reconciler.context, arena, scheduler.io, evidence);
        if (!try scheduler.applyVerdict(evidence.node_id, .deviation, verdict)) return;
        try scheduler.graph.stage(evidence.node_id, .failed);
        if (scheduler.results[node]) |*previous| previous.outcome = .failed;
        scheduler.values[node] = null;
    }

    fn reconcileConflict(scheduler: *Scheduler, node: *const plan.PlanNode, key: keys.StoredKey, attempt: u32) Error!void {
        const state = scheduler.graph.state(node.id) orelse return error.SchedulerInvariant;
        var scratch: std.heap.ArenaAllocator = .init(scheduler.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const conflicts = try arena.alloc([]const u8, node.conflicts.len);
        for (node.conflicts, conflicts) |conflict, *recorded| recorded.* = conflict.with;
        const reconciler = scheduler.services.reconciler;
        const verdict = try reconciler.on_conflict(reconciler.context, arena, scheduler.io, .{
            .node_id = node.id,
            .key_digest = &key.text(),
            .attempt = attempt,
            .rebases = state.rebases,
            .strategy = runtimeStrategy(node),
            .conflicts_with = conflicts,
        });
        _ = try scheduler.applyVerdict(node.id, .@"materialization-conflict", verdict);
    }

    fn applyVerdict(scheduler: *Scheduler, id: []const u8, trigger: @FieldType(Decision, "trigger"), raw: reconciliation.Verdict) Error!bool {
        const decision: Decision = .{
            .node_id = try scheduler.arena.dupe(u8, id),
            .trigger = trigger,
            .verdict = try raw.capture(scheduler.arena),
        };
        try scheduler.verdicts.ensureUnusedCapacity(scheduler.arena, 1);
        try scheduler.record(.{ .reconciled = .{ .decision = decision, .ordinal = scheduler.verdicts.items.len + 1 } });
        scheduler.verdicts.appendAssumeCapacity(decision);
        switch (decision.verdict) {
            .fail => return true,
            .reorder => |order| try scheduler.graph.reorder(scheduler.io, id, order.depends_on),
            .factor_out => {},
        }
        return false;
    }

    fn captureResult(scheduler: *Scheduler, value: Json) Error!Json {
        const encoded = canonical.serialize(scheduler.allocator, value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidSettlement,
        };
        defer scheduler.allocator.free(encoded);
        return json_clone.copy(scheduler.arena, scheduler.allocator, value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidSettlement,
        };
    }

    fn releaseJob(scheduler: *Scheduler, index: usize, job: *Job) Error!void {
        if (scheduler.retired.len != 0) {
            const current = &scheduler.retired[job.generation];
            if (current.active == 0) return error.SchedulerInvariant;
            current.active -= 1;
            if (current.active == 0) {
                if (current.plan) |*old| old.deinit();
                current.plan = null;
            }
        }
        job.arena.deinit();
        scheduler.jobs[index] = null;
    }

    fn recover(scheduler: *Scheduler, saved: []const merges.Decision) Error!void {
        for (saved) |decision| {
            const intent = decision.intent;
            const index = scheduler.graph.names.get(intent.nodeId) orelse return error.CorruptState;
            try scheduler.applyIntent(index, intent);
            if (decision.completion == null) try scheduler.pending_merges.append(scheduler.arena, intent);
        }
        scheduler.graph.reconcile();
    }

    fn applyIntent(scheduler: *Scheduler, index: usize, intent: merges.Intent) Error!void {
        const key = keys.StoredKey.parse(intent.dispatchKey) catch return error.CorruptState;
        const attempts = std.math.cast(u32, intent.attempts) orelse return error.CorruptState;
        const rebases = std.math.cast(u32, intent.rebases) orelse return error.CorruptState;
        try scheduler.graph.progress(intent.nodeId, attempts, rebases, key);
        try scheduler.settle(index, .skipped, key, attempts, null);
    }

    fn stopForMerge(scheduler: *Scheduler, index: usize, node: *const plan.PlanNode, key: keys.StoredKey, attempts: u32, evolution: Evolution) Error!void {
        const state = scheduler.graph.state(node.id) orelse return error.SchedulerInvariant;
        var scratch: std.heap.ArenaAllocator = .init(scheduler.allocator);
        defer scratch.deinit();
        const peers = try merges.capturePeers(scratch.allocator(), node.*, scheduler.history());
        const intent = try evolution.intend(evolution.context, scheduler.arena, scheduler.io, scheduler.identity, .{
            .version = 1,
            .nodeId = node.id,
            .nodeKey = &node.key.text(),
            .dispatchKey = &key.text(),
            .attempts = attempts,
            .rebases = state.rebases,
            .peers = peers,
        });
        _ = try merges.validateIntent(scheduler.allocator, scheduler.compiled.*, intent);
        if (!std.mem.eql(u8, intent.nodeId, node.id)) return error.CorruptState;
        try scheduler.applyIntent(index, intent);
        try scheduler.pending_merges.append(scheduler.arena, intent);
    }

    fn advance(scheduler: *Scheduler) Error!void {
        while (true) {
            try scheduler.passiveSettlements();
            const evolution = scheduler.services.evolution orelse return;
            const before = scheduler.compiled.generation;
            var index: usize = 0;
            while (index < scheduler.pending_merges.items.len) {
                const intent = scheduler.pending_merges.items[index];
                if (try merges.prepare(scheduler.allocator, scheduler.services.digest, scheduler.compiled.*, intent, scheduler.history())) |grown| {
                    try scheduler.appendMerge(evolution, intent, grown);
                    _ = scheduler.pending_merges.orderedRemove(index);
                    continue;
                }
                index += 1;
            }
            if (scheduler.compiled.generation == before) return;
        }
    }

    fn passiveSettlements(scheduler: *Scheduler) Error!void {
        if (scheduler.selection.postponed.count() == 0) return scheduler.skipBlocked();
        while (true) {
            var scratch: std.heap.ArenaAllocator = .init(scheduler.allocator);
            defer scratch.deinit();
            switch (try scheduler.selection.nextPassive(scratch.allocator(), scheduler.graph)) {
                .dispatch => return,
                .skip => |blocked| for (blocked) |index| {
                    try scheduler.io.checkCancel();
                    try scheduler.settle(index, .skipped, null, 0, null);
                },
                .defer_nodes => |marked| for (marked) |item| {
                    try scheduler.io.checkCancel();
                    const node = scheduler.graph.nodeAt(item.index) orelse return error.SchedulerInvariant;
                    try scheduler.record(.{ .selection_deferred = .{ .node_id = node.id, .debt = item.deferral } });
                    try scheduler.settle(item.index, .deferred, null, 0, null);
                },
            }
            scheduler.graph.reconcile();
        }
    }

    fn appendMerge(scheduler: *Scheduler, evolution: Evolution, intent: merges.Intent, grown: merges.Prepared) Error!void {
        var prepared = grown;
        errdefer prepared.deinit();
        try scheduler.io.checkCancel();
        const first = scheduler.compiled.nodes.len;
        const suffix = prepared.grown.nodes[first..];
        const fences = writer_fences.infer(scheduler.allocator, scheduler.io, scheduler.compiled.nodes, suffix) catch |err| switch (err) {
            error.InvalidText => return error.InvalidPlan,
            else => |specific| return specific,
        };
        defer scheduler.allocator.free(fences);
        const merge_id = try scheduler.arena.dupe(u8, prepared.completion.mergeId);
        try scheduler.appended.ensureUnusedCapacity(scheduler.arena, 1);
        if (scheduler.services.deviations != null) try scheduler.deviations.indexWriters(scheduler.arena, suffix);
        try evolution.commit(evolution.context, scheduler.allocator, scheduler.io, scheduler.identity, scheduler.compiled.*, intent, prepared, scheduler.authority);
        // Durable data is already recoverable if the in-memory append fails.
        try scheduler.graph.append(scheduler.io, suffix, fences);
        try scheduler.graph.rebind(prepared.grown.nodes);
        var previous = scheduler.compiled.*;
        if (scheduler.retired[previous.generation].active == 0) {
            previous.deinit();
        } else {
            scheduler.retired[previous.generation].plan = previous;
        }
        scheduler.compiled.* = prepared.grown;
        scheduler.identity.plan_key = prepared.grown.digest;
        scheduler.appended.appendAssumeCapacity(merge_id);
    }

    fn history(scheduler: *const Scheduler) merges.History {
        return .{ .context = scheduler, .state = peerState };
    }

    fn peerState(context: ?*const anyopaque, id: []const u8) merges.PeerState {
        const scheduler: *const Scheduler = @ptrCast(@alignCast(context orelse return .pending));
        const state = scheduler.graph.state(id) orelse return .pending;
        return switch (state.status) {
            .pending => .pending,
            .running => .running,
            .settled => switch (state.outcome) {
                .built, .clean => .settled_with_result,
                .failed, .skipped, .deferred => .settled_without_result,
            },
        };
    }

    fn skipBlocked(scheduler: *Scheduler) Error!void {
        const allocator = scheduler.allocator;
        while (true) {
            const blocked = try scheduler.graph.frontier(allocator, .blocked);
            defer allocator.free(blocked);
            if (blocked.len == 0) return;
            for (blocked) |index| {
                try scheduler.io.checkCancel();
                try scheduler.settle(index, .skipped, null, 0, null);
            }
            scheduler.graph.reconcile();
        }
    }

    fn admit(scheduler: *Scheduler) Error!void {
        const allocator = scheduler.allocator;
        const ready = try scheduler.graph.frontier(allocator, .ready);
        defer allocator.free(ready);
        if (ready.len == 0) return;
        const candidates = try scheduler.graph.candidates(allocator, ready);
        defer allocator.free(candidates);
        const admission = try scheduler.limits.admit(allocator, candidates, scheduler.active);
        defer admission.deinit(allocator);
        for (admission.deferred) |item| try scheduler.graph.wait(item.node.id, item.waited);
        if (admission.admitted.len == 0) return;
        try scheduler.record(.{ .admission = .{ .ready = ready.len, .admitted = admission.admitted.len, .agents = admission.agents } });
        for (admission.admitted) |item| try scheduler.launch(item);
    }

    fn launch(scheduler: *Scheduler, slot: plan.scheduling.Candidate) Error!void {
        try scheduler.io.checkCancel();
        const index = slot.order;
        const node = scheduler.graph.nodeAt(index) orelse return error.SchedulerInvariant;
        if (scheduler.jobs[index] != null) return error.SchedulerInvariant;
        if (scheduler.authority) |authority| {
            for (node.material.capabilities) |declaration| {
                const required = capability.parsePattern(declaration) catch return error.CapabilityOutsideGrant;
                if (!authority.allowsPattern(required)) return error.CapabilityOutsideGrant;
            }
        }
        try scheduler.dispatchNode(index, node, 1, 0, slot.waited);
        scheduler.active.steps += 1;
        if (node.kind == .agent) scheduler.active.agents += 1;
    }

    fn rebase(scheduler: *Scheduler, index: usize, node: *const plan.PlanNode, previous: u32) Error!bool {
        if (node.kind == .merge or node.material.kind == .irreversible or runtimeStrategy(node) == .@"stop-merge") return false;
        const state = scheduler.graph.state(node.id) orelse return error.SchedulerInvariant;
        if (state.rebases >= scheduler.rebase_limit) return false;
        const attempt = std.math.add(u32, previous, 1) catch return error.InvalidSettlement;
        try scheduler.dispatchNode(index, node, attempt, state.rebases + 1, state.waited);
        return true;
    }

    fn dispatchNode(scheduler: *Scheduler, index: usize, node: *const plan.PlanNode, attempt: u32, rebases: u32, waited: usize) Error!void {
        scheduler.jobs[index] = .{ .arena = .init(scheduler.allocator), .invocation = undefined, .generation = scheduler.compiled.generation };
        const job = if (scheduler.jobs[index]) |*entry| entry else return error.SchedulerInvariant;
        const arena = job.arena.allocator();
        const key = try dispatch.prepare(arena, scheduler.io, scheduler.services.digest, scheduler.services.boundary, .{
            .execution_id = scheduler.identity.run_id,
            .compiled = scheduler.compiled,
            .step = node,
            .environment_digest = scheduler.identity.environment,
            .authority = scheduler.authority,
        }, .{ .context = scheduler, .find = find }, scheduler.memo);
        var referenced: std.ArrayList(ResolvedInput) = .empty;
        for (node.material.inputs) |input| {
            if (input != .ref) continue;
            const ref = input.ref;
            const result = switch (find(scheduler, ref.from)) {
                .absent => return error.SchedulerInvariant,
                .settled => |value| value,
            };
            try referenced.append(arena, .{
                .from = ref.from,
                .path = ref.path,
                .value = if (result) |value| plan.project(value, ref.path) else null,
            });
        }
        job.invocation = .{
            .run = scheduler.identity,
            .node = node,
            .attempt = attempt,
            .dispatch = key,
            .inputs = referenced.items,
            .authority = scheduler.authority,
        };
        try scheduler.record(.{ .scheduled = .{
            .node_id = node.id,
            .kind = node.kind,
            .plan_key = node.key,
            .dispatch_key = key.key,
            .attempt = attempt,
            .priority = node.priority,
            .waited = waited,
            .action = actionName(node),
        } });
        if (attempt == 1) try scheduler.graph.start(node.id);
        try scheduler.graph.progress(node.id, attempt, rebases, key.key);
        if (scheduler.services.deviations != null) try scheduler.deviations.register(scheduler.arena, scheduler.services.digest, index, key.key);
        const args = .{ scheduler.services.executor, arena, scheduler.io, index, job.invocation };
        if (scheduler.limits.limits.steps == 1)
            scheduler.workers.async(.node, execute, args)
        else
            try scheduler.workers.concurrent(.node, execute, args);
        if (scheduler.retired.len != 0) scheduler.retired[job.generation].active += 1;
    }

    fn record(scheduler: *Scheduler, event: Event) Error!void {
        const recorder = scheduler.services.recorder;
        try recorder.record(recorder.context, scheduler.allocator, scheduler.io, scheduler.identity, event);
    }

    fn settle(scheduler: *Scheduler, index: usize, outcome: runtime.Outcome, dispatch_key: ?keys.StoredKey, attempt: u32, result: ?Json) Error!void {
        const node = scheduler.graph.nodeAt(index) orelse return error.SchedulerInvariant;
        const state = scheduler.graph.state(node.id) orelse return error.SchedulerInvariant;
        if (scheduler.results[index] != null) return error.InvalidSettlement;
        const entry: Settlement = .{
            .node_id = try scheduler.arena.dupe(u8, node.id),
            .plan_key = node.key,
            .dispatch_key = dispatch_key,
            .outcome = outcome,
            .attempts = attempt,
            .rebases = state.rebases,
            .action = if (actionName(node)) |name| try scheduler.arena.dupe(u8, name) else null,
        };
        try scheduler.record(.{ .settled = entry });
        try scheduler.graph.stage(node.id, outcome);
        scheduler.results[index] = entry;
        scheduler.values[index] = result;
    }

    fn find(context: ?*const anyopaque, id: []const u8) plan.dispatch_identity.Results.Lookup {
        const scheduler: *const Scheduler = @ptrCast(@alignCast(context orelse return .absent));
        const index = scheduler.graph.names.get(id) orelse return .absent;
        const settled = scheduler.results[index] orelse return .absent;
        return switch (settled.outcome) {
            .built, .clean => .{ .settled = scheduler.values[index] },
            .failed, .skipped, .deferred => .absent,
        };
    }
};

fn runtimeStrategy(node: *const plan.PlanNode) plan.RuntimeStrategy {
    for (node.conflicts) |conflict| if (conflict.runtime == .@"stop-merge") return .@"stop-merge";
    return node.runtime;
}

fn execute(executor: Executor, allocator: Allocator, io: Io, index: usize, invocation: Invocation) @FieldType(Completion, "node") {
    return .{ .index = index, .outcome = executor.run(executor.context, allocator, io, invocation) };
}

fn actionName(node: *const plan.PlanNode) ?[]const u8 {
    const body = node.material.body;
    if (body != .object) return null;
    if (body.object.get("action")) |action| {
        if (action == .string) return if (action.string.len != 0) action.string else null;
    }
    const flow = body.object.get("flow") orelse return null;
    return if (flow == .string and flow.string.len != 0) flow.string else null;
}

test "the native scheduler overlaps ready work, projects refs and skips only the failed cone" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const Harness = struct {
        started_producer: Io.Event = .unset,
        started_failure: Io.Event = .unset,
        scheduled: usize = 0,
        settled: usize = 0,
        refused: bool = false,
        const deadline: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

        fn boundary(_: ?*anyopaque, _: Allocator, _: Io, _: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
            return &.{};
        }

        fn record(context: ?*anyopaque, _: Allocator, _: Io, identity: RunIdentity, event: Event) Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (!std.mem.eql(u8, identity.run_id, "scope")) return error.ScheduleRecordFailed;
            switch (event) {
                .admission => {},
                .scheduled => {
                    if (self.refused) return error.ScheduleRecordFailed;
                    self.scheduled += 1;
                },
                .settled => self.settled += 1,
                .reconciled, .selection_observed, .selection_deferred => return error.ScheduleRecordFailed,
            }
        }

        fn invoke(context: ?*anyopaque, arena: Allocator, io: Io, request: Invocation) Error!Outcome {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (std.mem.eql(u8, request.node.id, "producer")) {
                self.started_producer.set(io);
                try wait(io, &self.started_failure);
                const result = std.json.parseFromSliceLeaky(Json, arena, "{\"rows\":[null],\"private\":1}", .{ .allocate = .alloc_always }) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.DispatchFailed,
                };
                return .{ .built = result };
            }
            if (std.mem.eql(u8, request.node.id, "failure")) {
                self.started_failure.set(io);
                try wait(io, &self.started_producer);
                return .failed;
            }
            if (!std.mem.eql(u8, request.node.id, "consumer") or request.inputs.len != 2 or
                request.inputs[0].value == null or request.inputs[0].value.? != .null or
                request.inputs[1].value != null) return error.DispatchFailed;
            return .{ .clean = .{ .integer = 7 } };
        }

        fn wait(io: Io, gate: *Io.Event) Error!void {
            gate.waitTimeout(io, deadline) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Timeout => return error.DispatchFailed,
            };
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var harness: Harness = .{};
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "parallel-plan",
        .flow = "fixture",
        .nodes = &.{
            .{ .id = "producer", .kind = .agent, .material = .{ .body = .null } },
            .{ .id = "failure", .material = .{ .body = .null } },
            .{ .id = "skip", .material = .{ .body = .null, .inputs = &.{.{ .pending = "failure" }} } },
            .{
                .id = "consumer",
                .material = .{ .body = .null, .inputs = &.{
                    .{ .literal = .{ .string = "from-declaration" } },
                    .{ .ref = .{ .from = "producer", .path = &.{ "rows", "0" } } },
                    .{ .ref = .{ .from = "producer", .path = &.{"missing"} } },
                    .{ .pending = "producer" },
                } },
            },
        },
    });
    defer compiled.deinit();
    const services: Services = .{
        .digest = .standard,
        .boundary = .{ .measure = .{ .context = null, .measure = Harness.boundary }, .environment = .{ .declared = true } },
        .executor = .{ .context = &harness, .run = Harness.invoke },
        .recorder = .{ .context = &harness, .record = Harness.record },
    };
    const options: Options = .{
        .run_id = "scope",
        .source_id = "scheduler-fixture",
        .owner = .{ .host_id = "local", .pid = 1, .nonce = "test" },
        .steps = 2,
        .agents = 1,
    };
    var report = try run(allocator, io, compiled, options, services);
    defer report.deinit();
    try std.testing.expectEqual(@as(usize, 3), harness.scheduled);
    try std.testing.expectEqual(@as(usize, 4), harness.settled);
    try std.testing.expectEqual(.built, report.settlements[0].outcome);
    try std.testing.expectEqual(.failed, report.settlements[1].outcome);
    try std.testing.expectEqual(.skipped, report.settlements[2].outcome);
    try std.testing.expectEqual(.clean, report.settlements[3].outcome);
    try std.testing.expectEqual(@as(i64, 7), report.values[3].?.integer);
    try std.testing.expectEqual(@as(u32, 0), report.settlements[2].attempts);
    try std.testing.expect(report.settlements[2].dispatch_key == null);
    harness = .{ .refused = true };
    try std.testing.expectError(error.ScheduleRecordFailed, run(allocator, io, compiled, options, services));
    try std.testing.expect(!harness.started_producer.isSet() and !harness.started_failure.isSet());
}
