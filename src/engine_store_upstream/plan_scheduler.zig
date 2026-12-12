//! Parallel scheduling of a verified plan through injected dispatch and journal ports.
const std = @import("std");
const canonical = @import("../canonical.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const run_model = @import("../run_store_upstream/model.zig");
const runtime = @import("runtime_graph.zig");
const writer_fences = @import("writer_fences.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Error = plan.Error || plan.scheduling.Error || runtime.Error || dispatch.SchedulerError || Io.ConcurrentError || error{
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
};

pub const Outcome = union(enum) {
    built: ?Json,
    clean: ?Json,
    failed,

    fn tag(outcome: Outcome) runtime.Outcome {
        return switch (outcome) {
            .built => .built,
            .clean => .clean,
            .failed => .failed,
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
    environment: keys.StoredKey,
};

pub const Services = struct {
    digest: crypto.Digest,
    boundary: dispatch.Policy,
    executor: Executor,
    recorder: Recorder,
};

pub const Options = struct {
    run_id: []const u8,
    source_id: []const u8,
    owner: run_model.OwnerId,
    steps: ?usize = null,
    agents: ?usize = null,
    authority: ?*const capability.CapabilitySet = null,
};

pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    compiled: plan.Plan,
    jobs: []?Job = &.{},
    settlements: []const Settlement = &.{},
    values: []const ?Json = &.{},

    pub fn deinit(report: *Report) void {
        for (report.jobs) |*slot| if (slot.*) |*job| job.arena.deinit();
        report.compiled.deinit();
        report.arena.deinit();
        report.* = undefined;
    }
};

const Job = struct {
    arena: std.heap.ArenaAllocator,
    invocation: Invocation,
};
const Completion = union(enum) {
    node: struct { index: usize, outcome: Error!Outcome },
};

/// The caller keeps shared service contexts alive and injects an allocator
/// that supports concurrent child arenas when more than one action may run.
pub fn run(allocator: Allocator, io: Io, source: plan.Plan, options: Options, services: Services) Error!Report {
    if (!run_model.identifier(options.run_id) or !run_model.identifier(options.source_id) or
        !run_model.validOwner(options.owner)) return error.InvalidPlan;
    const limits = try plan.scheduling.Policy.make(options.steps, options.agents);
    var report: Report = .{ .arena = .init(allocator), .compiled = try plan.verify(source, allocator, services.digest) };
    errdefer report.deinit();
    if (report.compiled.nodes.len == 0) return report;
    const arena = report.arena.allocator();
    const jobs = try arena.alloc(?Job, report.compiled.nodes.len);
    @memset(jobs, null);
    report.jobs = jobs;
    const results = try arena.alloc(?Settlement, report.compiled.nodes.len);
    @memset(results, null);
    const values = try arena.alloc(?Json, report.compiled.nodes.len);
    @memset(values, null);
    report.values = values;
    const environment = try dispatch.environmentKey(allocator, services.digest, services.boundary.capture(options.run_id));

    var graph = runtime.Graph.init(allocator);
    defer graph.deinit();
    const fences = writer_fences.infer(allocator, io, &.{}, report.compiled.nodes) catch |err| switch (err) {
        error.InvalidText => return error.InvalidPlan,
        else => |reason| return reason,
    };
    defer allocator.free(fences);
    try graph.append(io, report.compiled.nodes, fences);

    const entries = try arena.alloc(Settlement, report.compiled.nodes.len);
    const mailbox = try allocator.alloc(Completion, @min(limits.limits.steps, entries.len));
    defer allocator.free(mailbox);
    var workers: Io.Select(Completion) = .init(io, mailbox);
    defer workers.cancelDiscard();
    var memo = plan.dispatch_identity.DigestMemo.init(allocator, io);
    defer memo.deinit();
    var scheduler: Scheduler = .{
        .allocator = allocator,
        .io = io,
        .identity = .{
            .run_id = options.run_id,
            .flow = report.compiled.flow,
            .source_id = options.source_id,
            .owner = options.owner,
            .plan_id = report.compiled.plan_id,
            .plan_key = report.compiled.digest,
            .environment = environment,
        },
        .limits = limits,
        .compiled = &report.compiled,
        .graph = &graph,
        .workers = &workers,
        .jobs = jobs,
        .results = results,
        .values = values,
        .memo = &memo,
        .authority = options.authority,
        .services = services,
    };
    try scheduler.coordinate();
    for (entries, results) |*entry, settled| entry.* = settled orelse return error.SchedulerInvariant;
    report.settlements = entries;
    return report;
}

const Scheduler = struct {
    allocator: Allocator,
    io: Io,
    identity: RunIdentity,
    limits: plan.scheduling.Policy,
    compiled: *const plan.Plan,
    graph: *runtime.Graph,
    workers: *Io.Select(Completion),
    jobs: []?Job,
    results: []?Settlement,
    values: []?Json,
    memo: *plan.dispatch_identity.DigestMemo,
    authority: ?*const capability.CapabilitySet,
    services: Services,
    active: plan.scheduling.Usage = .{},

    fn coordinate(scheduler: *Scheduler) Error!void {
        while (scheduler.graph.remaining != 0) {
            try scheduler.io.checkCancel();
            try scheduler.skipBlocked();
            if (scheduler.graph.remaining == 0) break;
            try scheduler.admit();
            if (scheduler.active.steps == 0) return error.SchedulerInvariant;
            const completed = (try scheduler.workers.await()).node;
            const outcome = try completed.outcome;
            const job = if (scheduler.jobs[completed.index]) |*entry| entry else return error.SchedulerInvariant;
            const invocation = job.invocation;
            scheduler.active.steps -= 1;
            if (invocation.node.kind == .agent) scheduler.active.agents -= 1;
            const value = switch (outcome) {
                .built, .clean => |result| result,
                .failed => null,
            };
            if (value) |json| {
                const encoded = canonical.serialize(scheduler.allocator, json) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidSettlement,
                };
                scheduler.allocator.free(encoded);
            }
            try scheduler.settle(completed.index, outcome.tag(), invocation.dispatch.key, invocation.attempt, value);
            scheduler.graph.reconcile();
        }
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
        scheduler.jobs[index] = .{ .arena = .init(scheduler.allocator), .invocation = undefined };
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
        const attempt: u32 = 1;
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
            .waited = slot.waited,
            .action = actionName(node),
        } });
        try scheduler.graph.start(node.id);
        try scheduler.graph.progress(node.id, attempt, 0, key.key);
        const args = .{ scheduler.services.executor, arena, scheduler.io, index, job.invocation };
        if (scheduler.limits.limits.steps == 1)
            scheduler.workers.async(.node, execute, args)
        else
            try scheduler.workers.concurrent(.node, execute, args);
        scheduler.active.steps += 1;
        if (node.kind == .agent) scheduler.active.agents += 1;
    }

    fn record(scheduler: *Scheduler, event: Event) Error!void {
        const recorder = scheduler.services.recorder;
        try recorder.record(recorder.context, scheduler.allocator, scheduler.io, scheduler.identity, event);
    }

    fn settle(scheduler: *Scheduler, index: usize, outcome: runtime.Outcome, dispatch_key: ?keys.StoredKey, attempt: u32, result: ?Json) Error!void {
        const node = scheduler.graph.nodeAt(index) orelse return error.SchedulerInvariant;
        if (scheduler.results[index] != null) return error.InvalidSettlement;
        const entry: Settlement = .{
            .node_id = node.id,
            .plan_key = node.key,
            .dispatch_key = dispatch_key,
            .outcome = outcome,
            .attempts = attempt,
            .action = actionName(node),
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
