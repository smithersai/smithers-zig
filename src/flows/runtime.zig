//! Platform-independent construction and owner-fenced use of a native flow runtime.
const std = @import("std");
const capability = @import("../capability.zig");
const migrations = @import("../migrations.zig");
const claimed = @import("../claimed_runtime.zig");
const engine = @import("../engine.zig");
const flow = @import("../flow.zig");
const authoring = @import("../flow_runtime.zig");
const journal = @import("../journal.zig");
const plan = @import("../plan.zig");
const retry = @import("../retry_policy.zig");
const runs = @import("../run_store.zig");
const storage_api = @import("storage.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const RuntimeConfigurationError = storage_api.RuntimeConfigurationError;
pub const Diagnostic = storage_api.Diagnostic;
pub const Phase = storage_api.Phase;
pub const PhaseEvent = storage_api.PhaseEvent;
pub const Observer = storage_api.Observer;
pub const Storage = storage_api.Storage;
pub const StorageOptions = storage_api.Options;
pub const storage = Storage.make;
pub const make = Runtime.make;
pub const Error = storage_api.Error || claimed.Error || flow.FlowError || error{
    DuplicateFlow,
    FlowNotRegistered,
    InvalidRegistration,
    RegistrationFailed,
    RecoveryFailed,
};

pub const Sweep = union(enum) {
    process,
    host: Hosted,

    pub const Hosted = struct { execution_id: []const u8, flow: ?[]const u8 = null };
};

pub const Options = struct {
    owner: runs.OwnerId,
    lease_ms: i64 = 30_000,
    sweep: Sweep = .process,
    retry_policy: retry.RetryPolicy = retry.default_policy,
};

pub fn validate(options: Options, detail: ?*Diagnostic) RuntimeConfigurationError!void {
    if (detail) |out| out.* = .{};
    if (!validText(options.owner.host_id)) return storage_api.invalid(detail, "owner.hostId");
    if (!validText(options.owner.nonce)) return storage_api.invalid(detail, "owner.nonce");
    if (options.owner.pid > journal.max_sequence + 1) return storage_api.invalid(detail, "owner.pid");
    if (options.lease_ms <= 0) return storage_api.invalid(detail, "leaseMs");
    switch (options.sweep) {
        .process => {},
        .host => |host| {
            if (!validText(host.execution_id)) return storage_api.invalid(detail, "sweep.host");
            if (host.flow) |tag| if (!validText(tag)) return storage_api.invalid(detail, "sweep.flow");
        },
    }
    options.retry_policy.validate() catch return storage_api.invalid(detail, "retryPolicy");
}

pub const RegistrySource = union(enum) {
    definitions: []const authoring.Definition,
    load: Loader,

    pub const Loader = struct {
        context: ?*anyopaque,
        /// Definitions can use the supplied arena. Release external resources on failure.
        definitions: *const fn (?*anyopaque, Allocator, std.Io, *Storage) Error![]const authoring.Definition,
    };
};

pub const Recovery = struct {
    context: ?*anyopaque,
    /// Called once after successful registration, before the runtime is published.
    /// The implementation selects existing executions and re-arms eligible waits.
    /// Close borrowed readers and other external resources on failure.
    run: *const fn (?*anyopaque, Allocator, std.Io, *const Runtime, Sweep) Error!usize,
};

pub const Services = struct {
    actions: engine.Actions,
    authority: ?*const capability.CapabilitySet = null,
    dispatch_policy: ?engine.plan_dispatch.Policy = null,
    transient_retries: ?engine.action_retry.Defaults = null,
    replay_diagnostics: engine.action_replay.Diagnostics = .{},
    execution_ids: flow.ExecutionIdSource,
    random: std.Random,
    transitions: engine.Observer,
    phases: Observer,
    registry: RegistrySource,
    recovery: Recovery,
};

pub const RegistrationSet = struct {
    definitions: []const authoring.Definition,
    by_tag: std.StringHashMapUnmanaged(usize),

    fn build(arena: Allocator, definitions: []const authoring.Definition, detail: ?*Diagnostic) Error!RegistrationSet {
        const items = try arena.alloc(authoring.Definition, definitions.len);
        var index: std.StringHashMapUnmanaged(usize) = .empty;
        for (items, definitions, 0..) |*item, source, slot| {
            if (!validText(source.flow.tag)) {
                if (detail) |out| out.field = "registration.tag";
                return error.InvalidRegistration;
            }
            const tag = try arena.dupe(u8, source.flow.tag);
            const entry = try index.getOrPut(arena, tag);
            if (entry.found_existing) {
                if (detail) |out| out.field = "registration.tag";
                return error.DuplicateFlow;
            }
            entry.value_ptr.* = slot;
            item.* = source;
            item.flow.tag = tag;
        }
        return .{ .definitions = items, .by_tag = index };
    }

    pub fn find(registry: *const RegistrationSet, tag: []const u8) ?authoring.Definition {
        const index = registry.by_tag.get(tag) orelse return null;
        return registry.definitions[index];
    }

    /// The service borrows the runtime's registration scope.
    pub fn service(registry: *RegistrationSet) authoring.Registry {
        return .{ .context = registry, .resolve = resolve };
    }

    fn resolve(context: ?*anyopaque, tag: []const u8) ?authoring.Definition {
        const registry: *const RegistrationSet = @ptrCast(@alignCast(context orelse return null));
        return registry.find(tag);
    }
};

pub const Runtime = struct {
    stores: *Storage,
    registered: RegistrationSet,
    owner: runs.OwnerId,
    execution_ids: flow.ExecutionIdSource,
    host: claimed.ClaimedRuntime,
    arena: std.heap.ArenaAllocator,

    /// Borrowed service contexts and the writer outlive the returned runtime.
    pub fn make(options: Options, storage_options: StorageOptions, sets: []const migrations.MigrationSet, services: Services, detail: ?*Diagnostic) Error!*Runtime {
        try validate(options, detail);
        const stores = try Storage.make(storage_options, sets, services.phases, detail);
        errdefer stores.deinit() catch |err| std.log.err("flows storage teardown failed: {t}", .{err});
        const allocator = stores.writer.allocator;
        const io = stores.writer.io;
        const runtime = try allocator.create(Runtime);
        errdefer allocator.destroy(runtime);
        runtime.arena = .init(allocator);
        errdefer runtime.arena.deinit();
        const arena = runtime.arena.allocator();
        const engine_started = storage_api.monotonic(io);
        const policy = retry.make(arena, options.retry_policy) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return storage_api.invalid(detail, "retryPolicy"),
        };
        runtime.host = .{
            .run_store = stores.run_store,
            .actions = services.actions,
            .observer = services.transitions,
            .random = services.random,
            .policy = policy.value,
            .lease_ms = options.lease_ms,
            .authority = services.authority,
            .dispatch_policy = services.dispatch_policy,
            .transient_retries = services.transient_retries,
            .replay_diagnostics = services.replay_diagnostics,
        };
        runtime.stores = stores;
        runtime.owner = .{
            .host_id = try arena.dupe(u8, options.owner.host_id),
            .nonce = try arena.dupe(u8, options.owner.nonce),
            .pid = options.owner.pid,
        };
        runtime.execution_ids = services.execution_ids;
        services.phases.record(io, .engine, engine_started, null);

        const registry_started = storage_api.monotonic(io);
        const definitions = switch (services.registry) {
            .definitions => |definitions| definitions,
            .load => |load| try load.definitions(load.context, arena, io, stores),
        };
        services.phases.record(io, .registry, registry_started, null);

        const registration_started = storage_api.monotonic(io);
        runtime.registered = try RegistrationSet.build(arena, definitions, detail);
        services.phases.record(io, .registration, registration_started, runtime.registered.definitions.len);

        const recovery_started = storage_api.monotonic(io);
        const recovered = try services.recovery.run(services.recovery.context, arena, io, runtime, options.sweep);
        services.phases.record(io, .recovered, recovery_started, recovered);
        return runtime;
    }

    pub fn deinit(runtime: *Runtime) journal.JournalError!void {
        const allocator = runtime.stores.writer.allocator;
        try runtime.stores.deinit();
        runtime.arena.deinit();
        allocator.destroy(runtime);
    }

    /// Author the registered flow without effects, then durably admit it under its resolved identity.
    pub fn start(runtime: *const Runtime, tag: []const u8, payload: Json, explicit_id: ?[]const u8) Error!flow.Flow.Admission {
        return runtime.startUsing(runtime.host, tag, payload, explicit_id, null);
    }

    pub fn startScoped(runtime: *const Runtime, tag: []const u8, payload: Json, execution_id: []const u8, authority: *const capability.CapabilitySet) Error!flow.Flow.Admission {
        return runtime.startScopedDiagnosed(tag, payload, execution_id, authority, null);
    }

    pub fn startScopedDiagnosed(runtime: *const Runtime, tag: []const u8, payload: Json, execution_id: []const u8, authority: *const capability.CapabilitySet, diagnostic: ?*engine.AdmissionDiagnostic) Error!flow.Flow.Admission {
        if (diagnostic) |detail| detail.deinit();
        var narrowed = try runtime.narrow(authority);
        defer if (narrowed) |*ceiling| ceiling.deinit();
        var host = runtime.host;
        host.authority = if (narrowed) |*ceiling| ceiling else authority;
        return runtime.startUsing(host, tag, payload, execution_id, diagnostic);
    }

    fn startUsing(runtime: *const Runtime, runtime_host: claimed.ClaimedRuntime, tag: []const u8, payload: Json, explicit_id: ?[]const u8, diagnostic: ?*engine.AdmissionDiagnostic) Error!flow.Flow.Admission {
        const registered = runtime.registered.find(tag) orelse return error.FlowNotRegistered;
        const authored = registered.flow;
        const host = runtime.host.run_store;
        var memory: std.heap.ArenaAllocator = .init(host.allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const encoded = try authored.encode_payload(authored.context, arena, host.io, payload);
        const id = try authored.executionId(runtime.identityContext(), runtime.execution_ids, arena, encoded, explicit_id);
        errdefer host.allocator.free(id);
        var compiled = try runtime.compile(authored, encoded);
        defer compiled.deinit();
        return .{ .execution_id = id, .status = try runtime_host.admitDiagnosed(id, compiled, encoded, diagnostic) };
    }

    pub fn poll(runtime: *const Runtime, execution_id: []const u8) Error!engine.Execution {
        return runtime.host.poll(execution_id);
    }

    /// Rebuild the registered plan from the durable input and verify the pinned digest before dispatch.
    pub fn advance(runtime: *const Runtime, execution_id: []const u8, evidence: ?runs.ownership.LivenessEvidence) Error!engine.Status {
        return runtime.advanceUsing(runtime.host, execution_id, evidence);
    }

    pub fn advanceScoped(runtime: *const Runtime, execution_id: []const u8, authority: *const capability.CapabilitySet, evidence: ?runs.ownership.LivenessEvidence) Error!engine.Status {
        var narrowed = try runtime.narrow(authority);
        defer if (narrowed) |*ceiling| ceiling.deinit();
        var host = runtime.host;
        host.authority = if (narrowed) |*ceiling| ceiling else authority;
        return runtime.advanceUsing(host, execution_id, evidence);
    }

    fn advanceUsing(runtime: *const Runtime, host: claimed.ClaimedRuntime, execution_id: []const u8, evidence: ?runs.ownership.LivenessEvidence) Error!engine.Status {
        var run = try runtime.poll(execution_id);
        defer run.deinit();
        if (terminal(run.state.status)) return run.state.status;
        if (run.cancellation_requested) return host.cancel(execution_id, runtime.claim(evidence));
        var compiled = try runtime.compileRegistered(run.state);
        defer compiled.deinit();
        return host.advance(execution_id, compiled, runtime.claim(evidence));
    }

    fn narrow(runtime: *const Runtime, authority: *const capability.CapabilitySet) Error!?capability.CapabilitySet {
        const parent = runtime.host.authority orelse return null;
        return capability.CapabilitySet.intersect(runtime.host.run_store.allocator, parent, authority) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.CapabilityOutsideGrant,
        };
    }

    pub fn wake(runtime: *const Runtime, execution_id: []const u8, token: []const u8, value: Json, evidence: ?runs.ownership.LivenessEvidence) Error!void {
        var run = try runtime.poll(execution_id);
        defer run.deinit();
        const waiting = run.state.waiting orelse return error.StaleWait;
        const expected = waiting.token orelse return error.StaleWait;
        if (!std.mem.eql(u8, token, expected)) return error.StaleWait;
        var compiled = try runtime.compileRegistered(run.state);
        defer compiled.deinit();
        return runtime.host.wake(execution_id, token, value, runtime.claim(evidence));
    }

    pub fn cancel(runtime: *const Runtime, execution_id: []const u8, evidence: ?runs.ownership.LivenessEvidence) Error!engine.Status {
        return runtime.host.cancel(execution_id, runtime.claim(evidence));
    }

    /// A scheduler can observe this receipt after request processing ends.
    pub fn requestCancellation(runtime: *const Runtime, execution_id: []const u8) Error!runs.RequestCancelOutcome {
        const host = runtime.host.run_store;
        const now = host.clock.now_ms(host.clock.context, host.io);
        return host.requestCancel(execution_id, now);
    }

    pub fn admitWithin(runtime: *const Runtime, allocator: Allocator, state: engine.State, authority: *const capability.CapabilitySet) Error!bool {
        var narrowed = try runtime.narrow(authority);
        defer if (narrowed) |*ceiling| ceiling.deinit();
        const effective = if (narrowed) |*ceiling| ceiling else authority;
        return engine.admissionWithin(allocator, state.capabilityCeilings, effective.groups);
    }

    fn claim(runtime: *const Runtime, evidence: ?runs.ownership.LivenessEvidence) claimed.Claim {
        return .{ .owner = runtime.owner, .evidence = evidence };
    }

    fn compileRegistered(runtime: *const Runtime, state: engine.State) Error!plan.Plan {
        const definition = runtime.registered.find(state.flowName) orelse return error.FlowNotRegistered;
        var compiled = try runtime.compile(definition.flow, state.payload);
        defer compiled.deinit();
        const store = runtime.host.run_store;
        var checked = try plan.verify(compiled, store.allocator, store.digest);
        errdefer checked.deinit();
        if (!std.mem.eql(u8, state.planDigest, &checked.digest.text())) return error.ExecutionIdentityConflict;
        return checked;
    }

    fn compile(runtime: *const Runtime, authored: flow.Flow, payload: Json) Error!plan.Plan {
        const host = runtime.host.run_store;
        var compiled = try authored.body(authored.context, host.allocator, host.io, host.digest, payload);
        errdefer compiled.deinit();
        if (!std.mem.eql(u8, compiled.flow, authored.tag)) return error.InvalidFlow;
        return compiled;
    }

    fn identityContext(runtime: *const Runtime) engine.Runtime {
        const host = runtime.host.run_store;
        return .{
            .allocator = host.allocator,
            .io = host.io,
            .store = host.backend,
            .actions = runtime.host.actions,
            .clock = .{ .context = host.clock.context, .now_ms = host.clock.now_ms },
            .digest = host.digest,
            .random = runtime.host.random,
            .policy = runtime.host.policy,
            .observer = runtime.host.observer,
            .lease_ms = runtime.host.lease_ms,
            .dispatch_policy = runtime.host.dispatch_policy,
        };
    }
};

fn terminal(status: engine.Status) bool {
    return status == .completed or status == .failed or status == .cancelled;
}

fn validText(value: []const u8) bool {
    return value.len != 0 and value.len <= 4096 and std.unicode.utf8ValidateSlice(value) and std.mem.indexOfScalar(u8, value, 0) == null;
}
