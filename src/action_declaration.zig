//! Native ActionCall key material and version-checked typed bindings.
const std = @import("std");
const canonical = @import("canonical.zig");
const effects = @import("action_implementations.zig");
const action_plan = @import("action_plan.zig");
const action_payload = @import("action_payload.zig");
pub const Key = @import("action_key.zig");
pub const Context = @import("action_context.zig");
pub const UncanonicalIdempotencyKey = Key.UncanonicalIdempotencyKey;
pub const AttemptBounds = @import("action_bounds.zig");
pub const AttemptTimedOut = AttemptBounds.AttemptTimedOut;
pub const InterruptRetry = @import("action_infra_interrupt.zig");
pub const InfraInterrupt = InterruptRetry.InfraInterrupt;
pub const InfraInterruptRetriesExhausted = InterruptRetry.InfraInterruptRetriesExhausted;
const engine = @import("engine.zig");
const fault = @import("flow_fault.zig");
const plan = @import("plan.zig");
const retry_policy = @import("retry_policy.zig");
const scoped = @import("scope.zig");
const wire = @import("plan/wire.zig");
pub const RetryOrdinals = @import("action_ordinals.zig");
pub const Retry = @import("action_retry.zig");
pub const retry = Retry.retry;
pub const IrreversibleRetryRequiresIdempotencyKey = engine.action_retry.IrreversibleRetryRequiresIdempotencyKey;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = effects.Error || error{ InvalidActionDeclaration, ImplementationVersionMismatch };
pub const version_mismatch_tag = "@smthrs/flow/Action/ImplementationVersionMismatch";

pub const Codec = struct {
    identity: Json,
    context: ?*anyopaque,
    apply: *const fn (?*anyopaque, Allocator, Io, Json) engine.RuntimeError!Json,
    /// The success codec revalidates persisted values against its decoder.
    validate_recorded: ?*const fn (?*anyopaque, Allocator, Io, Json) engine.RuntimeError!void = null,
};

pub const Declaration = struct {
    name: []const u8,
    implementation_version: ?[]const u8 = null,
    tier: plan.Tier = .sealed,
    has_idempotency_key: bool = false,
    idempotency_key: ?Key.IdempotencyKey = null,
    retry_policy: ?retry_policy.RetryPolicy = null,
    bounds: AttemptBounds.Bounds = .{},
    interrupt_retry_policy: ?InterruptRetry.Policy = null,
    nondeterministic: bool = false,
    payload: Codec,
    success: Codec,
    failure: Codec,
    capabilities: []const []const u8 = &.{},
    effects: plan.NodeEffects = .{},
    has_effect_envelope: bool = false,
    placement: ?Json = null,

    pub fn keyed(declaration: Declaration) bool {
        return declaration.idempotency_key != null or declaration.has_idempotency_key;
    }

    pub fn identity(declaration: Declaration) Key.ActionIdentity {
        return .{
            .name = declaration.name,
            .tier = declaration.tier,
            .idempotency_key = declaration.idempotency_key,
            .implementation_version = declaration.implementation_version,
            .nondeterministic = declaration.nondeterministic,
            .schemas = .{ .current = .{ .success = declaration.success.identity, .failure = declaration.failure.identity } },
        };
    }

    /// The caller's plan arena owns the compiled declaration and its inputs.
    pub fn call(declaration: Declaration, arena: Allocator, id: []const u8, payload: Json) Error!plan.NodeDraft {
        const inputs = try arena.alloc(plan.InputRef, 1);
        inputs[0] = .{ .literal = payload };
        return declaration.callWithInputs(arena, id, inputs);
    }

    pub fn callPayload(declaration: Declaration, arena: Allocator, io: Io, id: []const u8, payload: action_payload.Payload, barriers: []const plan.InputRef) (Error || action_payload.Error)!plan.NodeDraft {
        const inputs = try action_payload.lower(arena, io, payload, barriers);
        return declaration.callWithInputs(arena, id, inputs);
    }

    /// Inputs follow the pinned Graph order: the payload literal first, then
    /// references and barriers supplied by the authoring graph.
    pub fn callWithInputs(declaration: Declaration, arena: Allocator, id: []const u8, inputs: []const plan.InputRef) Error!plan.NodeDraft {
        try declaration.validate();
        if (inputs.len == 0 or inputs[0] != .literal) return error.InvalidActionDeclaration;
        const capabilities = try arena.dupe([]const u8, declaration.capabilities);
        std.mem.sort([]const u8, capabilities, {}, utf16Order);
        return .{
            .id = id,
            .material = .{
                .kind = declaration.tier,
                .body = try declaration.body(arena, capabilities),
                .inputs = inputs,
                .capabilities = capabilities,
                .placement = declaration.placement,
                .nondeterministic = declaration.nondeterministic,
            },
            .effects = declaration.effects,
        };
    }

    fn validate(declaration: Declaration) Error!void {
        if (declaration.name.len == 0 or !std.unicode.utf8ValidateSlice(declaration.name)) return error.InvalidActionDeclaration;
        if (declaration.retry_policy) |policy| policy.validate() catch return error.InvalidActionDeclaration;
        declaration.bounds.validate() catch return error.InvalidActionDeclaration;
        if (declaration.interrupt_retry_policy) |policy| if (!policy.valid()) return error.InvalidActionDeclaration;
        if (declaration.implementation_version) |version| {
            if (version.len == 0 or !std.unicode.utf8ValidateSlice(version)) return error.InvalidActionDeclaration;
        }
    }

    fn body(declaration: Declaration, arena: Allocator, capabilities: []const []const u8) Allocator.Error!Json {
        var schema = try wire.object(arena, &.{
            .{ .name = "payload", .value = declaration.payload.identity },
            .{ .name = "success", .value = declaration.success.identity },
            .{ .name = "error", .value = declaration.failure.identity },
        });
        if (capabilities.len != 0) try schema.object.put(arena, "capabilities", try wire.strings(arena, capabilities));
        if (declaration.implementation_version) |version| {
            try schema.object.put(arena, "implementationVersion", wire.str(version));
        }
        return wire.object(arena, &.{
            .{ .name = "_tag", .value = wire.str("ActionCall") },
            .{ .name = "action", .value = wire.str(declaration.name) },
            .{ .name = "tier", .value = wire.str(@tagName(declaration.tier)) },
            .{ .name = "declaration", .value = schema },
        });
    }
};

fn utf16Order(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}

/// The declaration table is independent of the scoped implementation table.
pub const Catalog = struct {
    items: []const Declaration,

    pub fn declarations(catalog: *Catalog) action_plan.Declarations {
        return .{ .context = catalog, .declaration = read };
    }

    pub fn transientRetries(catalog: *Catalog, faults: *fault.Registry) engine.action_retry.Defaults {
        return .{ .faults = faults, .context = catalog, .declaration = retryDeclaration };
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, node: *const plan.PlanNode) action_plan.Error!?action_plan.Declaration {
        const selected = (try find(context, allocator, io, node)) orelse return null;
        return .{
            .action = selected.name,
            .implementation_version = selected.implementation_version,
            .has_idempotency_key = selected.keyed(),
        };
    }

    fn retryDeclaration(context: ?*anyopaque, allocator: Allocator, io: Io, node: *const plan.PlanNode) engine.action_retry.Error!?engine.action_retry.Declaration {
        const selected = (find(context, allocator, io, node) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            else => return error.InvalidRetryDeclaration,
        }) orelse return null;
        const writes = selected.effects.writes.len +| if (selected.effects.removes) |paths| paths.len else 0;
        return .{
            .action_name = selected.name,
            .idempotency_key = selected.keyed(),
            .configured_policy = selected.retry_policy,
            .bounds = selected.bounds,
            .invocation = if (selected.idempotency_key != null or !selected.has_idempotency_key) selected.identity() else null,
            .outcome_codec = if (selected.success.validate_recorded) |validate| .{ .context = selected.success.context, .validate = validate } else null,
            .writes = if (selected.has_effect_envelope) writes else null,
        };
    }

    fn find(context: ?*anyopaque, allocator: Allocator, io: Io, node: *const plan.PlanNode) action_plan.Error!?Declaration {
        const catalog: *const Catalog = @ptrCast(@alignCast(context orelse return error.IncompleteGraph));
        try io.checkCancel();
        const body = node.material.body;
        if (body != .object or !fieldEquals(body.object, "_tag", "ActionCall")) return null;
        const name = body.object.get("action") orelse return error.IncompleteGraph;
        if (name != .string) return error.IncompleteGraph;
        var match: ?Declaration = null;
        for (catalog.items) |candidate| {
            if (!std.mem.eql(u8, candidate.name, name.string)) continue;
            if (!(matches(allocator, candidate, node) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.IncompleteGraph,
            })) continue;
            if (match != null) return error.IncompleteGraph;
            match = candidate;
        }
        return match orelse error.IncompleteGraph;
    }
};

pub const Invocation = struct { action: engine.ActionRequest, payload: Json };
pub const Handler = struct {
    context: ?*anyopaque,
    assemble: *const fn (?*anyopaque, Allocator, Io, engine.ActionRequest) engine.RuntimeError!Json = literal,
    execute: *const fn (?*anyopaque, Allocator, Io, Invocation) engine.RuntimeError!engine.ActionOutcome,
};

/// Close all registration scopes before destroying the bound handler.
pub const Binding = struct {
    declaration: Declaration,
    handler: Handler,
    implementation: effects.Implementation,

    pub fn init(allocator: Allocator, declaration: Declaration, handler: Handler, version: ?[]const u8) Error!*Binding {
        try declaration.validate();
        if (!optionalEqual(declaration.implementation_version, version)) return error.ImplementationVersionMismatch;
        const binding = try allocator.create(Binding);
        binding.* = .{
            .declaration = declaration,
            .handler = handler,
            .implementation = .{
                .name = declaration.name,
                .implementation_version = version,
                .actions = .{ .context = binding, .run = dispatch },
            },
        };
        return binding;
    }

    pub fn deinit(binding: *Binding, allocator: Allocator) void {
        allocator.destroy(binding);
    }

    pub fn register(binding: *Binding, registry: *effects.Registry, scope: *scoped.Scope, override: bool) Error!void {
        return registry.add(scope, &binding.implementation, override);
    }

    /// The execution allocator owns every payload and encoded outcome returned by the handler.
    fn dispatch(context: ?*anyopaque, arena: Allocator, io: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const binding: *const Binding = @ptrCast(@alignCast(context orelse return error.UnresolvedAction));
        try io.checkCancel();
        const declaration = binding.declaration;
        if (!(matches(arena, declaration, request.step) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ExecutionIdentityConflict,
        })) return error.ExecutionIdentityConflict;
        const handler = binding.handler;
        const assembled = try handler.assemble(handler.context, arena, io, request);
        const payload = try declaration.payload.apply(declaration.payload.context, arena, io, assembled);
        const invocation: Invocation = .{ .action = request, .payload = payload };
        const outcome = if (declaration.interrupt_retry_policy) |policy|
            try InterruptRetry.run(arena, io, declaration.name, policy, handler.execute, handler.context, invocation)
        else
            try handler.execute(handler.context, arena, io, invocation);
        return switch (outcome) {
            .success => |value| .{ .success = try declaration.success.apply(declaration.success.context, arena, io, value) },
            .failure => |value| .{ .failure = try declaration.failure.apply(declaration.failure.context, arena, io, value) },
            .defect => |value| .{ .defect = value },
            .park => |notice| .{ .park = notice },
        };
    }
};

fn matches(allocator: Allocator, declaration: Declaration, node: *const plan.PlanNode) canonical.CanonicalError!bool {
    if (declaration.tier != node.material.kind or declaration.nondeterministic != node.material.nondeterministic)
        return false;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const capabilities = try arena.dupe([]const u8, declaration.capabilities);
    std.mem.sort([]const u8, capabilities, {}, utf16Order);
    const expected = try declaration.body(arena, capabilities);
    const wanted = try canonical.serialize(arena, expected);
    const stored = try canonical.serialize(arena, node.material.body);
    return std.mem.eql(u8, wanted, stored);
}

fn fieldEquals(fields: std.json.ObjectMap, key: []const u8, expected: []const u8) bool {
    const value = fields.get(key) orelse return false;
    return value == .string and std.mem.eql(u8, value.string, expected);
}

fn optionalEqual(left: ?[]const u8, right: ?[]const u8) bool {
    if (left) |value| return std.mem.eql(u8, value, right orelse return false);
    return right == null;
}

fn literal(_: ?*anyopaque, _: Allocator, _: Io, request: engine.ActionRequest) engine.RuntimeError!Json {
    if (request.input.len != 1 or request.step.material.inputs.len != 1 or request.step.material.inputs[0] != .literal)
        return error.ActionDispatchFailed;
    return request.input[0] orelse error.ActionDispatchFailed;
}

test {
    _ = Key;
    _ = InterruptRetry;
    _ = RetryOrdinals;
    _ = Retry;
}

test "declared action code is version pinned and codecs surround the registered handler" {
    const Fixture = struct {
        calls: usize = 0,

        fn decode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            if (value != .integer or value.integer != 3) return error.ActionDispatchFailed;
            return .{ .integer = 4 };
        }

        fn encode(_: ?*anyopaque, _: Allocator, _: Io, value: Json) engine.RuntimeError!Json {
            if (value != .integer or value.integer != 4) return error.ActionDispatchFailed;
            return .{ .integer = 5 };
        }

        fn execute(context: ?*anyopaque, _: Allocator, _: Io, request: Invocation) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
            fixture.calls += 1;
            return .{ .success = request.payload };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    const document = try std.json.parseFromSlice(Json, allocator, "{\"type\":\"integer\"}", .{});
    defer document.deinit();
    var draft_arena: std.heap.ArenaAllocator = .init(allocator);
    defer draft_arena.deinit();
    const definition: Declaration = .{
        .name = "fixture/value",
        .implementation_version = "v2",
        .payload = .{ .identity = document.value, .context = null, .apply = Fixture.decode },
        .success = .{ .identity = document.value, .context = null, .apply = Fixture.encode },
        .failure = .{ .identity = .{ .bool = false }, .context = null, .apply = Fixture.encode },
    };
    const handler: Handler = .{ .context = &fixture, .execute = Fixture.execute };
    try std.testing.expectError(error.ImplementationVersionMismatch, Binding.init(allocator, definition, handler, "v1"));
    const binding = try Binding.init(allocator, definition, handler, "v2");
    defer binding.deinit(allocator);
    var registry = effects.Registry.init(allocator, io);
    defer registry.deinit() catch |err| std.log.err("Closing declaration test registry failed {t}", .{err});
    var owner = scoped.Scope.init(allocator, io, .sequential);
    defer {
        var report = owner.close(.success);
        report.deinit();
    }
    try binding.register(&registry, &owner, false);
    const draft = try definition.call(draft_arena.allocator(), "typed", .{ .integer = 3 });
    var compiled = try plan.compile(allocator, .standard, .{ .plan_id = "declaration", .flow = "f", .nodes = &.{draft} });
    defer compiled.deinit();
    var catalog: Catalog = .{ .items = &.{definition} };
    var prepared = try action_plan.prepare(allocator, io, &registry, compiled, catalog.declarations(), null, null);
    defer prepared.deinit();
    const actions = prepared.actions();
    var request: engine.ActionRequest = .{
        .execution_id = "run",
        .step = &compiled.nodes[0],
        .payload = .null,
        .lease_until_ms = 1000,
        .attempt = 1,
        .input = &.{.{ .string = "3" }},
        .resume_value = null,
    };
    try std.testing.expectError(error.ActionDispatchFailed, actions.run(actions.context, draft_arena.allocator(), io, request));
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    request.input = &.{.{ .integer = 3 }};
    const outcome = try actions.run(actions.context, draft_arena.allocator(), io, request);
    try std.testing.expectEqual(@as(i64, 5), outcome.success.integer);
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);

    var other = definition;
    other.implementation_version = "v3";
    const changed = try other.call(draft_arena.allocator(), "typed", .{ .integer = 3 });
    var updated = try plan.compile(allocator, .standard, .{ .plan_id = "declaration", .flow = "f", .nodes = &.{changed} });
    defer updated.deinit();
    try std.testing.expect(!std.mem.eql(u8, &compiled.nodes[0].key.hash, &updated.nodes[0].key.hash));
}
