//! Durable retry policy selection for the pinned FlowEngine dispatcher.
const std = @import("std");
const bounds = @import("action_bounds.zig");
const action_key = @import("action_key.zig");
const replay = @import("action_replay.zig");
const fault = @import("flow_fault.zig");
const plan = @import("plan.zig");
const retry = @import("retry_policy.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || bounds.Error || error{InvalidRetryDeclaration};

pub const IrreversibleRetryRequiresIdempotencyKey = struct {
    pub const tag = "@smthrs/flow/IrreversibleRetryRequiresIdempotencyKey";
    pub const code = "irreversible_retry_requires_idempotency_key";

    action_name: []const u8,
    attempt: u64,

    pub fn wire(refusal: @This(), allocator: Allocator) Error!std.json.Value {
        if (refusal.attempt > (1 << 53) - 1) return error.InvalidRetryDeclaration;
        var fields: std.json.ObjectMap = .empty;
        errdefer fields.deinit(allocator);
        try fields.put(allocator, "_tag", .{ .string = tag });
        try fields.put(allocator, "code", .{ .string = code });
        try fields.put(allocator, "actionName", .{ .string = refusal.action_name });
        try fields.put(allocator, "attempt", .{ .integer = @intCast(refusal.attempt) });
        return .{ .object = fields };
    }
};

pub const Declaration = struct {
    action_name: ?[]const u8 = null,
    idempotency_key: bool = false,
    configured_policy: ?retry.RetryPolicy = null,
    bounds: bounds.Bounds = .{},
    invocation: ?action_key.ActionIdentity = null,
    outcome_codec: ?replay.Codec = null,
    /// Null means the action did not declare an effect envelope.
    writes: ?usize = null,

    pub fn repeatable(declaration: Declaration, tier: plan.Tier) bool {
        if (declaration.idempotency_key) return true;
        if (tier == .irreversible) return false;
        return declaration.writes == 0;
    }
};

pub const Defaults = struct {
    faults: *fault.Registry,
    context: ?*anyopaque,
    /// Resolve the pinned declaration before dispatching a potentially paid action.
    declaration: *const fn (?*anyopaque, Allocator, Io, *const plan.PlanNode) Error!?Declaration,

    pub fn select(defaults: Defaults, allocator: Allocator, io: Io, node: *const plan.PlanNode) Error!Choice {
        return (try defaults.resolve(allocator, io, node)).choice;
    }

    pub fn resolve(defaults: Defaults, allocator: Allocator, io: Io, node: *const plan.PlanNode) Error!Selection {
        const declared = try defaults.declaration(defaults.context, allocator, io, node) orelse return .{ .choice = .disabled };
        if (declared.configured_policy) |policy| policy.validate() catch return error.InvalidRetryDeclaration;
        try declared.bounds.validate();
        return .{
            .choice = defaults.policyFor(declared, node),
            .name = declared.action_name,
            .bounds = declared.bounds,
            .invocation = declared.invocation,
            .outcome_codec = declared.outcome_codec,
        };
    }

    fn policyFor(defaults: Defaults, declared: Declaration, node: *const plan.PlanNode) Choice {
        if (node.material.kind == .irreversible and !declared.idempotency_key) return .{
            .unkeyed_irreversible = .{
                .name = declared.action_name orelse node.id,
                .policy = declared.configured_policy,
            },
        };
        if (declared.configured_policy) |policy| return .{ .configured = policy };
        if (!declared.repeatable(node.material.kind)) return .disabled;
        return .{ .transient = defaults.faults };
    }
};

pub const Selection = struct {
    choice: Choice,
    name: ?[]const u8 = null,
    bounds: bounds.Bounds = .{},
    invocation: ?action_key.ActionIdentity = null,
    outcome_codec: ?replay.Codec = null,
};

pub const Choice = union(enum) {
    disabled,
    configured: retry.RetryPolicy,
    transient: *fault.Registry,
    unkeyed_irreversible: struct { name: []const u8, policy: ?retry.RetryPolicy },

    pub fn refusal(choice: Choice, attempt: u64) ?IrreversibleRetryRequiresIdempotencyKey {
        if (attempt <= 1 or choice != .unkeyed_irreversible) return null;
        return .{ .action_name = choice.unkeyed_irreversible.name, .attempt = attempt };
    }

    pub fn decide(choice: Choice, attempt: u64, failure: std.json.Value, elapsed_ms: f64, random: std.Random) Io.Cancelable!retry.RetryDecision {
        const policy = switch (choice) {
            .disabled => return .{ .give_up = .non_retryable },
            .configured => |value| value,
            .unkeyed_irreversible => |value| value.policy orelse return .{ .give_up = .non_retryable },
            .transient => |registry| typed: {
                if (try registry.classOf(.{ .json = failure }) != .infra) return .{ .give_up = .non_retryable };
                break :typed retry.transient;
            },
        };
        return policy.decideWithRandom(attempt, retry.Failure.fromJson(failure), elapsed_ms, random);
    }
};

test "default action retries require a key or a read-only envelope and reject unkeyed irreversible actions" {
    try std.testing.expect(!(Declaration{}).repeatable(.sealed));
    try std.testing.expect(!(Declaration{ .writes = 1 }).repeatable(.sealed));
    try std.testing.expect((Declaration{ .writes = 0 }).repeatable(.sealed));
    try std.testing.expect(!(Declaration{ .writes = 0 }).repeatable(.irreversible));
    try std.testing.expect((Declaration{ .idempotency_key = true }).repeatable(.irreversible));
}

test {
    _ = @import("engine_retry_conformance.zig");
}
