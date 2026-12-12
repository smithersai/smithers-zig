//! Default durable retry admission for the pinned FlowEngine dispatcher.
const std = @import("std");
const fault = @import("flow_fault.zig");
const plan = @import("plan.zig");
const retry = @import("retry_policy.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || Io.Cancelable || error{InvalidRetryDeclaration};

pub const Declaration = struct {
    idempotency_key: bool = false,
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
        const declared = try defaults.declaration(defaults.context, allocator, io, node) orelse return .disabled;
        if (!declared.repeatable(node.material.kind)) return .disabled;
        return .{ .transient = defaults.faults };
    }
};

pub const Choice = union(enum) {
    disabled,
    configured: retry.RetryPolicy,
    transient: *fault.Registry,

    pub fn decide(choice: Choice, attempt: u64, failure: std.json.Value, elapsed_ms: f64, random: std.Random) Io.Cancelable!retry.RetryDecision {
        const policy = switch (choice) {
            .disabled => return .{ .give_up = .non_retryable },
            .configured => |value| value,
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
