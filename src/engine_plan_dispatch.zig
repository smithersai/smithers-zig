//! A measured plan-node dispatch, using the scheduler's content and ordinal namespaces.
const std = @import("std");
const capability = @import("capability.zig");
const crypto = @import("crypto.zig");
const keys = @import("keys.zig");
const plan = @import("plan.zig");
const identity = plan.dispatch_identity;
const wire = @import("plan/wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const KeyText = [keys.KeyV1.prefix.len + 64]u8;

pub const SchedulerError = Allocator.Error || Io.Cancelable || error{
    BoundaryUnavailable,
    InvalidBoundary,
    KeyUncomputable,
};
pub const scheduler_error_tag = "@smthrs/engine-store/SchedulerError";

pub const BoundaryRequest = struct {
    execution_id: []const u8,
    compiled: *const plan.Plan,
    step: *const plan.PlanNode,
    environment_digest: keys.StoredKey,
    authority: ?*const capability.CapabilitySet,
};

pub const MeasuredReads = struct {
    context: ?*anyopaque,
    /// Supplies the exact read pins for this step from the caller's captured
    /// world and settled producers. The read list lives through this turn.
    measure: *const fn (?*anyopaque, Allocator, Io, BoundaryRequest) SchedulerError![]const identity.Hermetic.Read,
};

pub const Policy = struct {
    measure: MeasuredReads,
    environment: Environment = .{},

    pub const Environment = struct {
        declared: bool = false,
        layers: []const []const u8 = &.{},
        capabilities: []const identity.EnvironmentIdentity.Capability = &.{},
    };

    /// Bind unknown composition to this execution's own identity.
    pub fn capture(policy: Policy, execution_id: []const u8) identity.EnvironmentIdentity {
        return .{
            .scope = if (policy.environment.declared) .declared else .{ .undeclared = execution_id },
            .layers = policy.environment.layers,
            .capabilities = policy.environment.capabilities,
        };
    }
};

pub const Dispatch = struct {
    key: keys.StoredKey,
    environment_digest: keys.StoredKey,
    boundary: identity.Hermetic,
};

pub fn environmentKey(allocator: Allocator, digest: crypto.Digest, environment: identity.EnvironmentIdentity) SchedulerError!keys.StoredKey {
    return identity.environmentIdentity(allocator, digest, environment) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.KeyUncomputable,
    };
}

/// Derive the dispatch identity after authority checks and before the owner publishes dispatch.
/// The dispatch's slices are borrowed from the turn arena and pinned plan.
pub fn prepare(
    arena: Allocator,
    io: Io,
    digest: crypto.Digest,
    policy: Policy,
    request: BoundaryRequest,
    results: identity.Results,
    memo: ?*identity.DigestMemo,
) SchedulerError!Dispatch {
    try io.checkCancel();
    const read_set = try policy.measure.measure(policy.measure.context, arena, io, request);
    try io.checkCancel();
    for (read_set) |read| {
        if (!plan.file_set.workspaceRelative(read.path) or read.digest.len == 0 or
            !std.unicode.utf8ValidateSlice(read.digest)) return error.InvalidBoundary;
    }
    const effects = request.step.effects;
    var writes: std.ArrayList(plan.file_set.Entry) = .empty;
    for (effects.writes) |declaration| {
        var inline_entry: [1]plan.file_set.Entry = undefined;
        try writes.appendSlice(arena, declaration.expand(&inline_entry));
    }
    const boundary: identity.Hermetic = .{
        .read_set = read_set,
        .write_set = writes.items,
        .removes = effects.removes,
        .boundary_mode = effects.boundary_mode,
    };
    const key = if (request.step.material.kind == .sealed)
        identity.derive(arena, digest, .{
            .draft = request.step.declaration(),
            .results = results,
            .hermetic = boundary,
            .environment = policy.capture(request.execution_id),
            .digest_memo = memo,
        })
    else
        ordinalKey(arena, digest, request.execution_id, request.compiled.plan_id, request.step);
    return .{
        .key = key catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            else => return error.KeyUncomputable,
        },
        .environment_digest = request.environment_digest,
        .boundary = boundary,
    };
}

fn ordinalKey(arena: Allocator, digest: crypto.Digest, execution_id: []const u8, plan_id: []const u8, step: *const plan.PlanNode) keys.KeyDerivationError!keys.StoredKey {
    const parent = try std.json.Stringify.valueAlloc(arena, [4][]const u8{ "plan-node/v1", plan_id, step.id, &step.key.text() }, .{});
    const fields = try wire.object(arena, &.{
        .{ .name = "kind", .value = wire.str("ordinal") },
        .{ .name = "runId", .value = wire.str(execution_id) },
        .{ .name = "parentScope", .value = wire.str(parent) },
        .{ .name = "ordinal", .value = .{ .integer = 0 } },
        .{ .name = "tier", .value = wire.str(@tagName(step.material.kind)) },
    });
    return keys.deriveKey(arena, digest, fields);
}

test "nonsealed plan node uses pinned run-local structural ordinal key" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const node: plan.PlanNode = .{
        .id = "second",
        .kind = .step,
        .key = .{ .hash = @splat('a') },
        .material = .{ .kind = .irreversible, .body = .null },
        .effects = .{},
        .depends_on = &.{},
        .conflicts = &.{},
        .strategy = .serialize,
        .runtime = .@"delay-rebase",
        .priority = 0,
        .generation = 0,
    };
    const key = try ordinalKey(arena, .standard, "run-a", "plan", &node);
    try std.testing.expectEqualStrings("key1_1b3e771963a17f4e9035a61cffdbdde6d975ea7a6d8cc9569b462093866adad1", &key.text());
    try std.testing.expect(!std.mem.eql(u8, &key.hash, &(try ordinalKey(arena, .standard, "run-b", "plan", &node)).hash));
}
