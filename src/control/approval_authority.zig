//! Host-owned approval delegation, independent of workflow permissions.
const std = @import("std");
const json = @import("../rpc/json.zig");
const protocol = @import("protocol.zig");
const plan_store = @import("../plan_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || Io.Cancelable || error{ Unauthorized, PersistenceError };
pub const ConfigError = Allocator.Error || error{InvalidInput};

pub const Scope = plan_store.Scope;
pub const Decision = enum { approved, denied };
pub const NodeTarget = struct { run_id: []const u8, request_id: []const u8, digest: []const u8, envelope: json.Json };
pub const Target = union(enum) {
    Plan: struct { plan_id: []const u8, digest: []const u8, envelope: json.Json },
    Node: NodeTarget,
};

pub const Request = struct {
    principal: protocol.Principal,
    target: Target,
    decision: Decision,
    scope: Scope,
};

pub const Proof = struct {
    context: ?*anyopaque,
    verify: *const fn (?*anyopaque, Allocator, Io, []const u8, Request) Error!void,
};

pub const FlowLookup = struct {
    context: ?*anyopaque,
    /// The host reads trusted target metadata in the caller's transaction.
    flow: *const fn (?*anyopaque, Allocator, Io) Error!?[]const u8,
};

pub const Service = struct {
    context: ?*const anyopaque,
    authorize: *const fn (?*const anyopaque, Allocator, Io, Request, ?FlowLookup) Error!void,

    pub const local: Service = .{ .context = null, .authorize = authorizeLocal };

    fn authorizeLocal(_: ?*const anyopaque, _: Allocator, io: Io, request: Request, _: ?FlowLookup) Error!void {
        try io.checkCancel();
        const actor = request.principal.actor;
        if (!std.mem.eql(u8, actor.id, "local") or !std.mem.eql(u8, actor.kind, "operator")) return error.Unauthorized;
    }
};

pub const Delegation = struct {
    principal: protocol.Actor,
    scopes: []const Scope,
    targets: []const std.meta.Tag(Target),
    flow_id: ?[]const u8 = null,
    wait_name: ?[]const u8 = null,
    required_proof: ?[]const u8 = null,
};

pub const Policy = struct {
    arena: std.heap.ArenaAllocator,
    entries: []const Entry,
    proof: ?Proof,

    pub fn init(allocator: Allocator, delegations: []const Delegation, proof: ?Proof) ConfigError!Policy {
        if (delegations.len > 1024) return error.InvalidInput;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        const entries = try owned.alloc(Entry, delegations.len);
        for (delegations, entries) |delegation, *entry| {
            const actor = delegation.principal;
            if (!valid(actor.id) or !valid(actor.kind) or std.mem.eql(u8, actor.kind, "agent") or
                delegation.scopes.len == 0 or delegation.scopes.len > 3 or
                delegation.targets.len == 0 or delegation.targets.len > 2)
                return error.InvalidInput;
            entry.* = .{
                .principal = .{ .id = try owned.dupe(u8, actor.id), .kind = try owned.dupe(u8, actor.kind) },
                .scopes = .initMany(delegation.scopes),
                .targets = .initMany(delegation.targets),
                .flow_id = try copy(owned, delegation.flow_id),
                .wait_name = try copy(owned, delegation.wait_name),
                .required_proof = try copy(owned, delegation.required_proof),
            };
        }
        return .{ .arena = arena, .entries = entries, .proof = proof };
    }

    pub fn deinit(policy: *Policy) void {
        policy.arena.deinit();
        policy.* = undefined;
    }

    pub fn service(policy: *const Policy) Service {
        return .{ .context = policy, .authorize = authorize };
    }

    fn authorize(context: ?*const anyopaque, allocator: Allocator, io: Io, request: Request, lookup: ?FlowLookup) Error!void {
        try io.checkCancel();
        const policy: *const Policy = @ptrCast(@alignCast(context orelse return error.Unauthorized));
        var needs_flow = false;
        for (policy.entries) |entry| {
            if (entry.matches(request) and entry.flow_id != null) {
                needs_flow = true;
                break;
            }
        }
        const flow = if (needs_flow) if (lookup) |port| try port.flow(port.context, allocator, io) else null else null;
        for (policy.entries) |entry| {
            if (!entry.matches(request)) continue;
            if (entry.flow_id) |name| {
                if (!std.mem.eql(u8, name, flow orelse continue)) continue;
            }
            if (entry.required_proof) |requirement| {
                const proof = policy.proof orelse continue;
                proof.verify(proof.context, allocator, io, requirement, request) catch |err| switch (err) {
                    error.Unauthorized => continue,
                    else => return err,
                };
            }
            return;
        }
        return error.Unauthorized;
    }
};

const Entry = struct {
    principal: protocol.Actor,
    scopes: std.EnumSet(Scope),
    targets: std.EnumSet(std.meta.Tag(Target)),
    flow_id: ?[]const u8,
    wait_name: ?[]const u8,
    required_proof: ?[]const u8,

    fn matches(entry: Entry, request: Request) bool {
        const actor = request.principal.actor;
        if (!std.mem.eql(u8, actor.id, entry.principal.id) or !std.mem.eql(u8, actor.kind, entry.principal.kind))
            return false;
        if (!entry.targets.contains(std.meta.activeTag(request.target))) return false;
        if (request.decision == .approved and !entry.scopes.contains(request.scope)) return false;
        if (entry.wait_name) |name| {
            if (request.target != .Node or !std.mem.eql(u8, request.target.Node.request_id, name)) return false;
        }
        return true;
    }
};

fn valid(value: []const u8) bool {
    const count = json.utf16Length(value) orelse return false;
    return count != 0 and count <= 1024;
}

fn copy(allocator: Allocator, value: ?[]const u8) ConfigError!?[]const u8 {
    const text = value orelse return null;
    if (!valid(text)) return error.InvalidInput;
    return try allocator.dupe(u8, text);
}

test "approval authority binds exact actor scope wait and proof without combining delegations" {
    const Fixture = struct {
        lookup: usize = 0,
        proofs: usize = 0,

        fn flow(context: ?*anyopaque, _: Allocator, _: Io) Error!?[]const u8 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.lookup += 1;
            return "fixture-flow";
        }
        fn verify(context: ?*anyopaque, _: Allocator, _: Io, requirement: []const u8, request: Request) Error!void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.proofs += 1;
            if (std.mem.eql(u8, requirement, "first")) return error.Unauthorized;
            if (request.target != .Node or !std.mem.eql(u8, request.target.Node.digest, "fixture-digest")) return error.Unauthorized;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const actor: protocol.Actor = .{ .id = "fixture", .kind = "human" };
    var fixture: Fixture = .{};
    var policy = try Policy.init(allocator, &.{
        .{ .principal = actor, .scopes = &.{.once}, .targets = &.{.Plan} },
        .{ .principal = actor, .scopes = &.{.run}, .targets = &.{.Node}, .flow_id = "fixture-flow", .wait_name = "review", .required_proof = "first" },
        .{ .principal = actor, .scopes = &.{.run}, .targets = &.{.Node}, .flow_id = "fixture-flow", .wait_name = "review", .required_proof = "second" },
    }, .{ .context = &fixture, .verify = Fixture.verify });
    defer policy.deinit();
    const authority = policy.service();
    const lookup: FlowLookup = .{ .context = &fixture, .flow = Fixture.flow };
    var request: Request = .{
        .principal = .{ .actor = actor, .stamped_at = 0 },
        .target = .{ .Plan = .{ .plan_id = "fixture", .digest = "fixture-digest", .envelope = .null } },
        .decision = .approved,
        .scope = .run,
    };
    try std.testing.expectError(error.Unauthorized, authority.authorize(authority.context, allocator, io, request, lookup));
    try std.testing.expectEqual(@as(usize, 0), fixture.lookup);
    request.decision = .denied;
    try authority.authorize(authority.context, allocator, io, request, lookup);
    request.decision = .approved;
    request.target = .{ .Node = .{ .run_id = "fixture", .request_id = "review", .digest = "fixture-digest", .envelope = .null } };
    try authority.authorize(authority.context, allocator, io, request, lookup);
    try std.testing.expectEqual(@as(usize, 1), fixture.lookup);
    try std.testing.expectEqual(@as(usize, 2), fixture.proofs);
    request.target.Node.request_id = "foreign";
    try std.testing.expectError(error.Unauthorized, authority.authorize(authority.context, allocator, io, request, lookup));
    try std.testing.expectEqual(@as(usize, 1), fixture.lookup);
    request.principal.actor.kind = "operator";
    try std.testing.expectError(error.Unauthorized, Service.local.authorize(null, allocator, io, request, null));
    request.principal.actor.id = "local";
    try Service.local.authorize(null, allocator, io, request, null);
    try std.testing.expectError(error.InvalidInput, Policy.init(allocator, &.{.{
        .principal = .{ .id = "fixture", .kind = "agent" },
        .scopes = &.{.once},
        .targets = &.{.Plan},
    }}, null));
}
