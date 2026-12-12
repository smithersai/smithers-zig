//! Dedicated local bearer authority for one admitted terminal binding.
const std = @import("std");
const registry = @import("terminal_registry.zig");
const route = @import("terminal_upgrade.zig");
const crypto = @import("../crypto.zig");
const auth = @import("../control/auth.zig");
const terminal = @import("../platform_node/terminal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = crypto.DigestError || error{InvalidSeatCredential};

pub const Credential = struct {
    token: []const u8,
    principal: terminal.multiplexer.Principal,
    session: registry.SessionKey,
};

pub const Configuration = struct {
    binding: registry.Binding,
    owner: Credential,
    viewer: ?Credential = null,
    expires_at_ms: u64,
};

const Grant = struct {
    digest: [32]u8,
    actor: registry.Actor,
    access: registry.BranchAccess,
};

/// Keeps the digests only. Refresh is pinned to the same exact typed scope.
pub const Policy = struct {
    binding: registry.Binding,
    clock: registry.Clock,
    digest: crypto.Digest,
    expires_at_ms: u64,
    owner: Grant,
    viewer: ?Grant,

    pub fn init(io: Io, clock: registry.Clock, digest: crypto.Digest, configuration: Configuration) Error!Policy {
        if (configuration.expires_at_ms <= clock.now(clock.context, io) or
            !std.mem.eql(u8, &configuration.owner.principal, &configuration.binding.owner))
            return error.InvalidSeatCredential;
        const owner = try checked(digest, configuration.owner, configuration.binding, .owner);
        const viewer = if (configuration.viewer) |credential| try checked(digest, credential, configuration.binding, .read) else null;
        if (viewer) |reader| {
            if (std.mem.eql(u8, &reader.actor.principal, &owner.actor.principal) or
                std.mem.eql(u8, &reader.actor.session, &owner.actor.session) or
                std.crypto.timing_safe.eql([32]u8, reader.digest, owner.digest))
                return error.InvalidSeatCredential;
        }
        return .{
            .binding = configuration.binding,
            .clock = clock,
            .digest = digest,
            .expires_at_ms = configuration.expires_at_ms,
            .owner = owner,
            .viewer = viewer,
        };
    }

    pub fn deinit(policy: *Policy) void {
        std.crypto.secureZero(u8, &policy.owner.digest);
        if (policy.viewer) |*viewer| std.crypto.secureZero(u8, &viewer.digest);
    }

    pub fn service(policy: *Policy) registry.Auth {
        return .{ .context = policy, .authenticate = authenticate, .check = check };
    }

    fn authenticate(context: ?*anyopaque, _: Allocator, io: Io, credentials: route.Credentials, deadline: u64) registry.AuthError!?registry.Actor {
        try io.checkCancel();
        const policy: *const Policy = @ptrCast(@alignCast(context orelse return null));
        const now = policy.clock.now(policy.clock.context, io);
        if (now >= deadline or now >= policy.expires_at_ms or credentials.cookie != null or
            !std.mem.eql(u8, &credentials.terminal_id, &policy.binding.terminal_id)) return null;
        const token = auth.bearerCredential(credentials.authorization orelse return null) orelse return null;
        if (!validToken(token)) return null;
        var actual = policy.digest.hash(token) catch return error.AuthorityUnavailable;
        defer std.crypto.secureZero(u8, &actual);
        if (std.crypto.timing_safe.eql([32]u8, actual, policy.owner.digest)) return policy.owner.actor;
        if (policy.viewer) |viewer| {
            if (std.crypto.timing_safe.eql([32]u8, actual, viewer.digest)) return viewer.actor;
        }
        return null;
    }

    fn check(context: ?*anyopaque, io: Io, actor: registry.Actor, binding: registry.Binding, deadline: u64) registry.AuthError!registry.AuthorityVerdict {
        try io.checkCancel();
        const policy: *const Policy = @ptrCast(@alignCast(context orelse return .unavailable));
        const now = policy.clock.now(policy.clock.context, io);
        if (now >= deadline) return .unavailable;
        if (now >= policy.expires_at_ms) return .expired;
        if (!std.meta.eql(policy.binding, binding)) return .revoked;
        const allowed = if (std.meta.eql(policy.owner.actor, actor)) policy.owner else select: {
            const viewer = policy.viewer orelse return .revoked;
            if (!std.meta.eql(viewer.actor, actor)) return .revoked;
            break :select viewer;
        };
        return .{ .allowed = .{
            .actor = allowed.actor,
            .binding = policy.binding,
            .member_or_above = true,
            .access = allowed.access,
            .server_now_ms = now,
            .session_expires_ms = policy.expires_at_ms,
            .role_verified_ms = now,
        } };
    }
};

fn checked(digest: crypto.Digest, credential: Credential, binding: registry.Binding, access: registry.BranchAccess) Error!Grant {
    if (!validToken(credential.token) or std.mem.allEqual(u8, &credential.principal, 0) or std.mem.allEqual(u8, &credential.session, 0))
        return error.InvalidSeatCredential;
    return .{
        .digest = try digest.hash(credential.token),
        .actor = .{ .principal = credential.principal, .session = credential.session, .run = binding.namespace.run },
        .access = access,
    };
}

pub fn validToken(token: []const u8) bool {
    if (token.len != 64) return false;
    for (token) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}
