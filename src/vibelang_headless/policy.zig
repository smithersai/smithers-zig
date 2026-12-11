//! Pure authorization decisions from the factory and mythical-history machines.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Role = enum { viewer, new, community, contributor, maintainer };
pub const RoleGrant = struct { id: []const u8, role: Role, blocked: bool };
pub const Action = enum { read, ask, tour, people, issue, comment, vip, action, sandbox, triage, merge, settings, roles, wiki };
pub const HistoryAction = enum { show, append, retell, start, note, approve, fold, @"export" };
pub const Principal = struct { role: Role, name: []const u8, agent: bool };
pub const Denied = struct { action: Action, least: Role };

pub fn roleOf(grants: []const RoleGrant, id: []const u8) Role {
    if (id.len == 0) return .viewer;
    for (grants) |grant| {
        if (std.mem.eql(u8, grant.id, id)) return grant.role;
    }
    return .new;
}

pub fn leastRole(action: Action) Role {
    return switch (action) {
        .read, .ask, .tour => .viewer,
        .people, .issue, .comment => .new,
        .vip => .community,
        .action, .sandbox, .triage, .wiki => .contributor,
        .merge, .settings, .roles => .maintainer,
    };
}

pub fn may(role: Role, action: Action) bool {
    return @backingInt(role) >= @backingInt(leastRole(action));
}

pub fn authorize(grants: []const RoleGrant, actor: []const u8, action: Action) ?Denied {
    if (may(roleOf(grants, actor), action)) return null;
    return .{ .action = action, .least = leastRole(action) };
}

pub fn historyMay(principal: Principal, action: HistoryAction) bool {
    const least: Role = switch (action) {
        .show => .viewer,
        .append, .start, .note => .contributor,
        .retell => .maintainer,
        .approve, .fold, .@"export" => if (principal.agent) return false else .maintainer,
    };
    return @backingInt(principal.role) >= @backingInt(least);
}

/// Returns an owned label from host-authenticated identity fields.
pub fn postLabel(allocator: Allocator, id: []const u8, login: []const u8, agent: bool, guest: []const u8) Allocator.Error![]u8 {
    if (id.len == 0) return allocator.dupe(u8, guest);
    if (agent) return std.mem.concat(allocator, u8, &.{ login, " (agent)" });
    return allocator.dupe(u8, login);
}
