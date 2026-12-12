//! Isolation and whole-directory authorization for guarded directory rename.
const std = @import("std");
const capability = @import("../capability.zig");
const grants = @import("../grant_store.zig");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Pattern = capability.CapabilityPattern;

pub const Authority = struct {
    isolation: Isolation,
    policy: PolicySource,

    pub const Isolation = struct {
        context: ?*anyopaque,
        /// Attest that this exact held root and its descendants are isolated.
        /// Namespace and mount changes from other writers must be excluded
        /// across verification and publication, including through aliases.
        check: *const fn (?*anyopaque, Allocator, Io, []const u8, Io.Dir, metadata.Identity) kernel.HostError!void,
    };
};

pub const PolicySource = struct {
    context: ?*anyopaque,
    /// Returns an owned snapshot. Use the same authenticated grant view as
    /// the host's point grant checks.
    snapshot: *const fn (?*anyopaque, Allocator, Io) kernel.HostError!grants.Policy,

    pub fn fromHost(view: *grants.HostView) PolicySource {
        return .{ .context = view, .snapshot = snapshotHost };
    }
};

fn snapshotHost(context: ?*anyopaque, allocator: Allocator, io: Io) kernel.HostError!grants.Policy {
    const host: *const grants.HostView = @ptrCast(@alignCast(context orelse return error.GrantStoreError));
    try io.checkCancel();
    return grants.Store.policy(host.view, allocator, host.ambient) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.GrantStoreError,
    };
}

pub fn authorize(allocator: Allocator, io: Io, policy_source: PolicySource, ceiling: *const capability.CapabilitySet, from: []const u8, to: []const u8) kernel.HostError!void {
    var policy = try policy_source.snapshot(policy_source.context, allocator, io);
    defer policy.deinit();
    const paths = [_][]const u8{ from, from, to };
    const actions = [_]capability.PatternAction{ .@"fs:read", .@"fs:write", .@"fs:write" };
    for (paths, actions) |path, action| {
        const pattern = try std.mem.concat(allocator, u8, &.{ path, "/**" });
        defer allocator.free(pattern);
        const content = Pattern.init(action, pattern) catch return error.PermissionDenied;
        if (!covers(ceiling.groups, content) or !covers(policy.ceiling.groups, content) or restricts(&policy.groups, content))
            return error.PermissionDenied;
    }
}

pub fn authorizeRemoval(allocator: Allocator, io: Io, source: PolicySource, path: []const u8) kernel.HostError!void {
    var policy = try source.snapshot(source.context, allocator, io);
    defer policy.deinit();
    const pattern = try std.mem.concat(allocator, u8, &.{ path, "/**" });
    defer allocator.free(pattern);
    const content = Pattern.init(.@"fs:write", pattern) catch return error.PermissionDenied;
    if (restricts(&policy.groups, content)) return error.PermissionDenied;
}

/// Smithers evaluates restrictions against potential descendants, including
/// paths that are currently absent. The last covering allow clears a
/// restriction. Only group zero can clear its own configured deny veto.
fn restricts(groups: []const []const grants.CapturedRule, content: Pattern) bool {
    var restricted = false;
    var vetoed = false;
    for (groups, 0..) |group, index| {
        for (group) |entry| {
            const rule = entry.rule;
            if (rule.effect == .allow) {
                if (!covers(entry.groups, content) or !capability.subsumes(universal(rule.pattern), content)) continue;
                restricted = false;
                if (index == 0) vetoed = false;
            } else if (capability.mayOverlap(rule.pattern, content)) {
                restricted = true;
                vetoed = vetoed or (index == 0 and rule.effect == .deny);
            }
        }
    }
    return restricted or vetoed;
}

fn covers(groups: []const capability.CapabilitySet.Group, content: Pattern) bool {
    for (groups) |group| {
        for (group) |allow| {
            if (capability.subsumes(universal(allow), content)) break;
        } else return false;
    }
    return true;
}

fn universal(pattern: Pattern) Pattern {
    if (std.mem.eql(u8, pattern.resource, "*")) return .{ .action = pattern.action, .resource = "**" };
    return pattern;
}
