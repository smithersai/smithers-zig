//! Explicitly injected ceilings. A child owns a snapshot of the parent's
//! authority intersected with its additional restrictions.
const std = @import("std");
const capability = @import("../capability.zig");
const resource = @import("resource.zig");

pub const CapabilitySet = struct {
    arena: std.heap.ArenaAllocator,
    groups: []const Group,

    pub const Group = []const capability.CapabilityPattern;
    pub const Error = std.mem.Allocator.Error || capability.ResourceError;

    pub fn fromPatterns(allocator: std.mem.Allocator, patterns: Group) Error!CapabilitySet {
        return fromGroups(allocator, &.{patterns});
    }

    /// Each group is any-of. All groups must match. No groups is unrestricted;
    /// an empty group is deny all. Copies the input groups and resource text.
    pub fn fromGroups(allocator: std.mem.Allocator, groups: []const Group) Error!CapabilitySet {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        const copy = try scratch.alloc(Group, groups.len);
        var deny = false;
        for (groups, copy) |group, *slot| {
            slot.* = try normalizeGroup(scratch, group);
            deny = deny or group.len == 0;
        }
        std.mem.sortUnstable(Group, copy, {}, groupLessThan);
        var unique: usize = 0;
        for (copy) |group| {
            if (unique != 0 and compareGroup(copy[unique - 1], group) == .eq) continue;
            copy[unique] = group;
            unique += 1;
        }
        return .{ .arena = arena, .groups = if (deny) &.{&.{}} else copy[0..unique] };
    }

    pub fn deinit(set: *CapabilitySet) void {
        set.arena.deinit();
        // The moved-out/deinitialized value fails closed if it is reused.
        set.groups = &.{&.{}};
    }

    pub fn allows(set: *const CapabilitySet, request: capability.Capability) bool {
        _ = capability.Capability.init(request.action, request.resource) catch return false;
        for (set.groups) |group| {
            for (group) |pattern| {
                if (capability.matches(pattern, request)) break;
            } else return false;
        }
        return true;
    }

    /// An action's declared capability can be wider than one concrete request.
    /// Each group must prove it covers the entire declared resource pattern.
    pub fn allowsPattern(set: *const CapabilitySet, request: capability.CapabilityPattern) bool {
        for (set.groups) |group| if (!coversGroup(group, &.{request})) return false;
        return true;
    }

    pub fn equals(left: *const CapabilitySet, right: *const CapabilitySet) bool {
        if (left.groups.len != right.groups.len) return false;
        for (left.groups, right.groups) |a, b| if (compareGroup(a, b) != .eq) return false;
        return true;
    }

    pub fn intersect(
        allocator: std.mem.Allocator,
        left: *const CapabilitySet,
        right: *const CapabilitySet,
    ) Error!CapabilitySet {
        return left.attenuate(allocator, right.groups);
    }

    /// Creates a narrowed value suitable for injection into a child service.
    pub fn attenuate(
        set: *const CapabilitySet,
        allocator: std.mem.Allocator,
        groups: []const Group,
    ) Error!CapabilitySet {
        const length = std.math.add(usize, set.groups.len, groups.len) catch return error.OutOfMemory;
        const combined = try allocator.alloc(Group, length);
        defer allocator.free(combined);
        @memcpy(combined[0..set.groups.len], set.groups);
        @memcpy(combined[set.groups.len..], groups);
        return fromGroups(allocator, combined);
    }

    /// True only when containment follows from conservative pattern subsumption.
    pub fn within(inner: *const CapabilitySet, outer: *const CapabilitySet) bool {
        for (outer.groups) |target| {
            for (inner.groups) |candidate| {
                if (coversGroup(target, candidate)) break;
            } else return false;
        }
        return true;
    }
};

fn comparePattern(a: capability.CapabilityPattern, b: capability.CapabilityPattern) std.math.Order {
    const order = std.mem.order(u8, @tagName(a.action), @tagName(b.action));
    return if (order == .eq) resource.utf16Order(a.resource, b.resource) else order;
}

fn patternLessThan(_: void, a: capability.CapabilityPattern, b: capability.CapabilityPattern) bool {
    return comparePattern(a, b) == .lt;
}

fn compareGroup(a: CapabilitySet.Group, b: CapabilitySet.Group) std.math.Order {
    const shared = @min(a.len, b.len);
    for (a[0..shared], b[0..shared]) |left, right| {
        const order = comparePattern(left, right);
        if (order != .eq) return order;
    }
    return std.math.order(a.len, b.len);
}

fn groupLessThan(_: void, a: CapabilitySet.Group, b: CapabilitySet.Group) bool {
    return compareGroup(a, b) == .lt;
}

fn normalizeGroup(allocator: std.mem.Allocator, group: CapabilitySet.Group) CapabilitySet.Error!CapabilitySet.Group {
    const copy = try allocator.alloc(capability.CapabilityPattern, group.len);
    for (group, copy) |pattern, *slot| {
        const checked = try capability.CapabilityPattern.init(pattern.action, pattern.resource);
        slot.* = .{ .action = checked.action, .resource = try allocator.dupe(u8, checked.resource) };
    }
    std.mem.sortUnstable(capability.CapabilityPattern, copy, {}, patternLessThan);
    var unique: usize = 0;
    for (copy) |pattern| {
        if (unique != 0 and comparePattern(copy[unique - 1], pattern) == .eq) continue;
        copy[unique] = pattern;
        unique += 1;
    }
    return copy[0..unique];
}

fn coversGroup(outer: CapabilitySet.Group, inner: CapabilitySet.Group) bool {
    for (inner) |pattern| {
        for (outer) |allow| {
            if (capability.subsumes(allow, pattern)) break;
        } else return false;
    }
    return true;
}

test "attenuation takes an owned immutable snapshot and preserves the parent ceiling" {
    const allocator = std.testing.allocator;
    var bytes = "src/**".*;
    var parent = try CapabilitySet.fromPatterns(allocator, &.{
        try capability.CapabilityPattern.init(.@"fs:read", &bytes),
    });
    defer parent.deinit();
    @memset(&bytes, '*');
    var child = try parent.attenuate(allocator, &.{&.{try capability.parsePattern("*:src/a")}});
    defer child.deinit();
    try std.testing.expect(child.allows(try capability.parse("fs:read:src/a")));
    try std.testing.expect(!child.allows(try capability.parse("fs:read:src/b")));
    try std.testing.expect(!child.allows(try capability.parse("fs:write:src/a")));
    try std.testing.expect(!parent.allows(try capability.parse("fs:read:secrets")));
    try std.testing.expect(parent.allows(try capability.parse("fs:read:src/b")));
    try std.testing.expect(child.within(&parent));
    try std.testing.expect(!parent.within(&child));
}

test "capability sets normalize duplicates and empty groups" {
    const allocator = std.testing.allocator;
    const a = try capability.parsePattern("fs:read:src/**");
    const b = try capability.parsePattern("fs:read:docs/**");
    var left = try CapabilitySet.fromGroups(allocator, &.{ &.{ a, b }, &.{ b, a, a } });
    defer left.deinit();
    var right = try CapabilitySet.fromPatterns(allocator, &.{ b, a });
    defer right.deinit();
    try std.testing.expect(left.equals(&right));
    var unrestricted = try CapabilitySet.fromGroups(allocator, &.{});
    defer unrestricted.deinit();
    var none = try left.attenuate(allocator, &.{&.{}});
    defer none.deinit();
    try std.testing.expect(!none.allows(try capability.parse("fs:read:src/a")));
    try std.testing.expect(none.within(&left));
    try std.testing.expect(left.within(&unrestricted));
    try std.testing.expect(!unrestricted.within(&none));
}
