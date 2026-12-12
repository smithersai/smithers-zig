//! Structured memory identities and bounded tag-group matching.
const std = @import("std");
const caps = @import("../capability.zig");

pub const Kind = enum { flow, agent, user, global };
pub const Namespace = struct {
    kind: Kind,
    id: []const u8,

    pub fn validate(namespace: Namespace) error{InvalidNamespace}!void {
        if (!validText(namespace.id) or namespace.id.len == 0) return error.InvalidNamespace;
    }

    pub fn eql(left: Namespace, right: Namespace) bool {
        return left.kind == right.kind and std.mem.eql(u8, left.id, right.id);
    }
};

pub const Input = union(enum) { namespace: Namespace, bank: []const u8 };
pub const Resolved = struct { namespace: Namespace, bank: []const u8 };
pub const Error = std.mem.Allocator.Error || error{InvalidNamespace};

/// The canonical bank includes its lifetime prefix. Caller owns the returned text.
pub fn bankForNamespace(allocator: std.mem.Allocator, namespace: Namespace) Error![]u8 {
    try namespace.validate();
    return std.fmt.allocPrint(allocator, "{s}-{s}", .{ @tagName(namespace.kind), namespace.id });
}

/// Syntactic resolution. The returned id borrows the bank input.
pub fn namespaceForBank(bank: []const u8) Namespace {
    inline for (std.enums.values(Kind)) |kind| {
        const prefix = @tagName(kind) ++ "-";
        if (bank.len > prefix.len and std.mem.startsWith(u8, bank, prefix))
            return .{ .kind = kind, .id = bank[prefix.len..] };
    }
    return .{ .kind = .flow, .id = bank };
}

/// A bank input keeps its original public spelling. A structured input's
/// bank is allocated from the caller's arena.
pub fn resolve(arena: std.mem.Allocator, input: Input) Error!Resolved {
    return switch (input) {
        .namespace => |namespace| .{ .namespace = namespace, .bank = try bankForNamespace(arena, namespace) },
        .bank => |bank| .{ .namespace = try resolveIdentity(input), .bank = bank },
    };
}

pub fn resolveIdentity(input: Input) error{InvalidNamespace}!Namespace {
    const namespace = switch (input) {
        .namespace => |namespace| namespace,
        .bank => |bank| namespaceForBank(bank),
    };
    try namespace.validate();
    return namespace;
}

/// Keeps the first spelling of each distinct structured namespace.
pub fn resolveBanks(arena: std.mem.Allocator, banks: []const []const u8) Error![]const Resolved {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var output: std.ArrayList(Resolved) = .empty;
    for (banks) |bank| {
        const namespace = try resolveIdentity(.{ .bank = bank });
        const key = try bankForNamespace(arena, namespace);
        if (!(try seen.getOrPut(arena, key)).found_existing)
            try output.append(arena, .{ .namespace = namespace, .bank = bank });
    }
    return output.toOwnedSlice(arena);
}

pub const Access = enum {
    read,
    write,

    fn action(access: Access) caps.Action {
        return switch (access) {
            .read => .@"memory:read",
            .write => .@"memory:write",
        };
    }
};

pub const Authority = struct {
    context: ?*const anyopaque,
    check: *const fn (?*const anyopaque, std.Io, Namespace, caps.Capability) HostError!bool,

    pub const HostError = std.mem.Allocator.Error || std.Io.Cancelable || error{AuthorityUnavailable};

    pub fn require(
        authority: Authority,
        allocator: std.mem.Allocator,
        io: std.Io,
        namespace: Namespace,
        access: Access,
    ) (HostError || error{InvalidNamespace})!void {
        const canonical_bank = try bankForNamespace(allocator, namespace);
        defer allocator.free(canonical_bank);
        const capability = caps.Capability.init(access.action(), canonical_bank) catch return error.InvalidNamespace;
        if (!try authority.check(authority.context, io, namespace, capability)) return error.InvalidNamespace;
    }
};

pub const ScopedAuthority = struct {
    /// Each allowed identity must be listed explicitly, even under a broad capability grant.
    namespaces: []const Namespace,
    capabilities: *const caps.CapabilitySet,

    pub fn authority(scope: *const ScopedAuthority) Authority {
        return .{ .context = scope, .check = check };
    }

    fn check(
        ctx: ?*const anyopaque,
        _: std.Io,
        namespace: Namespace,
        capability: caps.Capability,
    ) Authority.HostError!bool {
        const scope: *const ScopedAuthority = @ptrCast(@alignCast(ctx orelse return false));
        for (scope.namespaces) |allowed| {
            if (namespace.eql(allowed)) return scope.capabilities.allows(capability);
        }
        return false;
    }
};

pub const max_tags = 16;
pub const max_tag_group_depth = 8;
pub const max_tag_group_nodes = 64;
pub const MatchMode = enum { any, all, any_strict, all_strict, exact };
pub const TagGroup = union(enum) {
    leaf: Leaf,
    @"and": []const TagGroup,
    @"or": []const TagGroup,
    not: *const TagGroup,

    pub const Leaf = struct { tags: []const []const u8, mode: MatchMode = .any };
};

pub fn validateTags(tags: []const []const u8) error{InvalidTag}!void {
    if (tags.len > max_tags) return error.InvalidTag;
    for (tags, 0..) |tag, i| {
        if (!std.unicode.utf8ValidateSlice(tag) or !isTag(tag) or includes(tags[0..i], tag))
            return error.InvalidTag;
    }
}

pub fn matches(group: *const TagGroup, tags: []const []const u8) bool {
    var nodes: usize = 0;
    return evaluate(group, tags, &nodes, 1) orelse false;
}

pub fn validateGroup(group: *const TagGroup) error{InvalidTag}!void {
    var nodes: usize = 0;
    _ = evaluate(group, &.{}, &nodes, 1) orelse return error.InvalidTag;
}

fn evaluate(group: *const TagGroup, tags: []const []const u8, nodes: *usize, depth: usize) ?bool {
    if (depth > max_tag_group_depth or nodes.* == max_tag_group_nodes) return null;
    nodes.* += 1;
    switch (group.*) {
        .leaf => |leaf| {
            validateTags(leaf.tags) catch return null;
            return matchesLeaf(leaf, tags);
        },
        .not => |child| return !(evaluate(child, tags, nodes, depth + 1) orelse return null),
        .@"and", .@"or" => |children| {
            const conjunction = group.* == .@"and";
            var accepted = conjunction;
            for (children) |*child| {
                const value = evaluate(child, tags, nodes, depth + 1) orelse return null;
                accepted = if (conjunction) accepted and value else accepted or value;
            }
            return accepted;
        },
    }
}

fn matchesLeaf(leaf: TagGroup.Leaf, tags: []const []const u8) bool {
    var count: usize = 0;
    var wildcard = tags.len == 0;
    for (leaf.tags) |tag| {
        if (includes(tags, tag)) count += 1;
        if (std.mem.startsWith(u8, tag, "source:")) wildcard = false;
    }
    return switch (leaf.mode) {
        .any => wildcard or count != 0,
        .all => wildcard or count == leaf.tags.len,
        .any_strict => tags.len != 0 and count != 0,
        .all_strict => tags.len != 0 and count == leaf.tags.len,
        .exact => count == leaf.tags.len and subset(tags, leaf.tags),
    };
}

fn subset(values: []const []const u8, target: []const []const u8) bool {
    for (values) |value| if (!includes(target, value)) return false;
    return true;
}

fn includes(values: []const []const u8, wanted: []const u8) bool {
    for (values) |value| if (std.mem.eql(u8, value, wanted)) return true;
    return false;
}

fn isTag(tag: []const u8) bool {
    for ([_][]const u8{ "branch:", "stream:", "source:", "scope:" }) |prefix| {
        if (tag.len > prefix.len and std.mem.startsWith(u8, tag, prefix)) return true;
    }
    return false;
}

pub fn validText(text: []const u8) bool {
    return std.unicode.utf8ValidateSlice(text) and std.mem.findScalar(u8, text, 0) == null;
}

test "namespace aliases resolve exactly to their first structured identity" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const resolved = try resolveBanks(arena.allocator(), &.{ "main", "flow-main", "user-main", "flow-" });
    try std.testing.expectEqual(@as(usize, 3), resolved.len);
    try std.testing.expectEqualStrings("main", resolved[0].bank);
    try std.testing.expectEqual(.flow, resolved[0].namespace.kind);
    try std.testing.expectEqual(.user, resolved[1].namespace.kind);
    try std.testing.expectEqualStrings("flow-", resolved[2].namespace.id);
    try std.testing.expectError(error.InvalidNamespace, resolveIdentity(.{ .bank = "flow-x\x00y" }));
}

test "record tags never satisfy a claimed source through an untagged wildcard" {
    try std.testing.expect(matches(&.{ .leaf = .{ .tags = &.{"scope:test"} } }, &.{}));
    try std.testing.expect(!matches(&.{ .leaf = .{ .tags = &.{"source:trusted"} } }, &.{}));
    try std.testing.expect(matches(&.{ .leaf = .{ .tags = &.{"scope:test"}, .mode = .exact } }, &.{"scope:test"}));
    try std.testing.expect(!matches(&.{ .leaf = .{ .tags = &.{"scope:test"}, .mode = .all_strict } }, &.{}));
    var recursive: TagGroup = undefined;
    recursive = .{ .not = &recursive };
    try std.testing.expect(!matches(&recursive, &.{}));
    try std.testing.expectError(error.InvalidTag, validateTags(&.{ "scope:test", "scope:test" }));
}
