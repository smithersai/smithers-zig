//! Decision and replay of the pinned collaborative plan tree.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const codec = @import("codec.zig");
const model = @import("plan_model.zig");

pub const Command = model.Command;
pub const Event = model.Event;
pub const Decision = model.Decision;
pub const Refusal = model.Refusal;
pub const Node = model.Node;
pub const NodeView = model.NodeView;
pub const Status = model.Status;
pub const Milestone = model.Milestone;
pub const Assumption = model.Assumption;
pub const Error = std.mem.Allocator.Error || error{ InvalidPayload, RevisionOverflow };

const StoredNode = struct {
    arena: std.heap.ArenaAllocator,
    value: Node,

    fn init(allocator: std.mem.Allocator, input: Node) Error!StoredNode {
        if (input.order > codec.max_safe_integer) return error.InvalidPayload;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        var copy = input;
        copy.id = try text(owned, input.id);
        copy.parent = if (input.parent) |parent| try text(owned, parent) else null;
        copy.title = try text(owned, input.title);
        copy.sources = try strings(owned, input.sources);
        copy.dodFast = try text(owned, input.dodFast);
        copy.artifactIds = try strings(owned, input.artifactIds);
        const checks = try owned.alloc(Assumption, input.assumptions.len);
        for (input.assumptions, checks) |item, *out| out.* = .{ .text = try text(owned, item.text), .verified = item.verified };
        copy.assumptions = checks;
        return .{ .arena = arena, .value = copy };
    }

    fn text(allocator: std.mem.Allocator, input: []const u8) Error![]const u8 {
        if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidPayload;
        return allocator.dupe(u8, input);
    }
    fn strings(allocator: std.mem.Allocator, input: []const []const u8) Error![]const []const u8 {
        const copy = try allocator.alloc([]const u8, input.len);
        for (input, copy) |item, *out| out.* = try text(allocator, item);
        return copy;
    }
};

pub const Tree = struct {
    allocator: std.mem.Allocator,
    revision: i64 = 0,
    nodes: std.StringArrayHashMapUnmanaged(StoredNode) = .empty,

    pub fn init(allocator: std.mem.Allocator) Tree {
        return .{ .allocator = allocator };
    }

    pub fn deinit(tree: *Tree) void {
        for (tree.nodes.keys(), tree.nodes.values()) |key, *record| {
            tree.allocator.free(key);
            record.arena.deinit();
        }
        tree.nodes.deinit(tree.allocator);
        tree.* = undefined;
    }

    /// Copies the complete snapshot for an independent optimistic projection.
    pub fn clone(tree: *const Tree, allocator: std.mem.Allocator) Error!Tree {
        var copy: Tree = .{ .allocator = allocator, .revision = tree.revision };
        errdefer copy.deinit();
        for (tree.nodes.keys(), tree.nodes.values()) |key, entry| try copy.put(key, entry.value);
        return copy;
    }

    /// The result borrows the tree until the next mutation or deinitialization.
    pub fn findNode(tree: *const Tree, id: []const u8) ?*const Node {
        const entry = tree.nodes.getPtr(id) orelse return null;
        return &entry.value;
    }

    /// True meets `target`, false reaches a root, and null means the pointer
    /// dangles or the supplied fuel is exhausted.
    pub fn walk(tree: *const Tree, target: []const u8, fuel: usize, start: []const u8) ?bool {
        var remaining = fuel;
        var current = start;
        while (remaining > 0) : (remaining -= 1) {
            if (std.mem.eql(u8, current, target)) return true;
            const node = tree.findNode(current) orelse return null;
            current = node.parent orelse return false;
        }
        return null;
    }

    /// Accepted event text and arrays borrow the supplied command.
    pub fn decide(tree: *const Tree, command: Command) Decision {
        const expected = switch (command) {
            inline else => |input| input.expectedRevision,
        };
        if (expected != null and expected.? != tree.revision) return .{ .Refused = .revision_mismatch };
        switch (command) {
            .UpsertPlanNode => |input| {
                if (tree.findNode(input.id)) |node| {
                    if (!sameParent(input.parent, node.parent)) return .{ .Refused = .parent_mismatch };
                    return .{ .Accepted = .{ .PlanNodeUpdated = .{
                        .id = input.id,
                        .title = input.title,
                        .milestone = input.milestone,
                        .sources = input.sources,
                        .assumptions = input.assumptions,
                        .dodFast = input.dodFast,
                    } } };
                }
                if (input.parent) |parent| if (tree.findNode(parent) == null) return .{ .Refused = .parent_missing };
                return .{ .Accepted = .{ .PlanNodeCreated = .{
                    .id = input.id,
                    .parent = input.parent,
                    .title = input.title,
                    .milestone = input.milestone,
                    .sources = input.sources,
                    .assumptions = input.assumptions,
                    .dodFast = input.dodFast,
                    .order = input.order,
                } } };
            },
            .MovePlanNode => |input| {
                if (tree.findNode(input.id) == null) return .{ .Refused = .node_missing };
                if (input.newParent) |parent| {
                    if (tree.findNode(parent) == null) return .{ .Refused = .parent_missing };
                    const reached = tree.walk(input.id, tree.nodes.count() +| 1, parent) orelse return .{ .Refused = .unrooted };
                    if (reached) return .{ .Refused = .cycle };
                }
                return .{ .Accepted = .{ .PlanNodeMoved = .{ .id = input.id, .parent = input.newParent, .order = input.order } } };
            },
            .ToggleAssumption => |input| {
                const node = tree.findNode(input.nodeId) orelse return .{ .Refused = .node_missing };
                if (input.index < 0 or input.index >= node.assumptions.len) return .{ .Refused = .assumption_missing };
                return .{ .Accepted = .{ .AssumptionToggled = .{ .id = input.nodeId, .index = input.index } } };
            },
            .SetNodeStatus => |input| {
                if (tree.findNode(input.nodeId) == null) return .{ .Refused = .node_missing };
                return .{ .Accepted = .{ .NodeStatusSet = .{ .id = input.nodeId, .status = input.status } } };
            },
            .AttachArtifact => |input| {
                const node = tree.findNode(input.nodeId) orelse return .{ .Refused = .node_missing };
                for (node.artifactIds) |id| if (std.mem.eql(u8, id, input.artifactId)) return .{ .Accepted = null };
                return .{ .Accepted = .{ .ArtifactAttached = .{ .id = input.nodeId, .artifactId = input.artifactId } } };
            },
        }
    }

    /// Decides and applies a command under one owner. A refusal or replay
    /// admission error leaves the tree unchanged.
    pub fn apply(tree: *Tree, command: Command) Error!Decision {
        const decision = tree.decide(command);
        if (decision == .Accepted) {
            if (decision.Accepted) |event| try tree.evolve(event);
        }
        return decision;
    }

    /// Replays a committed event. Every event advances revision even when its
    /// update names an absent node, preserving the source reducer's behavior.
    pub fn evolve(tree: *Tree, event: Event) Error!void {
        if (tree.revision >= codec.max_safe_integer) return error.RevisionOverflow;
        try tree.change(event);
        tree.revision += 1;
    }

    fn change(tree: *Tree, event: Event) Error!void {
        const id = switch (event) {
            inline else => |body| body.id,
        };
        var temp: std.heap.ArenaAllocator = .init(tree.allocator);
        defer temp.deinit();
        const scratch = temp.allocator();
        if (event == .PlanNodeCreated) {
            const created = event.PlanNodeCreated;
            return tree.put(id, .{
                .id = id,
                .parent = created.parent,
                .title = created.title,
                .milestone = created.milestone,
                .status = .pending,
                .sources = created.sources,
                .assumptions = try assumptions(scratch, &.{}, created.assumptions),
                .dodFast = created.dodFast,
                .artifactIds = &.{},
                .order = created.order,
            });
        }
        var node = (tree.findNode(id) orelse return).*;
        switch (event) {
            .PlanNodeCreated => return error.InvalidPayload,
            .PlanNodeUpdated => |patch| {
                node.title = patch.title;
                node.milestone = patch.milestone;
                node.sources = patch.sources;
                node.assumptions = try assumptions(scratch, node.assumptions, patch.assumptions);
                node.dodFast = patch.dodFast;
            },
            .PlanNodeMoved => |moved| {
                node.parent = moved.parent;
                node.order = moved.order;
            },
            .AssumptionToggled => |toggle| {
                if (toggle.index < 0 or toggle.index >= node.assumptions.len) return;
                const index: usize = @intCast(toggle.index);
                const updated = try scratch.dupe(Assumption, node.assumptions);
                updated[index].verified = !updated[index].verified;
                node.assumptions = updated;
            },
            .NodeStatusSet => |status| node.status = status.status,
            .ArtifactAttached => |artifact| {
                const items = try scratch.alloc([]const u8, node.artifactIds.len + 1);
                @memcpy(items[0..node.artifactIds.len], node.artifactIds);
                items[node.artifactIds.len] = artifact.artifactId;
                node.artifactIds = items;
            },
        }
        try tree.put(id, node);
    }

    fn put(tree: *Tree, key: []const u8, input: Node) Error!void {
        var owned = try StoredNode.init(tree.allocator, input);
        errdefer owned.arena.deinit();
        if (tree.nodes.getPtr(key)) |old| {
            old.arena.deinit();
            old.* = owned;
            return;
        }
        const stored = try StoredNode.text(tree.allocator, key);
        errdefer tree.allocator.free(stored);
        try tree.nodes.put(tree.allocator, stored, owned);
    }

    pub fn childrenOf(tree: *const Tree, allocator: std.mem.Allocator, parent: ?[]const u8) std.mem.Allocator.Error![]const []const u8 {
        var children: std.ArrayList(*const Node) = .empty;
        defer children.deinit(allocator);
        for (tree.nodes.values()) |*record| {
            if (sameParent(record.value.parent, parent)) try children.append(allocator, &record.value);
        }
        return sortedChildren(allocator, children.items);
    }

    /// Output containers belong to `arena`. Strings borrow the input tree.
    pub fn toPlanNodes(tree: *const Tree, arena: *std.heap.ArenaAllocator) std.mem.Allocator.Error![]const NodeView {
        const allocator = arena.allocator();
        var groups: std.StringHashMapUnmanaged(std.ArrayList(*const Node)) = .empty;
        for (tree.nodes.values()) |*record| {
            const parent = record.value.parent orelse continue;
            const entry = try groups.getOrPut(allocator, parent);
            if (!entry.found_existing) entry.value_ptr.* = .empty;
            try entry.value_ptr.append(allocator, &record.value);
        }
        var children: std.StringHashMapUnmanaged([]const []const u8) = .empty;
        var iterator = groups.iterator();
        while (iterator.next()) |group| {
            try children.put(allocator, group.key_ptr.*, try sortedChildren(allocator, group.value_ptr.items));
        }
        const keys = try allocator.dupe([]const u8, tree.nodes.keys());
        std.mem.sort([]const u8, keys, {}, idLess);
        const output = try allocator.alloc(NodeView, keys.len);
        for (keys, output) |key, *out| {
            const node = tree.findNode(key).?;
            out.* = .{
                .id = node.id,
                .title = node.title,
                .parent = node.parent,
                .children = children.get(node.id) orelse &.{},
                .milestone = node.milestone,
                .status = node.status,
                .sources = node.sources,
                .assumptions = node.assumptions,
                .dodCommands = .{ .fast = node.dodFast },
                .artifactIds = node.artifactIds,
            };
        }
        return output;
    }

    pub fn decode(allocator: std.mem.Allocator, input: []const u8, limits: codec.Limits) (codec.DecodeError || Error)!Tree {
        const parsed = try json.parse(allocator, input, limits);
        defer parsed.deinit();
        const scratch = parsed.arena.allocator();
        const record = try json.object(parsed.value);
        const revision = try json.integer(try json.require(record, "revision"));
        const nodes = try json.object(try json.require(record, "nodes"));
        var tree: Tree = .{ .allocator = allocator, .revision = revision };
        errdefer tree.deinit();
        for (nodes.keys(), nodes.values()) |key, value| {
            try tree.put(key, try codec.read(Node, scratch, value));
        }
        return tree;
    }

    pub fn jsonStringify(tree: Tree, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try stream.objectField("revision");
        try stream.write(tree.revision);
        try stream.objectField("nodes");
        try stream.beginObject();
        for (tree.nodes.keys(), tree.nodes.values()) |key, entry| {
            try stream.objectField(key);
            try stream.write(entry.value);
        }
        try stream.endObject();
        try stream.endObject();
    }

    pub fn canonicalJson(tree: *const Tree, allocator: std.mem.Allocator) (codec.DecodeError || canonical.CanonicalError)![]u8 {
        const bytes = try std.json.Stringify.valueAlloc(allocator, tree.*, .{});
        defer allocator.free(bytes);
        const parsed = std.json.parseFromSlice(json.Json, allocator, bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
        defer parsed.deinit();
        return canonical.serialize(allocator, parsed.value);
    }

    pub fn canonicalHash(tree: *const Tree, allocator: std.mem.Allocator, digest: crypto.Digest) ![64]u8 {
        const bytes = try tree.canonicalJson(allocator);
        defer allocator.free(bytes);
        return digest.digest(bytes);
    }
};

fn assumptions(allocator: std.mem.Allocator, existing: []const Assumption, input: []const []const u8) std.mem.Allocator.Error![]const Assumption {
    const result = try allocator.alloc(Assumption, input.len);
    for (input, result, 0..) |text, *out, i| out.* = .{
        .text = text,
        .verified = i < existing.len and existing[i].verified and std.mem.eql(u8, text, existing[i].text),
    };
    return result;
}
fn sameParent(lhs: ?[]const u8, rhs: ?[]const u8) bool {
    const left = lhs orelse return rhs == null;
    const right = rhs orelse return false;
    return std.mem.eql(u8, left, right);
}
fn sortedChildren(allocator: std.mem.Allocator, children: []*const Node) std.mem.Allocator.Error![]const []const u8 {
    std.mem.sort(*const Node, children, {}, siblingLess);
    const output = try allocator.alloc([]const u8, children.len);
    for (children, output) |node, *id| id.* = node.id;
    return output;
}
fn siblingLess(_: void, a: *const Node, b: *const Node) bool {
    if (a.order != b.order) return a.order < b.order;
    return idLess({}, a.id, b.id);
}
fn idLess(_: void, a: []const u8, b: []const u8) bool {
    var left = std.unicode.Utf8View.initUnchecked(a).iterator();
    var right = std.unicode.Utf8View.initUnchecked(b).iterator();
    while (left.nextCodepoint()) |p| {
        const q = right.nextCodepoint() orelse return false;
        if (p != q) return utf16Rank(p) < utf16Rank(q);
    }
    return right.nextCodepoint() != null;
}
fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}
