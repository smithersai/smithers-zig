//! Validates an engine graph snapshot without reading unlinked executions.
const std = @import("std");
const journal = @import("model.zig");
const bridge = @import("engine_projection.zig");
const runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = journal.JournalError;
pub const Limits = struct {
    members: usize = 256,
    edges: usize = 1024,

    pub fn validate(limits: Limits) Error!void {
        if (limits.members == 0 or limits.members > 2048 or limits.edges > 8192) return error.InvalidEvent;
    }
};

pub const Member = struct {
    id: []const u8,
    lineage_id: ?[]const u8 = null,
    lineage_parent: ?[]const u8 = null,
    ordinal: ?u53 = null,
    generation: bridge.Generation,
    status: runs.RunStatus,
    tail: ?journal.Seq,

    pub fn rootId(member: Member) []const u8 {
        return member.lineage_id orelse member.id;
    }

    fn valid(member: Member) Error!void {
        try validId(member.id);
        if (member.lineage_id) |lineage| {
            try validId(lineage);
            if (member.ordinal == null) return error.DecodeFailed;
        } else if (member.ordinal != null) return error.DecodeFailed;
        if (member.lineage_parent) |parent| try validId(parent);
        try member.generation.validate();
        if (member.tail) |seq| if (seq > journal.max_sequence) return error.DecodeFailed;
    }

    fn sameAuthority(member: Member, other: Member) bool {
        return eql(member.id, other.id) and sameText(member.lineage_id, other.lineage_id) and
            sameText(member.lineage_parent, other.lineage_parent) and member.ordinal == other.ordinal and
            member.generation.eql(other.generation);
    }

    fn sameState(member: Member, other: Member) bool {
        return member.sameAuthority(other) and member.status == other.status and member.tail == other.tail;
    }
};

pub const Edge = struct { parent_id: []const u8, child_id: []const u8, sequence: u53 };

/// All methods read one committed snapshot. Returned data belongs to the
/// supplied arena. Ordered lineage and child-list queries use the native keys.
pub const View = struct {
    context: ?*anyopaque,
    member: *const fn (?*anyopaque, Allocator, []const u8) Error!?Member,
    lineage: *const fn (?*anyopaque, Allocator, []const u8, usize) Error![]const Member,
    children: *const fn (?*anyopaque, Allocator, []const u8, usize) Error![]const Edge,
};

const Relationship = struct { parent: usize, child: usize };
const OrderedEdge = struct { link: Relationship, sequence: u53 };

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    members: []const Member,
    edges: []const OrderedEdge,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }

    pub fn sameAuthority(snapshot: Snapshot, other: Snapshot) bool {
        if (snapshot.members.len != other.members.len or snapshot.edges.len != other.edges.len) return false;
        for (snapshot.members, other.members) |left, right| if (!left.sameAuthority(right)) return false;
        for (snapshot.edges, other.edges) |left, right| {
            if (left.link.parent != right.link.parent or left.link.child != right.link.child or left.sequence != right.sequence)
                return false;
        }
        return true;
    }

    pub fn sameState(snapshot: Snapshot, other: Snapshot) bool {
        if (!snapshot.sameAuthority(other)) return false;
        for (snapshot.members, other.members) |left, right| {
            if (left.status != right.status or left.tail != right.tail) return false;
        }
        return true;
    }
};

/// The pinned traversal appends a member's lineage before its children, while
/// preserving sibling order and deduplicating a previously queued member.
pub fn capture(allocator: Allocator, io: Io, view: View, root_id: []const u8, limits: Limits) Error!Snapshot {
    try limits.validate();
    try validId(root_id);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const root = (try view.member(view.context, scratch, root_id)) orelse return error.DecodeFailed;
    if (!eql(root.id, root_id) or !eql(root.rootId(), root_id)) return error.DecodeFailed;
    var walk: Walk = .{ .view = view, .arena = scratch, .limits = limits };
    _ = try walk.enqueue(root);

    var index: usize = 0;
    while (index < walk.members.items.len) : (index += 1) {
        try io.checkCancel();
        const existing = walk.members.items[index];
        try walk.appendLineage(existing);
        try walk.appendChildren(existing, index);
    }
    try walk.checkCycles(io);
    return .{ .arena = arena, .members = walk.members.items, .edges = walk.edges.items };
}

const Walk = struct {
    view: View,
    arena: Allocator,
    limits: Limits,
    members: std.ArrayList(Member) = .empty,
    ids: std.StringHashMapUnmanaged(usize) = .empty,
    lineages: std.StringHashMapUnmanaged(void) = .empty,
    listed_rounds: std.StringHashMapUnmanaged(void) = .empty,
    edges: std.ArrayList(OrderedEdge) = .empty,
    relationships: std.ArrayList(Relationship) = .empty,

    fn enqueue(walk: *Walk, item: Member) Error!usize {
        try item.valid();
        if (walk.ids.get(item.id)) |existing| {
            if (!item.sameState(walk.members.items[existing])) return error.DecodeFailed;
            return existing;
        }
        const offset = walk.members.items.len;
        if (offset == walk.limits.members) return error.ProjectionFailed;
        try walk.members.append(walk.arena, item);
        try walk.ids.putNoClobber(walk.arena, item.id, offset);
        return offset;
    }

    fn appendLineage(walk: *Walk, member: Member) Error!void {
        const root = member.rootId();
        const group = try walk.lineages.getOrPut(walk.arena, root);
        if (group.found_existing) {
            if (!walk.listed_rounds.contains(member.id)) return error.DecodeFailed;
            return;
        }
        const rounds = try walk.view.lineage(walk.view.context, walk.arena, member.id, walk.limits.members + 1);
        if (rounds.len == 0) return error.DecodeFailed;
        if (rounds.len > walk.limits.members) return error.ProjectionFailed;
        if (!eql(rounds[0].id, root) or (rounds[0].ordinal orelse 0) != 0) return error.DecodeFailed;

        var found = false;
        var earlier: std.StringHashMapUnmanaged(usize) = .empty;
        var last: ?u53 = null;
        for (rounds) |round| {
            if (!eql(round.rootId(), root)) return error.DecodeFailed;
            const ordinal = round.ordinal orelse 0;
            if (last) |rank| if (ordinal <= rank) return error.DecodeFailed;
            const index = try walk.enqueue(round);
            if (last != null) {
                const parent = round.lineage_parent orelse return error.DecodeFailed;
                const origin = earlier.get(parent) orelse return error.DecodeFailed;
                try walk.relationships.append(walk.arena, .{ .parent = origin, .child = index });
            }
            try earlier.putNoClobber(walk.arena, round.id, index);
            const listed = try walk.listed_rounds.getOrPut(walk.arena, round.id);
            if (listed.found_existing) return error.DecodeFailed;
            last = ordinal;
            found = found or eql(round.id, member.id);
        }
        if (!found) return error.DecodeFailed;
    }

    fn appendChildren(walk: *Walk, member: Member, parent: usize) Error!void {
        const children = try walk.view.children(walk.view.context, walk.arena, member.id, walk.limits.edges - walk.edges.items.len + 1);
        if (children.len > walk.limits.edges - walk.edges.items.len) return error.ProjectionFailed;
        var previous: ?Edge = null;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        for (children) |edge| {
            if (!eql(edge.parent_id, member.id)) return error.DecodeFailed;
            try validId(edge.child_id);
            if (previous) |prior| {
                if (edge.sequence < prior.sequence or
                    (edge.sequence == prior.sequence and std.mem.order(u8, edge.child_id, prior.child_id) != .gt))
                    return error.DecodeFailed;
            }
            previous = edge;
            if ((try seen.getOrPut(walk.arena, edge.child_id)).found_existing) return error.DecodeFailed;
            const child = walk.ids.get(edge.child_id) orelse new: {
                const item = (try walk.view.member(walk.view.context, walk.arena, edge.child_id)) orelse return error.DecodeFailed;
                if (!eql(item.id, edge.child_id)) return error.DecodeFailed;
                break :new try walk.enqueue(item);
            };
            const link: Relationship = .{ .parent = parent, .child = child };
            try walk.edges.append(walk.arena, .{ .link = link, .sequence = edge.sequence });
            try walk.relationships.append(walk.arena, link);
        }
    }

    fn checkCycles(walk: Walk, io: Io) Error!void {
        const count = walk.members.items.len;
        const edges = walk.relationships.items;
        const incoming = try walk.arena.alloc(usize, count);
        @memset(incoming, 0);
        const first = try walk.arena.alloc(?usize, count);
        @memset(first, null);
        const next = try walk.arena.alloc(?usize, edges.len);
        for (edges, 0..) |edge, index| {
            incoming[edge.child] += 1;
            next[index] = first[edge.parent];
            first[edge.parent] = index;
        }

        var ready: std.ArrayList(usize) = .empty;
        for (incoming, 0..) |degree, index| {
            if (degree == 0) try ready.append(walk.arena, index);
        }
        var visited: usize = 0;
        while (ready.pop()) |parent| {
            try io.checkCancel();
            visited += 1;
            var link = first[parent];
            while (link) |index| : (link = next[index]) {
                const child = edges[index].child;
                incoming[child] -= 1;
                if (incoming[child] == 0) try ready.append(walk.arena, child);
            }
        }
        if (visited != count) return error.DecodeFailed;
    }
};

fn validId(id: []const u8) Error!void {
    _ = journal.identifierLength(id) catch return error.DecodeFailed;
}

fn sameText(left: ?[]const u8, right: ?[]const u8) bool {
    return if (left) |value| eql(value, right orelse return false) else right == null;
}

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
