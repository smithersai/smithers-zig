//! The descendant walk every history store shares.
const std = @import("std");
const travel = @import("../time_travel.zig");

const Allocator = std.mem.Allocator;
const Edge = travel.LineageEdge;

pub const Descendants = struct {
    attached: []const Edge,
    detached: []const Edge,

    pub fn owns(found: Descendants, run_id: []const u8) bool {
        for (found.attached) |edge| if (std.mem.eql(u8, edge.child_run_id, run_id)) return true;
        return false;
    }
};

/// Finds the descendants a rewind of `position` crosses. Only the root's edges
/// above the frame count. Attached children are walked transitively. A detached
/// child is reported alone because it no longer depends on truncated history.
pub fn descendants(arena: Allocator, edges: []const Edge, position: travel.Position) Allocator.Error!Descendants {
    var walk: Walk = .{ .arena = arena, .root = position.run_id };
    for (edges) |edge| {
        if (std.mem.eql(u8, edge.parent_run_id, position.run_id) and edge.parent_seq > position.frame.seq) try walk.include(edge);
    }
    var next: usize = 0;
    while (next < walk.attached.items.len) : (next += 1) {
        const parent = walk.attached.items[next].child_run_id;
        for (edges) |edge| if (std.mem.eql(u8, edge.parent_run_id, parent)) try walk.include(edge);
    }
    return .{ .attached = walk.attached.items, .detached = walk.detached.items };
}

const Walk = struct {
    arena: Allocator,
    root: []const u8,
    attached: std.ArrayList(Edge) = .empty,
    detached: std.ArrayList(Edge) = .empty,
    attached_ids: std.StringHashMapUnmanaged(void) = .empty,
    detached_ids: std.StringHashMapUnmanaged(void) = .empty,

    /// A fork edge and a journaled handoff can name one child twice. A cycle
    /// can lead back to the root, which is never its own descendant.
    fn include(walk: *Walk, edge: Edge) Allocator.Error!void {
        if (std.mem.eql(u8, edge.child_run_id, walk.root)) return;
        const seen = if (edge.attached) &walk.attached_ids else &walk.detached_ids;
        if ((try seen.getOrPut(walk.arena, edge.child_run_id)).found_existing) return;
        try (if (edge.attached) &walk.attached else &walk.detached).append(walk.arena, edge);
    }
};
