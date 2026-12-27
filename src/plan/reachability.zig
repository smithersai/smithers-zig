//! Transitive ancestors over material and inferred edges, cached as bit rows while edges are added.
const std = @import("std");
const model = @import("model.zig");
const Budget = @import("graph.zig").Budget;
const Allocator = std.mem.Allocator;
const Error = Allocator.Error || model.PlanError;
const Reachability = @This();

const Mask = usize;
const Frame = struct { node: usize, next: usize = 0 };
const Vertex = struct {
    edges: std.ArrayList(usize) = .empty,
    /// The leading edges that authored references declare.
    declared: usize = 0,
    dependents: std.ArrayList(usize) = .empty,
    cached: bool = false,
    mark: u32 = 0,
};

arena: Allocator,
vertices: []Vertex,
/// Allocated on first use: a plan without overlaps never asks.
rows: []Mask = &.{},
frames: std.ArrayList(Frame) = .empty,
stack: std.ArrayList(usize) = .empty,
stamp: u32 = 0,

/// The arena owns every edge list and row.
pub fn init(arena: Allocator, count: usize) Allocator.Error!Reachability {
    const vertices = try arena.alloc(Vertex, count);
    @memset(vertices, .{});
    return .{ .arena = arena, .vertices = vertices };
}

/// Records an authored edge. All of them precede the first query.
pub fn declare(reach: *Reachability, from: usize, to: usize) Allocator.Error!void {
    try reach.link(from, to);
    reach.vertices[from].declared += 1;
}

pub fn reaches(reach: *Reachability, budget: *Budget, from: usize, to: usize) Allocator.Error!bool {
    const bits = try reach.ancestors(budget, from);
    return bits[to / @bitSizeOf(Mask)] & bit(to) != 0;
}

/// Adds an inferred edge that closes no cycle and forgets the rows it extends.
pub fn connect(reach: *Reachability, budget: *Budget, from: usize, to: usize) Allocator.Error!void {
    const target = try reach.ancestors(budget, to);
    const source = try reach.ancestors(budget, from);
    for (source, target) |*word, other| word.* |= other;
    budget.add(reach.units());
    reach.stack.clearRetainingCapacity();
    try reach.stack.append(reach.arena, from);
    while (reach.stack.pop()) |node| {
        for (reach.vertices[node].dependents.items) |dependent| {
            budget.add(1);
            const vertex = &reach.vertices[dependent];
            if (!vertex.cached) continue;
            vertex.cached = false;
            try reach.stack.append(reach.arena, dependent);
        }
    }
    try reach.link(from, to);
}

/// Follows authored edges only, because an inferred one never shows intent.
pub fn declares(reach: *Reachability, budget: *Budget, from: usize, to: usize) Error!bool {
    reach.stamp += 1;
    reach.vertices[from].mark = reach.stamp;
    reach.stack.clearRetainingCapacity();
    try reach.stack.append(reach.arena, from);
    while (reach.stack.pop()) |node| {
        if (node == to) return true;
        const vertex = &reach.vertices[node];
        for (vertex.edges.items[0..vertex.declared]) |next| {
            try budget.charge(1);
            if (reach.vertices[next].mark == reach.stamp) continue;
            reach.vertices[next].mark = reach.stamp;
            try reach.stack.append(reach.arena, next);
        }
    }
    return false;
}

fn link(reach: *Reachability, from: usize, to: usize) Allocator.Error!void {
    try reach.vertices[from].edges.append(reach.arena, to);
    try reach.vertices[to].dependents.append(reach.arena, from);
}

fn ancestors(reach: *Reachability, budget: *Budget, start: usize) Allocator.Error![]Mask {
    if (reach.rows.len == 0) reach.rows = try reach.arena.alloc(Mask, reach.vertices.len * reach.width());
    if (!reach.vertices[start].cached) try reach.open(start);
    while (reach.frames.items.len != 0) {
        const frame = &reach.frames.items[reach.frames.items.len - 1];
        const vertex = &reach.vertices[frame.node];
        if (frame.next == vertex.edges.items.len) {
            vertex.cached = true;
            reach.frames.items.len -= 1;
            continue;
        }
        const next = vertex.edges.items[frame.next];
        if (!reach.vertices[next].cached) {
            try reach.open(next);
            continue;
        }
        for (reach.row(frame.node), reach.row(next)) |*word, other| word.* |= other;
        budget.add(reach.units());
        frame.next += 1;
    }
    return reach.row(start);
}

fn open(reach: *Reachability, node: usize) Allocator.Error!void {
    const bits = reach.row(node);
    @memset(bits, 0);
    bits[node / @bitSizeOf(Mask)] = bit(node);
    try reach.frames.append(reach.arena, .{ .node = node });
}

fn row(reach: *Reachability, node: usize) []Mask {
    const len = reach.width();
    return reach.rows[node * len ..][0..len];
}

fn width(reach: *const Reachability) usize {
    return std.math.divCeil(usize, reach.vertices.len, @bitSizeOf(Mask)) catch unreachable;
}

/// The cost of merging two rows. Upstream counts 32-bit words, whatever this target stores.
fn units(reach: *const Reachability) usize {
    return std.math.divCeil(usize, reach.vertices.len, 32) catch unreachable;
}

fn bit(node: usize) Mask {
    return @as(Mask, 1) << @intCast(node % @bitSizeOf(Mask));
}
