//! Rebuildable coordinator graph over an append-only verified plan.
const std = @import("std");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const model = @import("../plan/model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const IndexSet = std.AutoHashMapUnmanaged(usize, void);
const max_edges = 10_000_000;

pub const Error = Allocator.Error || Io.Cancelable || error{
    GraphTooLarge,
    InvalidGraph,
    InvalidTransition,
    UnknownNode,
    DuplicateNode,
};

pub const Outcome = enum {
    built,
    clean,
    failed,
    skipped,
    deferred,

    fn blocks(outcome: Outcome) bool {
        return outcome != .built and outcome != .clean;
    }
};

pub const State = struct {
    status: enum { pending, running, settled } = .pending,
    outcome: Outcome = .skipped,
    attempts: u32 = 0,
    rebases: u32 = 0,
    waited: usize = 0,
    dispatch_key: ?keys.StoredKey = null,
};

pub const Work = struct { nodes: usize = 0, edges: usize = 0, allocations: usize = 0, membership: usize = 0 };
pub const Cost = struct {
    update: Work = .{ .allocations = 12 },
    settlement: Work = .{},
    frontier: Work = .{},
    admission: Work = .{},
    reachability: Work = .{},
};

pub const Fence = struct { reader: []const u8, writer: []const u8 };
const Edge = struct { target: usize, predecessor: usize, kind: enum { dependency, fence } };
const Growth = struct { dependents: usize = 0, fenced: usize = 0 };

const Vertex = struct {
    node: *const plan.PlanNode,
    state: State = .{},
    dependencies: IndexSet = .empty,
    dependents: std.ArrayList(usize) = .empty,
    fenced: std.ArrayList(usize) = .empty,
    unresolved: usize = 0,
    blocked: usize = 0,
    propagated: ?Outcome = null,

    fn deinit(vertex: *Vertex, allocator: Allocator) void {
        vertex.dependencies.deinit(allocator);
        vertex.dependents.deinit(allocator);
        vertex.fenced.deinit(allocator);
    }

    fn dependsOn(vertex: *Vertex, predecessor: ?Outcome) void {
        if (predecessor) |outcome| {
            vertex.blocked += @intFromBool(outcome.blocks());
        } else {
            vertex.unresolved += 1;
        }
    }
};

pub const Graph = struct {
    allocator: Allocator,
    vertices: std.ArrayList(Vertex) = .empty,
    names: std.StringHashMapUnmanaged(usize) = .empty,
    ready_set: IndexSet = .empty,
    blocked_set: IndexSet = .empty,
    staged: IndexSet = .empty,
    remaining: usize = 0,
    edges: usize = 0,
    cost: Cost = .{},

    pub fn init(allocator: Allocator) Graph {
        return .{ .allocator = allocator };
    }

    pub fn deinit(graph: *Graph) void {
        const allocator = graph.allocator;
        for (graph.vertices.items) |*vertex| vertex.deinit(allocator);
        graph.vertices.deinit(allocator);
        graph.names.deinit(allocator);
        graph.ready_set.deinit(allocator);
        graph.blocked_set.deinit(allocator);
        graph.staged.deinit(allocator);
        graph.* = undefined;
    }

    /// After a verified append, redirect existing vertices to the equivalent
    /// nodes in the new plan before the previous plan is released.
    pub fn rebind(graph: *Graph, nodes: []const plan.PlanNode) Error!void {
        if (nodes.len != graph.vertices.items.len) return error.InvalidGraph;
        for (graph.vertices.items, nodes) |vertex, *node| {
            if (!std.mem.eql(u8, vertex.node.id, node.id) or vertex.node.generation != node.generation or
                !std.mem.eql(u8, &vertex.node.key.hash, &node.key.hash) or !graph.names.contains(node.id)) return error.InvalidGraph;
        }
        for (graph.vertices.items, nodes) |*vertex, *node| {
            const binding = graph.names.getEntry(node.id) orelse return error.InvalidGraph;
            binding.key_ptr.* = node.id;
            vertex.node = node;
        }
    }

    /// The published nodes remain borrowed. Only the new suffix is staged;
    /// failure leaves every existing vertex and frontier logically intact.
    pub fn append(graph: *Graph, io: Io, suffix: []const plan.PlanNode, fences: []const Fence) Error!void {
        const offset = graph.vertices.items.len;
        if (suffix.len > model.maximum_nodes - offset) return error.GraphTooLarge;
        const total = offset + suffix.len;
        const allocator = graph.allocator;
        try graph.vertices.ensureTotalCapacity(allocator, total);
        try graph.names.ensureTotalCapacity(allocator, @intCast(total));
        try graph.ready_set.ensureTotalCapacity(allocator, @intCast(total));
        try graph.blocked_set.ensureTotalCapacity(allocator, @intCast(total));
        try graph.staged.ensureTotalCapacity(allocator, @intCast(total));

        var age: u32 = if (offset == 0) 0 else graph.vertices.items[offset - 1].node.generation;
        errdefer {
            for (graph.vertices.items[offset..]) |*vertex| {
                _ = graph.names.remove(vertex.node.id);
                vertex.deinit(allocator);
            }
            graph.vertices.items.len = offset;
        }
        for (suffix, offset..) |*node, index| {
            try io.checkCancel();
            if (node.id.len == 0 or node.generation < age or node.generation > age +| 1) return error.InvalidGraph;
            if (graph.names.contains(node.id)) return error.DuplicateNode;
            graph.names.putAssumeCapacityNoClobber(node.id, index);
            graph.vertices.appendAssumeCapacity(.{ .node = node });
            age = node.generation;
        }

        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const local = scratch.allocator();
        const reserve = try local.alloc(Growth, total);
        @memset(reserve, .{});
        var prepared: std.ArrayList(Edge) = .empty;
        var duplicate_fences: std.AutoHashMapUnmanaged([2]usize, void) = .empty;
        var work: Work = .{ .nodes = 2 * suffix.len, .allocations = 1 + 5 * suffix.len, .membership = suffix.len };
        for (graph.vertices.items[offset..], offset..) |*vertex, target| {
            for (vertex.node.depends_on) |id| {
                try io.checkCancel();
                const from = graph.names.get(id) orelse return error.UnknownNode;
                work.membership +|= 2;
                work.edges +|= 1;
                if (from == target or graph.vertices.items[from].node.generation > vertex.node.generation)
                    return error.InvalidGraph;
                if ((try vertex.dependencies.getOrPut(allocator, from)).found_existing) continue;
                vertex.dependsOn(graph.vertices.items[from].propagated);
                reserve[from].dependents += 1;
                try graph.stageEdge(local, &prepared, .{ .target = target, .predecessor = from, .kind = .dependency });
            }
        }
        for (fences) |fence| {
            try io.checkCancel();
            const writer = graph.names.get(fence.writer) orelse return error.UnknownNode;
            const reader = graph.names.get(fence.reader) orelse return error.UnknownNode;
            if (writer < offset or graph.vertices.items[writer].node.generation <= graph.vertices.items[reader].node.generation)
                return error.InvalidGraph;
            work.membership +|= 1;
            work.edges +|= 1;
            if (graph.vertices.items[reader].propagated != null) continue;
            if ((try duplicate_fences.getOrPut(local, .{ reader, writer })).found_existing) continue;
            try graph.stageEdge(local, &prepared, .{ .target = writer, .predecessor = reader, .kind = .fence });
            graph.vertices.items[writer].unresolved += 1;
            reserve[reader].fenced += 1;
        }
        try graph.validateSuffix(local, io, offset, reserve, prepared.items);
        for (graph.vertices.items, reserve) |*vertex, growth| {
            try vertex.dependents.ensureUnusedCapacity(allocator, growth.dependents);
            try vertex.fenced.ensureUnusedCapacity(allocator, growth.fenced);
        }

        for (prepared.items) |edge| {
            const predecessor = &graph.vertices.items[edge.predecessor];
            switch (edge.kind) {
                .dependency => predecessor.dependents.appendAssumeCapacity(edge.target),
                .fence => predecessor.fenced.appendAssumeCapacity(edge.target),
            }
        }
        for (offset..total) |index| graph.refresh(index);
        graph.remaining += suffix.len;
        graph.edges += prepared.items.len;
        addWork(&graph.cost.update, work);
    }

    fn stageEdge(graph: *const Graph, arena: Allocator, edges: *std.ArrayList(Edge), edge: Edge) Error!void {
        if (edges.items.len == max_edges - graph.edges) return error.GraphTooLarge;
        try edges.append(arena, edge);
    }

    fn validateSuffix(graph: *const Graph, arena: Allocator, io: Io, offset: usize, growth: []const Growth, edges: []const Edge) Error!void {
        const size = graph.vertices.items.len - offset;
        const counts = try arena.alloc(usize, size);
        @memset(counts, 0);
        const children = try arena.alloc(std.ArrayList(usize), size);
        for (children, growth[offset..]) |*list, counts_for_vertex| {
            list.* = try std.ArrayList(usize).initCapacity(arena, counts_for_vertex.dependents + counts_for_vertex.fenced);
        }
        for (edges) |edge| {
            if (edge.predecessor < offset) continue;
            counts[edge.target - offset] += 1;
            children[edge.predecessor - offset].appendAssumeCapacity(edge.target - offset);
        }
        const ready = try arena.alloc(usize, size);
        var end: usize = 0;
        for (counts, 0..) |n, index| {
            if (n != 0) continue;
            ready[end] = index;
            end += 1;
        }
        var read: usize = 0;
        while (read < end) : (read += 1) {
            try io.checkCancel();
            for (children[ready[read]].items) |child| {
                counts[child] -= 1;
                if (counts[child] != 0) continue;
                ready[end] = child;
                end += 1;
            }
        }
        if (end != size) return error.InvalidGraph;
    }

    pub fn state(graph: *const Graph, id: []const u8) ?State {
        const index = graph.names.get(id) orelse return null;
        return graph.vertices.items[index].state;
    }

    pub fn progress(graph: *Graph, id: []const u8, attempts: u32, rebases: u32, dispatch_key: keys.StoredKey) Error!void {
        const index = graph.names.get(id) orelse return error.UnknownNode;
        const entry = &graph.vertices.items[index].state;
        entry.attempts = attempts;
        entry.rebases = rebases;
        entry.dispatch_key = dispatch_key;
    }

    pub fn stage(graph: *Graph, id: []const u8, outcome: Outcome) Error!void {
        const index = graph.names.get(id) orelse return error.UnknownNode;
        const entry = &graph.vertices.items[index].state;
        entry.status = .settled;
        entry.outcome = outcome;
        graph.staged.putAssumeCapacity(index, {});
        graph.cost.settlement.nodes +|= 1;
        graph.cost.settlement.membership +|= 1;
    }

    pub fn reconcile(graph: *Graph) void {
        var staged = graph.staged.keyIterator();
        while (staged.next()) |index| {
            graph.cost.settlement.nodes +|= 1;
            const vertex = &graph.vertices.items[index.*];
            const prior = vertex.propagated;
            const outcome = vertex.state.outcome;
            if (prior == outcome) continue;
            if (prior == null) graph.remaining -= 1;
            vertex.propagated = outcome;
            graph.refresh(index.*);
            const blocked_before = if (prior) |previous| previous.blocks() else false;
            for (vertex.dependents.items) |index_of_dependent| {
                const dependent = &graph.vertices.items[index_of_dependent];
                if (prior == null) dependent.unresolved -= 1;
                if (outcome.blocks() and !blocked_before) dependent.blocked += 1;
                if (!outcome.blocks() and blocked_before) dependent.blocked -= 1;
                graph.cost.settlement.edges +|= 1;
                graph.cost.settlement.nodes +|= 1;
                graph.refresh(index_of_dependent);
            }
            // An earlier reader's first settlement opens a newer writer's file fence.
            for (vertex.fenced.items) |writer| {
                graph.vertices.items[writer].unresolved -= 1;
                graph.cost.settlement.edges +|= 1;
                graph.cost.settlement.nodes +|= 1;
                graph.refresh(writer);
            }
            vertex.fenced.clearRetainingCapacity();
        }
        graph.staged.clearRetainingCapacity();
    }

    pub const Frontier = enum { ready, blocked };

    pub fn frontier(graph: *Graph, allocator: Allocator, kind: Frontier) Allocator.Error![]const usize {
        const set = switch (kind) {
            .ready => graph.ready_set,
            .blocked => graph.blocked_set,
        };
        const items = try allocator.alloc(usize, set.count());
        var cursor = set.keyIterator();
        var index: usize = 0;
        while (cursor.next()) |key| : (index += 1) items[index] = key.*;
        std.mem.sortUnstable(usize, items, {}, earlier);
        graph.cost.frontier.nodes +|= items.len;
        graph.cost.frontier.allocations +|= 2;
        return items;
    }

    pub fn nodeAt(graph: *const Graph, index: usize) ?*const plan.PlanNode {
        if (index >= graph.vertices.items.len) return null;
        return graph.vertices.items[index].node;
    }

    pub fn candidates(graph: *Graph, allocator: Allocator, indices: []const usize) Error![]const plan.scheduling.Candidate {
        const result = try allocator.alloc(plan.scheduling.Candidate, indices.len);
        errdefer allocator.free(result);
        for (result, indices) |*candidate, index| {
            if (index >= graph.vertices.items.len or !graph.ready_set.contains(index)) return error.InvalidTransition;
            const vertex = &graph.vertices.items[index];
            const node = vertex.node;
            candidate.* = .{ .node = .{ .id = node.id, .kind = node.kind, .priority = node.priority }, .order = index, .waited = vertex.state.waited };
        }
        graph.cost.admission.allocations +|= 1 +| result.len;
        graph.cost.admission.nodes +|= result.len;
        graph.cost.admission.membership +|= result.len;
        return result;
    }

    pub fn wait(graph: *Graph, id: []const u8, age: usize) Error!void {
        const index = graph.names.get(id) orelse return error.UnknownNode;
        if (!graph.ready_set.contains(index) or age > model.max_safe_integer) return error.InvalidTransition;
        graph.vertices.items[index].state.waited = age;
    }

    pub fn start(graph: *Graph, id: []const u8) Error!void {
        const index = graph.names.get(id) orelse return error.UnknownNode;
        const vertex = &graph.vertices.items[index];
        if (vertex.state.status != .pending or !graph.ready_set.remove(index)) return error.InvalidTransition;
        vertex.state.status = .running;
        graph.cost.admission.nodes +|= 1;
        graph.cost.admission.membership +|= 1;
    }

    pub fn reorder(graph: *Graph, io: Io, id: []const u8, owners: []const []const u8) Error!void {
        const predecessor = graph.names.get(id) orelse return error.UnknownNode;
        const completed = &graph.vertices.items[predecessor];
        if (completed.state.status != .settled) return error.InvalidTransition;
        var scratch: std.heap.ArenaAllocator = .init(graph.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var targets: IndexSet = .empty;
        for (owners) |owner| {
            try io.checkCancel();
            const target = graph.names.get(owner) orelse continue;
            const vertex = &graph.vertices.items[target];
            if (vertex.state.status != .pending or vertex.dependencies.contains(predecessor)) continue;
            try targets.put(arena, target, {});
        }
        if (targets.count() > max_edges - graph.edges) return error.GraphTooLarge;
        try completed.dependents.ensureUnusedCapacity(graph.allocator, targets.count());
        var iter = targets.keyIterator();
        while (iter.next()) |target| try graph.vertices.items[target.*].dependencies.ensureUnusedCapacity(graph.allocator, 1);
        iter = targets.keyIterator();
        while (iter.next()) |target| {
            const vertex = &graph.vertices.items[target.*];
            vertex.dependencies.putAssumeCapacityNoClobber(predecessor, {});
            completed.dependents.appendAssumeCapacity(target.*);
            vertex.dependsOn(completed.propagated);
            graph.refresh(target.*);
        }
        graph.edges += targets.count();
        graph.cost.update.nodes +|= owners.len;
        graph.cost.update.edges +|= targets.count();
        graph.cost.update.membership +|= 1 +| owners.len +| targets.count();
    }

    /// Reads the declared closure. Reconciliation edges do not create producers.
    /// A not-yet-admitted declaration can name predecessors already indexed.
    pub fn ancestors(graph: *Graph, allocator: Allocator, io: Io, node: *const plan.PlanNode) Error![]const *const plan.PlanNode {
        var seen: IndexSet = .empty;
        defer seen.deinit(allocator);
        var stack: std.ArrayList([]const u8) = .empty;
        defer stack.deinit(allocator);
        var nodes: std.ArrayList(*const plan.PlanNode) = .empty;
        defer nodes.deinit(allocator);
        try stack.appendSlice(allocator, node.depends_on);
        var work: Work = .{ .allocations = 2, .edges = stack.items.len };
        while (stack.pop()) |id| {
            try io.checkCancel();
            work.membership +|= 1;
            if (std.mem.eql(u8, id, node.id)) continue;
            const index = graph.names.get(id) orelse return error.UnknownNode;
            if ((try seen.getOrPut(allocator, index)).found_existing) continue;
            const predecessor = graph.vertices.items[index].node;
            work.membership +|= 1;
            work.nodes +|= 1;
            work.edges +|= predecessor.depends_on.len;
            try nodes.append(allocator, predecessor);
            try stack.appendSlice(allocator, predecessor.depends_on);
        }
        const result = try nodes.toOwnedSlice(allocator);
        addWork(&graph.cost.reachability, work);
        return result;
    }

    fn refresh(graph: *Graph, index: usize) void {
        _ = graph.ready_set.remove(index);
        _ = graph.blocked_set.remove(index);
        const vertex = &graph.vertices.items[index];
        if (vertex.state.status != .pending or vertex.unresolved != 0) return;
        if (vertex.blocked == 0) graph.ready_set.putAssumeCapacityNoClobber(index, {}) else graph.blocked_set.putAssumeCapacityNoClobber(index, {});
    }
};

fn earlier(_: void, left: usize, right: usize) bool {
    return left < right;
}

fn addWork(total: *Work, delta: Work) void {
    total.nodes +|= delta.nodes;
    total.edges +|= delta.edges;
    total.allocations +|= delta.allocations;
    total.membership +|= delta.membership;
}

test "runtime graph rolls back an invalid suffix and keeps discovered orders out of declared ancestry" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "graph",
        .flow = "fixture",
        .nodes = &.{
            .{ .id = "done", .material = .{ .body = .null } },
            .{ .id = "independent", .material = .{ .body = .null } },
        },
    });
    defer compiled.deinit();
    var state_graph = Graph.init(allocator);
    defer state_graph.deinit();
    try state_graph.append(io, compiled.nodes, &.{});
    const duplicate = compiled.nodes[0];
    try std.testing.expectError(error.DuplicateNode, state_graph.append(io, &.{duplicate}, &.{}));

    var cycle: [2]plan.PlanNode = .{ duplicate, duplicate };
    cycle[0].id = "left";
    cycle[1].id = "right";
    cycle[0].depends_on = &.{"right"};
    cycle[1].depends_on = &.{"left"};
    try std.testing.expectError(error.InvalidGraph, state_graph.append(io, &cycle, &.{}));
    try std.testing.expect(state_graph.state("left") == null and state_graph.state("right") == null);
    try std.testing.expectEqual(@as(usize, 2), state_graph.remaining);

    const ready = try state_graph.frontier(allocator, .ready);
    defer allocator.free(ready);
    try std.testing.expectEqualSlices(usize, &.{ 0, 1 }, ready);
    try state_graph.wait("independent", 3);
    const candidates = try state_graph.candidates(allocator, ready);
    defer allocator.free(candidates);
    try std.testing.expectEqual(@as(usize, 3), candidates[1].waited);
    try state_graph.start("done");
    try state_graph.stage("done", .failed);
    try state_graph.reorder(io, "done", &.{ "unknown", "independent", "independent" });
    state_graph.reconcile();
    const blocked = try state_graph.frontier(allocator, .blocked);
    defer allocator.free(blocked);
    try std.testing.expectEqualSlices(usize, &.{1}, blocked);
    const ancestors = try state_graph.ancestors(allocator, io, &compiled.nodes[1]);
    defer allocator.free(ancestors);
    try std.testing.expectEqual(@as(usize, 0), ancestors.len);
    try state_graph.stage("done", .built);
    state_graph.reconcile();
    const unblocked = try state_graph.frontier(allocator, .ready);
    defer allocator.free(unblocked);
    try std.testing.expectEqualSlices(usize, &.{1}, unblocked);
    try std.testing.expectEqual(@as(usize, 1), state_graph.remaining);
}
