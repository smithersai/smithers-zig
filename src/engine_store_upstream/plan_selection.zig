//! Advisory selection for immutable plan nodes and pinned beliefs.
const std = @import("std");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const plan_model = @import("../plan/model.zig");
const runtime = @import("runtime_graph.zig");

pub const wire = @import("plan_selection_wire.zig");
pub const scope = @import("plan_selection_scope.zig");
pub const Edge = wire.Edge;
pub const Snapshot = wire.Snapshot;
pub const Verdict = wire.Verdict;
pub const Error = wire.Error || std.Io.Cancelable;

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Candidate = struct {
    node_id: []const u8,
    plan_key: keys.StoredKey,
    stats: ?struct { failures: u53, runs: u53 } = null,
};

pub const Policy = struct { defer_below: f64 = 0 };

pub const Input = struct {
    changed: []const []const u8,
    sinks: []const Candidate,
    present: []const []const u8,
    beliefs: Snapshot,
    policy: Policy,
};

pub const Selected = struct { node_id: []const u8, verdict: Verdict };

pub const Selector = struct {
    context: ?*anyopaque = null,
    select: *const fn (?*anyopaque, Allocator, Io, Input) Error![]const Selected,

    pub const noop: Selector = .{ .select = admitAll };

    pub fn heuristic(work: ?*scope.Work) Selector {
        return .{ .context = work, .select = choose };
    }
};

pub const Deferral = struct {
    plan_key: keys.StoredKey,
    edge: Edge,
    likelihood: f64,
};

pub const Observation = union(enum) {
    overridden,
    proposed: struct { index: usize, proposal: Verdict.Proposal },
    inconsistent: struct {
        index: usize,
        node_id: []const u8,
        verdict: enum { Defer, Propose },
        reason: enum { @"not-a-deferrable-sink", @"proposes-a-present-node" },
    },
};

pub const Options = struct {
    changed: []const []const u8 = &.{},
    beliefs: Snapshot = .{},
    policy: Policy = .{},
    full: bool = false,
};

pub const Passive = union(enum) {
    skip: []const usize,
    defer_nodes: []const Marked,
    dispatch: []const usize,

    pub const Marked = struct { index: usize, deferral: Deferral };
};

pub const Consulted = struct {
    arena: std.heap.ArenaAllocator,
    plan_id: []const u8,
    observations: []const Observation,
    postponed: std.StringHashMapUnmanaged(Deferral) = .empty,

    pub fn deinit(consulted: *Consulted) void {
        consulted.arena.deinit();
        consulted.* = undefined;
    }

    /// Consult this only while processing the ready frontier. A blocked
    /// node must settle skipped before any ready deferral is considered.
    pub fn deferral(consulted: *const Consulted, node: plan.PlanNode) ?Deferral {
        const recorded = consulted.postponed.get(node.id) orelse return null;
        if (!std.mem.eql(u8, &recorded.plan_key.hash, &node.key.hash)) return null;
        return recorded;
    }

    /// One step of the passive frontier. Emit each debt before its deferred
    /// settlement, reconcile the graph, and repeat until work can dispatch.
    pub fn nextPassive(consulted: *const Consulted, arena: Allocator, graph: *runtime.Graph) Error!Passive {
        const blocked = try graph.frontier(arena, .blocked);
        if (blocked.len != 0) return .{ .skip = blocked };
        const ready = try graph.frontier(arena, .ready);
        var marked: std.ArrayList(Passive.Marked) = .empty;
        for (ready) |index| {
            const node = graph.nodeAt(index) orelse return error.InvalidSelection;
            if (consulted.deferral(node.*)) |debt| try marked.append(arena, .{ .index = index, .deferral = debt });
        }
        if (marked.items.len != 0) return .{ .defer_nodes = marked.items };
        return .{ .dispatch = ready };
    }
};

/// Invoke the selected policy once for the immutable plan. Accepted verdicts
/// only mark sinks. The caller owns journal order and passive settlement.
pub fn consult(allocator: Allocator, io: Io, compiled: plan.Plan, selector: Selector, options: Options) Error!Consulted {
    var owned: std.heap.ArenaAllocator = .init(allocator);
    errdefer owned.deinit();
    const arena = owned.allocator();
    const plan_id = try arena.dupe(u8, compiled.plan_id);
    if (options.full) {
        const observations = try arena.dupe(Observation, &.{.overridden});
        return .{ .arena = owned, .plan_id = plan_id, .observations = observations };
    }
    if (compiled.nodes.len > plan_model.maximum_nodes) return error.InvalidSelection;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    var present: std.StringArrayHashMapUnmanaged(void) = .empty;
    try present.put(temporary, compiled.flow, {});
    for (compiled.nodes) |node| try present.put(temporary, node.id, {});
    var consumed: std.StringHashMapUnmanaged(void) = .empty;
    for (compiled.nodes) |node| {
        try io.checkCancel();
        for (node.depends_on) |id| try consumed.put(temporary, id, {});
    }
    var sinks: std.ArrayList(Candidate) = .empty;
    var sink_keys: std.StringHashMapUnmanaged(keys.StoredKey) = .empty;
    for (compiled.nodes) |node| {
        if (consumed.contains(node.id)) continue;
        try sinks.append(temporary, .{ .node_id = node.id, .plan_key = node.key });
        try sink_keys.put(temporary, node.id, node.key);
    }
    const selected = try selector.select(selector.context, temporary, io, .{
        .changed = options.changed,
        .sinks = sinks.items,
        .present = present.keys(),
        .beliefs = options.beliefs,
        .policy = options.policy,
    });
    var postponed: std.StringHashMapUnmanaged(Deferral) = .empty;
    var observations: std.ArrayList(Observation) = .empty;
    for (selected, 0..) |entry, index| {
        try io.checkCancel();
        if (!wire.validName(entry.node_id) or !entry.verdict.valid()) return error.InvalidSelection;
        switch (entry.verdict) {
            .admit => {},
            .defer_node => |debt| {
                if (sink_keys.get(entry.node_id)) |key| {
                    const slot = try postponed.getOrPut(arena, entry.node_id);
                    if (!slot.found_existing) slot.key_ptr.* = try arena.dupe(u8, entry.node_id);
                    slot.value_ptr.* = .{ .plan_key = key, .edge = try debt.edge.clone(arena), .likelihood = debt.likelihood };
                } else {
                    try observations.append(arena, .{ .inconsistent = .{
                        .index = index,
                        .node_id = try arena.dupe(u8, entry.node_id),
                        .verdict = .Defer,
                        .reason = .@"not-a-deferrable-sink",
                    } });
                }
            },
            .propose => |proposal| {
                if (present.contains(entry.node_id)) {
                    try observations.append(arena, .{ .inconsistent = .{
                        .index = index,
                        .node_id = try arena.dupe(u8, entry.node_id),
                        .verdict = .Propose,
                        .reason = .@"proposes-a-present-node",
                    } });
                } else {
                    try observations.append(arena, .{ .proposed = .{
                        .index = index,
                        .proposal = .{
                            .flow = try arena.dupe(u8, proposal.flow),
                            .edge = try proposal.edge.clone(arena),
                            .confidence = proposal.confidence,
                        },
                    } });
                }
            },
        }
    }
    return .{
        .arena = owned,
        .plan_id = plan_id,
        .observations = observations.items,
        .postponed = postponed,
    };
}

fn admitAll(_: ?*anyopaque, arena: Allocator, io: Io, input: Input) Error![]const Selected {
    try io.checkCancel();
    const selected = try arena.alloc(Selected, input.sinks.len);
    for (input.sinks, selected) |sink, *result| result.* = .{ .node_id = sink.node_id, .verdict = .admit };
    return selected;
}

fn choose(context: ?*anyopaque, arena: Allocator, io: Io, input: Input) Error![]const Selected {
    if (!input.beliefs.valid()) return error.InvalidSelection;
    const work: ?*scope.Work = if (context) |pointer| @ptrCast(@alignCast(pointer)) else null;
    var matcher: scope.Matcher = .{ .arena = arena, .work = work };
    var matches: std.StringHashMapUnmanaged(bool) = .empty;
    var best: std.StringArrayHashMapUnmanaged(Edge) = .empty;
    for (input.beliefs.edges) |edge| {
        try io.checkCancel();
        if (edge.validFromMs > input.beliefs.pinnedAtMs) continue;
        const live = try matches.getOrPut(arena, edge.scope);
        if (!live.found_existing) live.value_ptr.* = try anyPath(io, &matcher, edge.scope, input.changed);
        if (!live.value_ptr.*) continue;
        const previous = try best.getOrPut(arena, edge.affects);
        if (!previous.found_existing or edge.confidence > previous.value_ptr.confidence)
            previous.value_ptr.* = edge;
    }
    var result: std.ArrayList(Selected) = .empty;
    for (input.sinks) |sink| {
        try io.checkCancel();
        var verdict: Verdict = .admit;
        if (best.get(sink.node_id)) |edge| {
            const failure_rate = if (sink.stats) |stats|
                @as(f64, @floatFromInt(stats.failures)) / @as(f64, @floatFromInt(@max(stats.runs, 1)))
            else
                0;
            const likelihood = @max(edge.confidence, failure_rate);
            if (likelihood < input.policy.defer_below)
                verdict = .{ .defer_node = .{ .edge = edge, .likelihood = likelihood } };
        }
        try result.append(arena, .{ .node_id = sink.node_id, .verdict = verdict });
    }
    var present: std.StringHashMapUnmanaged(void) = .empty;
    for (input.present) |name| try present.put(arena, name, {});
    for (best.keys(), best.values()) |flow, edge| {
        if (present.contains(flow)) continue;
        try result.append(arena, .{ .node_id = flow, .verdict = .{ .propose = .{
            .flow = flow,
            .edge = edge,
            .confidence = edge.confidence,
        } } });
    }
    return result.items;
}

fn anyPath(io: Io, matcher: *scope.Matcher, pattern: []const u8, changed: []const []const u8) Error!bool {
    for (changed) |path| {
        try io.checkCancel();
        if (try matcher.match(pattern, path)) return true;
    }
    return false;
}
