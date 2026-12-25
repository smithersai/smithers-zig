//! Deterministic material topology and additional ordering from file effects.
const std = @import("std");
const file_set = @import("file_set.zig");
const model = @import("model.zig");
const overlap = @import("overlap_index.zig");
const Reachability = @import("reachability.zig");
const Allocator = std.mem.Allocator;
const Scope = overlap.Scope;

pub const Error = model.PlanError || Allocator.Error;

pub const Source = model.Source;

pub const Vertex = struct {
    source: Source,
    material: []const usize,
    ordering: std.ArrayList(usize) = .empty,
    conflicts: std.ArrayList(model.ConflictAnnotation) = .empty,
};

pub const Graph = struct {
    vertices: []Vertex,
    sorted: []const usize,
    indices: std.StringHashMapUnmanaged(usize),
};

/// Stands for a reference that no admitted node can satisfy until the walk reaches it.
const unresolved = std.math.maxInt(usize);

/// The supplied arena owns vertices, conflict paths and ordered edges.
pub fn compile(arena: Allocator, scratch: Allocator, sources: []const Source) Error!Graph {
    if (sources.len > model.maximum_nodes) return error.GraphTooLarge;
    const vertices = try arena.alloc(Vertex, sources.len);
    var index: std.StringHashMapUnmanaged(usize) = .empty;
    try index.ensureTotalCapacity(arena, @intCast(sources.len));
    for (sources, 0..) |source, i| {
        if (index.contains(source.draft.id)) return error.DuplicateNode;
        index.putAssumeCapacityNoClobber(source.draft.id, i);
    }
    // Declaration size is bounded apart from the analysis, whose budget must
    // match upstream so that both accept the same recorded plans.
    var admission: Budget = .{};
    for (sources, vertices, 0..) |source, *vertex, i| {
        try admission.charge(source.draft.material.inputs.len);
        vertex.* = .{ .source = source, .material = try dependencies(arena, scratch, sources, index, i) };
    }
    const sorted = try topological(arena, scratch, vertices);

    var folded: std.heap.ArenaAllocator = .init(scratch);
    defer folded.deinit();
    const effects = try folded.allocator().alloc(Effects, sorted.len);
    for (sorted, effects) |vertex, *slot| {
        const declared = sources[vertex].draft.effects;
        slot.* = .{
            .reads = try expand(folded.allocator(), declared.reads, null),
            .produced = try expand(folded.allocator(), declared.writes, declared.removes),
        };
        const removed = if (declared.removes) |paths| paths.len else 0;
        const writes = slot.produced[0 .. slot.produced.len - removed];
        const removals = slot.produced[slot.produced.len - removed ..];
        try admission.charge(writes.len *| removals.len);
        if (try overlap.any(scratch, writes, removals)) return error.InvalidEffects;
    }
    var analysis = try Analysis.init(arena, folded.allocator(), scratch, vertices, sorted, effects);
    try analysis.annotate();
    return .{ .vertices = vertices, .sorted = sorted, .indices = index };
}

const Effects = struct { reads: []const Scope, produced: []const Scope };

fn expand(
    arena: Allocator,
    declarations: []const file_set.Declaration,
    removals: ?[]const []const u8,
) Error![]const Scope {
    var scopes: std.ArrayList(Scope) = .empty;
    for (declarations) |decl| {
        var buf: [1]file_set.Entry = undefined;
        for (decl.expand(&buf)) |entry| try scopes.append(arena, try .init(arena, entry));
    }
    for (removals orelse &.{}) |path| try scopes.append(arena, try .init(arena, .{ .path = path }));
    return scopes.items;
}

fn dependencies(
    arena: Allocator,
    scratch: Allocator,
    sources: []const Source,
    indices: std.StringHashMapUnmanaged(usize),
    i: usize,
) Error![]const usize {
    var out: std.ArrayList(usize) = .empty;
    var seen: std.AutoHashMapUnmanaged(usize, void) = .empty;
    defer seen.deinit(scratch);
    for (sources[i].draft.material.inputs) |input| {
        const from = input.dependency() orelse continue;
        const index = indices.get(from) orelse unresolved;
        if (index == unresolved or sources[index].generation > sources[i].generation) {
            // Nothing after an unresolved reference can be visited.
            try out.append(arena, unresolved);
            break;
        }
        const marker = try seen.getOrPut(scratch, index);
        if (!marker.found_existing) try out.append(arena, index);
    }
    return out.items;
}

/// Reports whichever of an unknown reference and a cycle the declaration-order walk meets first.
fn topological(arena: Allocator, scratch: Allocator, vertices: []const Vertex) Error![]const usize {
    const State = enum { unvisited, visiting, done };
    const Frame = struct { vertex: usize, next: usize = 0 };
    const state = try scratch.alloc(State, vertices.len);
    defer scratch.free(state);
    @memset(state, .unvisited);
    var sorted: std.ArrayList(usize) = .empty;
    try sorted.ensureTotalCapacity(arena, vertices.len);
    var stack: std.ArrayList(Frame) = .empty;
    defer stack.deinit(scratch);
    for (vertices, 0..) |_, i| {
        if (state[i] == .done) continue;
        state[i] = .visiting;
        try stack.append(scratch, .{ .vertex = i });
        while (stack.items.len != 0) {
            const frame = &stack.items[stack.items.len - 1];
            const edges = vertices[frame.vertex].material;
            if (frame.next == edges.len) {
                state[frame.vertex] = .done;
                sorted.appendAssumeCapacity(frame.vertex);
                stack.items.len -= 1;
                continue;
            }
            const dep = edges[frame.next];
            if (dep == unresolved) return error.UnknownDependency;
            frame.next += 1;
            switch (state[dep]) {
                .done => {},
                .visiting => return error.Cycle,
                .unvisited => {
                    state[dep] = .visiting;
                    try stack.append(scratch, .{ .vertex = dep });
                },
            }
        }
    }
    return sorted.items;
}

pub const Budget = struct {
    work: usize = 0,
    pairs: usize = 0,

    /// Counts work that the next `check` settles, where upstream also defers its refusal.
    pub fn add(budget: *Budget, units: usize) void {
        budget.work +|= units;
    }

    pub fn check(budget: Budget) model.PlanError!void {
        if (budget.work > 10_000_000 or budget.pairs > 250_000) return error.GraphTooLarge;
    }

    pub fn charge(budget: *Budget, units: usize) model.PlanError!void {
        budget.add(units);
        try budget.check();
    }

    fn pair(budget: *Budget, comparisons: usize) model.PlanError!void {
        budget.pairs += 1;
        try budget.charge(32 +| comparisons);
    }
};

/// Orders one generation at a time. Every index below is a position in the sorted plan.
const Analysis = struct {
    arena: Allocator,
    scratch: Allocator,
    vertices: []Vertex,
    sorted: []const usize,
    effects: []const Effects,
    candidates: overlap.Index,
    reach: Reachability,
    budget: Budget = .{},

    fn init(
        arena: Allocator,
        temporary: Allocator,
        scratch: Allocator,
        vertices: []Vertex,
        sorted: []const usize,
        effects: []const Effects,
    ) Allocator.Error!Analysis {
        const produced = try temporary.alloc([]const Scope, sorted.len);
        for (effects, produced) |effect, *scopes| scopes.* = effect.produced;
        const positions = try temporary.alloc(usize, sorted.len);
        for (sorted, 0..) |vertex, position| positions[vertex] = position;
        var reach: Reachability = try .init(temporary, sorted.len);
        for (sorted, 0..) |vertex, position| {
            for (vertices[vertex].material) |dependency| try reach.declare(position, positions[dependency]);
        }
        return .{
            .arena = arena,
            .scratch = scratch,
            .vertices = vertices,
            .sorted = sorted,
            .effects = effects,
            .candidates = try .init(temporary, produced),
            .reach = reach,
        };
    }

    fn annotate(analysis: *Analysis) Error!void {
        var start: usize = 0;
        while (start < analysis.sorted.len) {
            const generation = analysis.vertexAt(start).source.generation;
            var end = start + 1;
            while (end < analysis.sorted.len and analysis.vertexAt(end).source.generation == generation) end += 1;
            for (start..end) |writer| try analysis.orderWriter(writer, start);
            for (start..end) |reader| try analysis.orderReader(reader, end);
            start = end;
        }
    }

    fn vertexAt(analysis: *Analysis, position: usize) *Vertex {
        return &analysis.vertices[analysis.sorted[position]];
    }

    fn orderWriter(analysis: *Analysis, right: usize, start: usize) Error!void {
        const produced = analysis.effects[right].produced;
        if (produced.len == 0) return;
        const later = analysis.vertexAt(right);
        const matches = try analysis.candidates.select(produced);
        try analysis.budget.charge(matches.len +| produced.len);
        for (matches) |left| {
            if (left >= right) break;
            const before = analysis.effects[left].produced;
            try analysis.budget.pair(before.len *| produced.len);
            if (!try overlap.any(analysis.scratch, before, produced)) continue;
            if (try analysis.reach.reaches(&analysis.budget, right, left)) {
                try analysis.budget.check();
                continue;
            }
            const earlier = analysis.vertexAt(left);
            const strategy: model.ConflictStrategy = @fromBackingInt(@intCast(@max(
                @backingInt(earlier.source.draft.conflict_strategy),
                @backingInt(later.source.draft.conflict_strategy),
            )));
            if (strategy == .fail) return error.OverlapForbidden;
            const paths = try analysis.overlapPaths(before, produced);
            const runtime: model.RuntimeStrategy = @fromBackingInt(@intCast(@max(
                @backingInt(earlier.source.draft.runtime_strategy),
                @backingInt(later.source.draft.runtime_strategy),
            )));
            if (left >= start) try earlier.conflicts.append(analysis.arena, .{
                .with = later.source.draft.id,
                .paths = paths,
                .strategy = strategy,
                .runtime = runtime,
            });
            try later.conflicts.append(analysis.arena, .{
                .with = earlier.source.draft.id,
                .paths = paths,
                .strategy = strategy,
                .runtime = runtime,
            });
            if (strategy == .serialize) try analysis.order(right, left);
            try analysis.budget.check();
        }
    }

    fn orderReader(analysis: *Analysis, reader: usize, end: usize) Error!void {
        const reads = analysis.effects[reader].reads;
        if (reads.len == 0) return;
        const matches = try analysis.candidates.select(reads);
        try analysis.budget.charge(matches.len +| reads.len);
        for (matches) |writer| {
            if (writer >= end) break;
            const produced = analysis.effects[writer].produced;
            try analysis.budget.pair(if (writer == reader) 0 else reads.len *| produced.len);
            if (writer == reader or !try overlap.any(analysis.scratch, reads, produced)) continue;
            if (try analysis.reach.reaches(&analysis.budget, reader, writer)) continue;
            if (try analysis.reach.reaches(&analysis.budget, writer, reader)) {
                // A material read-before-write edge intentionally selects earlier bytes.
                if (try analysis.reach.declares(&analysis.budget, writer, reader)) continue;
                const own = analysis.effects[reader].produced;
                analysis.budget.add(produced.len *| (reads.len +| own.len));
                for (produced) |*output| {
                    const scope = output[0..1];
                    if (!try overlap.any(analysis.scratch, reads, scope)) continue;
                    if (try overlap.any(analysis.scratch, own, scope)) continue;
                    try analysis.budget.check();
                    return error.Cycle;
                }
                continue;
            }
            try analysis.order(reader, writer);
        }
    }

    fn order(analysis: *Analysis, from: usize, to: usize) Error!void {
        try analysis.vertexAt(from).ordering.append(analysis.arena, analysis.sorted[to]);
        try analysis.reach.connect(&analysis.budget, from, to);
    }

    fn overlapPaths(analysis: *Analysis, left: []const Scope, right: []const Scope) Error![]const []const u8 {
        var paths: std.ArrayList([]const u8) = .empty;
        for (left) |*scope| {
            if (try overlap.any(analysis.scratch, scope[0..1], right)) {
                try paths.append(analysis.arena, try scope.declared.describe(analysis.arena));
            }
        }
        return paths.items;
    }
};
