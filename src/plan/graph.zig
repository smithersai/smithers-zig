//! Deterministic material topology and additional ordering from file effects.
const std = @import("std");
const file_set = @import("file_set.zig");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;

pub const Error = model.PlanError || Allocator.Error;

pub const Source = model.Source;

pub const Vertex = struct {
    source: Source,
    material: []const usize,
    ordering: std.ArrayList(usize) = .empty,
    conflicts: std.ArrayList(model.ConflictAnnotation) = .empty,
    reads: []const file_set.Entry,
    produced: []const file_set.Entry,
};

pub const Graph = struct {
    vertices: []Vertex,
    sorted: []const usize,
    indices: std.StringHashMapUnmanaged(usize),
};

/// The supplied arena owns vertices, effect paths and ordered edges.
pub fn compile(arena: Allocator, scratch: Allocator, sources: []const Source) Error!Graph {
    if (sources.len > model.maximum_nodes) return error.GraphTooLarge;
    const vertices = try arena.alloc(Vertex, sources.len);
    var index: std.StringHashMapUnmanaged(usize) = .empty;
    try index.ensureTotalCapacity(arena, @intCast(sources.len));
    for (sources, 0..) |source, i| {
        if (index.contains(source.draft.id)) return error.DuplicateNode;
        index.putAssumeCapacityNoClobber(source.draft.id, i);
    }
    var budget: Budget = .{};
    for (sources, vertices, 0..) |source, *vertex, i| {
        try budget.charge(source.draft.material.inputs.len);
        const deps = try dependencies(arena, scratch, sources, index, i);
        vertex.* = .{
            .source = source,
            .material = deps,
            .reads = try expand(arena, source.draft.effects.reads, null),
            .produced = try expand(arena, source.draft.effects.writes, source.draft.effects.removes),
        };
        try validateEffects(scratch, vertex, &budget);
    }
    const sorted = try topological(arena, scratch, vertices);
    const marks = try scratch.alloc(u32, vertices.len);
    defer scratch.free(marks);
    @memset(marks, 0);
    const stack = try scratch.alloc(usize, vertices.len);
    defer scratch.free(stack);
    var analysis: Analysis = .{
        .arena = arena,
        .scratch = scratch,
        .vertices = vertices,
        .sorted = sorted,
        .marks = marks,
        .stack = stack,
        .budget = budget,
    };
    try analysis.annotate();
    return .{ .vertices = vertices, .sorted = sorted, .indices = index };
}

fn expand(
    arena: Allocator,
    declarations: []const file_set.Declaration,
    removals: ?[]const []const u8,
) Allocator.Error![]const file_set.Entry {
    var entries: std.ArrayList(file_set.Entry) = .empty;
    for (declarations) |decl| {
        var buf: [1]file_set.Entry = undefined;
        try entries.appendSlice(arena, decl.expand(&buf));
    }
    for (removals orelse &.{}) |path| try entries.append(arena, .{ .path = path });
    return entries.items;
}

fn validateEffects(scratch: Allocator, vertex: *const Vertex, budget: *Budget) Error!void {
    const removals = vertex.source.draft.effects.removes orelse return;
    const writes = vertex.produced[0 .. vertex.produced.len - removals.len];
    try budget.charge(writes.len *| removals.len);
    for (removals) |path| {
        for (writes) |written| {
            if (try file_set.overlaps(scratch, written, .{ .path = path })) return error.InvalidEffects;
        }
    }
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
        const index = indices.get(from) orelse return error.UnknownDependency;
        if (sources[index].generation > sources[i].generation) return error.UnknownDependency;
        const marker = try seen.getOrPut(scratch, index);
        if (!marker.found_existing) try out.append(arena, index);
    }
    return out.items;
}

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

const Budget = struct {
    work: usize = 0,
    pairs: usize = 0,

    fn charge(budget: *Budget, units: usize) model.PlanError!void {
        budget.work +|= units;
        if (budget.work > 10_000_000) return error.GraphTooLarge;
    }

    fn pair(budget: *Budget) model.PlanError!void {
        budget.pairs += 1;
        if (budget.pairs > 250_000) return error.GraphTooLarge;
        try budget.charge(32);
    }
};

const Analysis = struct {
    arena: Allocator,
    scratch: Allocator,
    vertices: []Vertex,
    sorted: []const usize,
    marks: []u32,
    stack: []usize,
    stamp: u32 = 0,
    budget: Budget,

    fn annotate(analysis: *Analysis) Error!void {
        var start: usize = 0;
        while (start < analysis.sorted.len) {
            const generation = analysis.vertices[analysis.sorted[start]].source.generation;
            var end = start + 1;
            while (end < analysis.sorted.len and
                analysis.vertices[analysis.sorted[end]].source.generation == generation) : (end += 1)
            {}
            for (analysis.sorted[start..end], start..) |later, position| {
                if (analysis.vertices[later].produced.len == 0) continue;
                for (analysis.sorted[0..position], 0..) |earlier, prior| {
                    if (analysis.vertices[earlier].produced.len != 0) {
                        try analysis.writers(earlier, later, prior >= start);
                    }
                }
            }
            for (analysis.sorted[start..end]) |reader| {
                if (analysis.vertices[reader].reads.len == 0) continue;
                for (analysis.sorted[0..end]) |writer| {
                    if (reader != writer and analysis.vertices[writer].produced.len != 0) {
                        try analysis.addReadOrder(reader, writer);
                    }
                }
            }
            start = end;
        }
    }

    fn writers(analysis: *Analysis, left: usize, right: usize, same_generation: bool) Error!void {
        const earlier = &analysis.vertices[left];
        const later = &analysis.vertices[right];
        const paths = try analysis.overlapPaths(earlier.produced, later.produced);
        if (paths.len == 0) return;
        try analysis.budget.pair();
        if (try analysis.reaches(right, left, false)) return;
        const strategy: model.ConflictStrategy = @fromBackingInt(@intCast(@max(
            @backingInt(earlier.source.draft.conflict_strategy),
            @backingInt(later.source.draft.conflict_strategy),
        )));
        if (strategy == .fail) return error.OverlapForbidden;
        const runtime: model.RuntimeStrategy = @fromBackingInt(@intCast(@max(
            @backingInt(earlier.source.draft.runtime_strategy),
            @backingInt(later.source.draft.runtime_strategy),
        )));
        if (same_generation) try earlier.conflicts.append(analysis.arena, .{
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
        if (strategy == .serialize) try later.ordering.append(analysis.arena, left);
    }

    fn addReadOrder(analysis: *Analysis, read_index: usize, write_index: usize) Error!void {
        const reading = &analysis.vertices[read_index];
        const produced = analysis.vertices[write_index].produced;
        if (!try analysis.anyOverlap(reading.reads, produced)) return;
        try analysis.budget.pair();
        if (try analysis.reaches(read_index, write_index, false)) return;
        if (try analysis.reaches(write_index, read_index, false)) {
            // A material read-before-write edge intentionally selects earlier bytes.
            if (try analysis.reaches(write_index, read_index, true)) return;
            for (produced) |entry| {
                if (try analysis.anyOverlap(reading.reads, &.{entry}) and
                    !try analysis.anyOverlap(reading.produced, &.{entry})) return error.Cycle;
            }
            return;
        }
        try reading.ordering.append(analysis.arena, write_index);
    }

    fn overlapPaths(
        analysis: *Analysis,
        left: []const file_set.Entry,
        right: []const file_set.Entry,
    ) Error![]const []const u8 {
        var paths: std.ArrayList([]const u8) = .empty;
        for (left) |entry| {
            if (try analysis.anyOverlap(&.{entry}, right)) {
                try paths.append(analysis.arena, try entry.describe(analysis.arena));
            }
        }
        return paths.items;
    }

    fn anyOverlap(analysis: *Analysis, left: []const file_set.Entry, right: []const file_set.Entry) Error!bool {
        try analysis.budget.charge(left.len *| right.len);
        for (left) |a| for (right) |b| {
            if (try file_set.overlaps(analysis.scratch, a, b)) return true;
        };
        return false;
    }

    fn reaches(analysis: *Analysis, start: usize, end: usize, declared: bool) Error!bool {
        analysis.stamp += 1;
        var len: usize = 1;
        analysis.stack[0] = start;
        analysis.marks[start] = analysis.stamp;
        while (len != 0) {
            len -= 1;
            const current = analysis.stack[len];
            if (current == end) return true;
            const vertex = analysis.vertices[current];
            try analysis.queue(vertex.material, &len);
            if (!declared) try analysis.queue(vertex.ordering.items, &len);
        }
        return false;
    }

    fn queue(analysis: *Analysis, incoming: []const usize, len: *usize) Error!void {
        try analysis.budget.charge(incoming.len);
        for (incoming) |next| {
            if (analysis.marks[next] == analysis.stamp) continue;
            analysis.marks[next] = analysis.stamp;
            analysis.stack[len.*] = next;
            len.* += 1;
        }
    }
};
