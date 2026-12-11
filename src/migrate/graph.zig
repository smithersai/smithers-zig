//! Deterministic, iterative workflow dependency and shared-source walks.
const std = @import("std");
const model = @import("model.zig");
const Allocator = model.Allocator;
const Error = model.Error;
const Text = []const u8;

const Edge = struct { path: Text, relative: bool };

pub const Graph = struct {
    edges: std.StringHashMapUnmanaged(std.ArrayList(Edge)) = .empty,

    pub fn build(arena: Allocator, imports: []const model.Import) Error!Graph {
        var graph: Graph = .{};
        for (imports) |entry| {
            if (entry.kind != .relative and entry.kind != .mdx) continue;
            try model.validatePath(entry.file);
            try model.validatePath(entry.specifier);
            const found = try graph.edges.getOrPut(arena, entry.file);
            if (!found.found_existing) found.value_ptr.* = .empty;
            try found.value_ptr.append(arena, .{ .path = entry.specifier, .relative = entry.kind == .relative });
        }
        var lists = graph.edges.valueIterator();
        while (lists.next()) |list| std.mem.sort(Edge, list.items, {}, edgeLess);
        return graph;
    }

    fn edgeLess(_: void, left: Edge, right: Edge) bool {
        if (model.equal(left.path, right.path)) return left.relative and !right.relative;
        return model.less({}, left.path, right.path);
    }

    fn dependencies(graph: Graph, path: Text) []const Edge {
        return if (graph.edges.get(path)) |found| found.items else &.{};
    }

    pub const Ordered = struct {
        paths: []const Text,
        cycles: []const []const Text,
    };

    const Mark = union(enum) { visiting: usize, done };
    const Frame = struct { path: Text, index: usize = 0 };

    pub fn order(graph: Graph, arena: Allocator, paths: []const Text) Error!Ordered {
        const sorted = try arena.dupe(Text, paths);
        std.mem.sort(Text, sorted, {}, model.less);
        var known: std.StringHashMapUnmanaged(void) = .empty;
        for (sorted) |path| try known.put(arena, path, {});
        var states: std.StringHashMapUnmanaged(Mark) = .empty;
        var frames: std.ArrayList(Frame) = .empty;
        var ordered: std.ArrayList(Text) = .empty;
        var cycles: std.ArrayList([]const Text) = .empty;

        for (sorted) |path| {
            if (states.contains(path)) continue;
            try push(arena, &frames, &states, path);
            while (frames.items.len > 0) {
                const frame = &frames.items[frames.items.len - 1];
                const edges = graph.dependencies(frame.path);
                if (frame.index == edges.len) {
                    try ordered.append(arena, frame.path);
                    states.getPtr(frame.path).?.* = .done;
                    _ = frames.pop();
                    continue;
                }
                const edge = edges[frame.index];
                const duplicate = frame.index > 0 and model.equal(edges[frame.index - 1].path, edge.path);
                frame.index += 1;
                if (!edge.relative or duplicate or model.equal(edge.path, frame.path) or !known.contains(edge.path)) continue;

                if (states.get(edge.path)) |state| {
                    switch (state) {
                        .done => {},
                        .visiting => |start| {
                            const chain = frames.items[start..];
                            const cycle = try arena.alloc(Text, chain.len + 1);
                            for (chain, cycle[0..chain.len]) |step, *entry| entry.* = step.path;
                            cycle[chain.len] = edge.path;
                            try cycles.append(arena, cycle);
                        },
                    }
                } else {
                    try push(arena, &frames, &states, edge.path);
                }
            }
        }
        return .{ .paths = try ordered.toOwnedSlice(arena), .cycles = try cycles.toOwnedSlice(arena) };
    }

    fn push(arena: Allocator, frames: *std.ArrayList(Frame), states: *std.StringHashMapUnmanaged(Mark), path: Text) Error!void {
        try states.put(arena, path, .{ .visiting = frames.items.len });
        try frames.append(arena, .{ .path = path });
    }

    pub fn reachable(
        graph: Graph,
        arena: Allocator,
        path: Text,
        depth: usize,
    ) Allocator.Error!std.StringHashMapUnmanaged(void) {
        var visited: std.StringHashMapUnmanaged(void) = .empty;
        var queue: std.ArrayList(Text) = .empty;
        try queue.append(arena, path);
        var start: usize = 0;
        for (0..depth) |_| {
            const end = queue.items.len;
            if (start == end) break;
            for (start..end) |index| {
                for (graph.dependencies(queue.items[index])) |edge| {
                    const found = try visited.getOrPut(arena, edge.path);
                    if (!found.found_existing) try queue.append(arena, edge.path);
                }
            }
            start = end;
        }
        return visited;
    }
};
