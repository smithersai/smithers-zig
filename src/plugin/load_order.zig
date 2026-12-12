//! Deterministic dependency ordering and iterative strong component detection.
const std = @import("std");
const contribution = @import("contribution.zig");

const Allocator = std.mem.Allocator;
const Indices = std.ArrayList(usize);
pub const Node = struct {
    id: []const u8,
    tier: contribution.Tier,
    dependencies: []const []const u8 = &.{},
};

pub const Wait = struct { index: usize, cyclic: bool };
pub const Order = struct { sorted: []const usize, waiting: []const Wait };
const Links = struct { depends: Indices = .empty, dependents: Indices = .empty, pending: usize = 0 };

fn precedes(nodes: []const Node, left: usize, right: usize) std.math.Order {
    const tier = std.math.order(@backingInt(nodes[left].tier), @backingInt(nodes[right].tier));
    return if (tier == .eq) std.mem.order(u8, nodes[left].id, nodes[right].id) else tier;
}

/// IDs are unique at this point. Unknown dependencies are checked when
/// each sorted candidate is admitted against the set that actually loaded.
pub fn sort(arena: Allocator, nodes: []const Node) Allocator.Error!Order {
    var by_id: std.StringHashMapUnmanaged(usize) = .{};
    for (nodes, 0..) |node, index| try by_id.put(arena, node.id, index);
    const edges = try arena.alloc(Links, nodes.len);
    @memset(edges, .{});
    for (nodes, 0..) |node, index| {
        for (node.dependencies) |name| {
            const dependency = by_id.get(name) orelse continue;
            try edges[index].depends.append(arena, dependency);
            try edges[dependency].dependents.append(arena, index);
        }
    }
    var ready = std.PriorityQueue(usize, []const Node, precedes).initContext(nodes);
    for (edges, 0..) |*edge, index| {
        edge.pending = edge.depends.items.len;
        if (edge.pending == 0) try ready.push(arena, index);
    }
    var sorted: Indices = .empty;
    while (ready.pop()) |index| {
        try sorted.append(arena, index);
        for (edges[index].dependents.items) |dependent| {
            const downstream = &edges[dependent];
            downstream.pending -= 1;
            if (downstream.pending == 0) try ready.push(arena, dependent);
        }
    }
    const waiting = if (sorted.items.len == nodes.len) &.{} else try waitingOnCycles(arena, nodes, edges);
    return .{ .sorted = sorted.items, .waiting = waiting };
}

const Frame = struct { index: usize, next: usize = 0 };

fn waitingOnCycles(arena: Allocator, nodes: []const Node, edges: []const Links) Allocator.Error![]const Wait {
    const visited = try arena.alloc(bool, nodes.len);
    @memset(visited, false);
    var frames: std.ArrayList(Frame) = .empty;
    var finished: Indices = .empty;
    for (edges, 0..) |edge, root| {
        if (edge.pending == 0 or visited[root]) continue;
        visited[root] = true;
        try frames.append(arena, .{ .index = root });
        while (frames.items.len != 0) {
            const current = &frames.items[frames.items.len - 1];
            const links = edges[current.index].depends.items;
            if (current.next == links.len) {
                try finished.append(arena, current.index);
                _ = frames.pop();
                continue;
            }
            const next = links[current.next];
            current.next += 1;
            if (edges[next].pending == 0 or visited[next]) continue;
            visited[next] = true;
            try frames.append(arena, .{ .index = next });
        }
    }

    @memset(visited, false);
    var pending: Indices = .empty;
    var members: Indices = .empty;
    var waiting: std.ArrayList(Wait) = .empty;
    while (finished.pop()) |root| {
        if (visited[root]) continue;
        visited[root] = true;
        try pending.append(arena, root);
        while (pending.pop()) |index| {
            try members.append(arena, index);
            for (edges[index].dependents.items) |next| {
                if (edges[next].pending == 0 or visited[next]) continue;
                visited[next] = true;
                try pending.append(arena, next);
            }
        }
        const cyclic = members.items.len > 1 or std.mem.findScalar(usize, edges[root].depends.items, root) != null;
        for (members.items) |index| try waiting.append(arena, .{ .index = index, .cyclic = cyclic });
        members.clearRetainingCapacity();
    }
    std.mem.sortUnstable(Wait, waiting.items, nodes, struct {
        fn less(all: []const Node, left: Wait, right: Wait) bool {
            return std.mem.order(u8, all[left.index].id, all[right.index].id) == .lt;
        }
    }.less);
    return waiting.items;
}

test "plugin dependency order respects tier priority and identifies exact cycle members" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const result = try sort(arena.allocator(), &.{
        .{ .id = "zz", .tier = .personal },
        .{ .id = "above", .tier = .repository, .dependencies = &.{"cycle-b"} },
        .{ .id = "aa", .tier = .repository, .dependencies = &.{"bb"} },
        .{ .id = "cycle-b", .tier = .@"built-in", .dependencies = &.{"cycle-c"} },
        .{ .id = "bb", .tier = .@"built-in", .dependencies = &.{"not-installed"} },
        .{ .id = "cycle-c", .tier = .repository, .dependencies = &.{"cycle-b"} },
        .{ .id = "self", .tier = .personal, .dependencies = &.{"self"} },
    });
    try std.testing.expectEqualSlices(usize, &.{ 4, 2, 0 }, result.sorted);
    try std.testing.expectEqualSlices(Wait, &.{
        .{ .index = 1, .cyclic = false },
        .{ .index = 3, .cyclic = true },
        .{ .index = 5, .cyclic = true },
        .{ .index = 6, .cyclic = true },
    }, result.waiting);
}
