//! Read-only dependency queries. Declarations may contain cycles that a
//! planner cannot execute, so reachability is separate from scheduling.
const std = @import("std");
const targets = @import("../targets.zig");
const js = @import("../canonical/js_case.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Text = []const u8;

pub const Edge = struct { from: Text, to: Text, kind: Text };
pub const max_edges = 200_000;
const Direction = enum { deps, rdeps, owners };

pub const Request = struct {
    direction: Direction,
    label: Text,

    /// Null leaves a plain target pattern for the index to resolve.
    pub fn parse(expression: Text) !?Request {
        inline for (std.enums.values(Direction)) |direction| {
            const prefix = @tagName(direction) ++ "(";
            if (std.mem.startsWith(u8, expression, prefix)) {
                if (!std.mem.endsWith(u8, expression, ")")) return error.InvalidQuery;
                const label = try js.trim(expression[prefix.len .. expression.len - 1]);
                if (label.len == 0) return error.InvalidQuery;
                return .{ .direction = direction, .label = label };
            }
        }
        return null;
    }
};

const Walk = struct {
    seen: std.DynamicBitSetUnmanaged,
    pending: std.ArrayList(usize) = .empty,
    remaining: usize = max_edges,

    fn visit(walk: *Walk, arena: Allocator, id: usize) !void {
        if (walk.seen.isSet(id)) return;
        walk.seen.set(id);
        try walk.pending.append(arena, id);
    }

    fn read(walk: *Walk, allocator: Allocator, index: *const targets.PackageIndex, row: *const targets.IndexedTarget) ![]const targets.Edge {
        const edges = try index.edgesFor(allocator, row, null);
        errdefer allocator.free(edges);
        if (edges.len > walk.remaining) return error.ResourceLimit;
        walk.remaining -= edges.len;
        return edges;
    }
};

/// Compute a single closure, borrowing labels from the index. For deps we
/// expand only reachable nodes. Reverse lookup needs all incoming edges,
/// including those from targets outside the requested package.
pub fn write(allocator: Allocator, output: *Writer, index: *const targets.PackageIndex, root: *const targets.IndexedTarget, expression: Text, request: Request, json: bool) !void {
    var storage = std.heap.ArenaAllocator.init(allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    var walk: Walk = .{ .seen = try .initEmpty(arena, index.rows.len) };
    try walk.visit(arena, root.id);
    var direct: std.ArrayList(Edge) = .empty;
    switch (request.direction) {
        .owners => return error.MissingOwnership,
        .deps => while (walk.pending.pop()) |id| {
            const edges = try walk.read(allocator, index, &index.rows[id]);
            defer allocator.free(edges);
            for (edges) |edge| {
                if (edge.kind == .key_only) continue;
                if (json and id == root.id) try direct.append(arena, .{
                    .from = root.label,
                    .to = edge.target.label,
                    .kind = @tagName(edge.kind),
                });
                try walk.visit(arena, edge.target.id);
            }
        },
        .rdeps => {
            const incoming = try arena.alloc(std.ArrayList(usize), index.rows.len);
            @memset(incoming, .empty);
            for (index.rows) |*row| {
                const edges = try walk.read(allocator, index, row);
                defer allocator.free(edges);
                for (edges) |edge| {
                    if (edge.kind == .key_only) continue;
                    try incoming[edge.target.id].append(arena, row.id);
                }
            }
            while (walk.pending.pop()) |id| {
                for (incoming[id].items) |parent| try walk.visit(arena, parent);
            }
        },
    }
    walk.seen.unset(root.id);
    // Row IDs are already in UTF-16 label order.
    const labels = try arena.alloc(Text, walk.seen.count());
    var iter = walk.seen.iterator(.{});
    for (labels) |*label| label.* = index.rows[iter.next().?].label;
    if (json) {
        switch (request.direction) {
            .owners => unreachable,
            .deps => try std.json.Stringify.value(.{ .query = expression, .root = root.label, .dependencies = labels, .edges = direct.items }, .{}, output),
            .rdeps => try std.json.Stringify.value(.{ .query = expression, .root = root.label, .dependents = labels }, .{}, output),
        }
        return output.writeByte('\n');
    }
    const verb: Text = if (request.direction == .deps) "depends on" else "is depended on by";
    try output.print("{s} {s} {d} target{s}\n", .{ root.label, verb, labels.len, if (labels.len == 1) @as(Text, "") else "s" });
    for (labels) |label| try output.print("  {s}\n", .{label});
}
