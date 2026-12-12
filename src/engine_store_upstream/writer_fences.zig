//! Wait-only fences from earlier readers to writers introduced by a later plan generation.
const std = @import("std");
const plan = @import("../plan.zig");
const paths = @import("../plan/observed_path.zig");
const graph = @import("runtime_graph.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const files = plan.file_set;
pub const Error = graph.Error || paths.Error;

const Reader = struct { node: *const plan.PlanNode, entries: []const files.Entry };
const max_comparisons = 10_000_000;

/// Only writers in the supplied suffix receive fences. Paths and IDs remain
/// borrowed from the plan. The caller owns the returned fence list.
pub fn infer(allocator: Allocator, io: Io, prefix: []const plan.PlanNode, suffix: []const plan.PlanNode) Error![]const graph.Fence {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var readers: std.ArrayList(Reader) = .empty;
    var fences: std.ArrayList(graph.Fence) = .empty;
    defer fences.deinit(allocator);
    for ([_][]const plan.PlanNode{ prefix, suffix }) |nodes| {
        for (nodes) |*node| {
            try io.checkCancel();
            if (node.effects.reads.len == 0) continue;
            const expanded = try expand(arena, node.effects.reads, &.{});
            if (expanded.len != 0) try readers.append(arena, .{ .node = node, .entries = expanded });
        }
    }
    var work: usize = 0;
    for (suffix) |*writer| {
        const removals = writer.effects.removes orelse &.{};
        if (writer.effects.writes.len == 0 and removals.len == 0) continue;
        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const local = temporary.allocator();
        const produced = try expand(local, writer.effects.writes, removals);
        for (readers.items) |reader| {
            if (reader.node.generation >= writer.generation) continue;
            try io.checkCancel();
            if (try overlaps(local, reader.entries, produced, &work)) {
                try fences.append(allocator, .{ .reader = reader.node.id, .writer = writer.id });
            }
        }
    }
    return fences.toOwnedSlice(allocator);
}

fn expand(arena: Allocator, declarations: []const files.Declaration, removals: []const []const u8) Allocator.Error![]const files.Entry {
    var entries: std.ArrayList(files.Entry) = .empty;
    for (declarations) |declaration| {
        var singleton: [1]files.Entry = undefined;
        try entries.appendSlice(arena, declaration.expand(&singleton));
    }
    for (removals) |path| try entries.append(arena, .{ .path = path });
    return entries.items;
}

fn overlaps(allocator: Allocator, reads: []const files.Entry, writes: []const files.Entry, work: *usize) Error!bool {
    for (reads) |read| {
        for (writes) |write| {
            if (work.* == max_comparisons) return error.GraphTooLarge;
            work.* += 1;
            if (try paths.overlaps(allocator, read, write)) return true;
        }
    }
    return false;
}

test "a later producer waits for earlier file readers without inheriting their outcome" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var first = try plan.compile(allocator, .standard, .{
        .plan_id = "fences",
        .flow = "fixture",
        .nodes = &.{
            .{ .id = "read", .material = .{ .body = .null }, .effects = .{ .reads = &.{.{ .path = "src/Straße.zig" }} } },
            .{ .id = "dependency", .material = .{ .body = .null, .inputs = &.{.{ .pending = "read" }} } },
        },
    });
    defer first.deinit();
    var grown = try plan.append(first, allocator, .standard, &.{.{
        .id = "writer",
        .material = .{ .body = .null },
        .effects = .{ .removes = &.{"SRC/STRASSE.ZIG"} },
    }});
    defer grown.deinit();

    var runtime = graph.Graph.init(allocator);
    defer runtime.deinit();
    try runtime.append(io, first.nodes, &.{});
    const later = grown.nodes[first.nodes.len..];
    const fences = try infer(allocator, io, first.nodes, later);
    defer allocator.free(fences);
    try std.testing.expectEqualDeep(@as([]const graph.Fence, &.{.{ .reader = "read", .writer = "writer" }}), fences);
    try runtime.append(io, later, fences);
    try std.testing.expectEqual(@as(usize, 3), runtime.remaining);
    const ready = try runtime.frontier(allocator, .ready);
    defer allocator.free(ready);
    try std.testing.expectEqualSlices(usize, &.{0}, ready);
    try runtime.start("read");
    try runtime.stage("read", .failed);
    runtime.reconcile();
    const after = try runtime.frontier(allocator, .ready);
    defer allocator.free(after);
    try std.testing.expectEqualSlices(usize, &.{2}, after);
    const blocked = try runtime.frontier(allocator, .blocked);
    defer allocator.free(blocked);
    try std.testing.expectEqualSlices(usize, &.{1}, blocked);
    const ancestors = try runtime.ancestors(allocator, io, &later[0]);
    defer allocator.free(ancestors);
    try std.testing.expectEqual(@as(usize, 0), ancestors.len);
    try std.testing.expectEqual(@as(usize, 2), runtime.remaining);
    try runtime.stage("read", .clean);
    runtime.reconcile();
    const opened = try runtime.frontier(allocator, .ready);
    defer allocator.free(opened);
    try std.testing.expectEqualSlices(usize, &.{ 1, 2 }, opened);
    try std.testing.expectEqual(@as(usize, 2), runtime.remaining);
}
