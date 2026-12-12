//! Order-free sets and maps for durable identities. Arrays, records, and
//! shared graph edges preserve their original order and meaning.
const std = @import("std");
const model = @import("collection_value.zig");
const rank = @import("collection_rank.zig");
const Ranker = @import("collection_ranker.zig").Ranker;
const Allocator = std.mem.Allocator;

pub const Value = model.Value;
pub const Scalar = model.Scalar;
pub const Node = model.Node;
pub const Entry = model.Entry;
pub const Property = model.Property;
pub const Symbol = model.Symbol;
pub const Error = rank.Error;

pub const Sorted = struct {
    arena: std.heap.ArenaAllocator,
    value: Value,

    pub fn deinit(sorted: *Sorted) void {
        sorted.arena.deinit();
        sorted.* = undefined;
    }
};

/// Copies only nodes that reach a set or map. Other references and text
/// borrow the input lifetime. Copied shells and their slices belong to Sorted.
pub fn sortCollections(allocator: Allocator, input: Value) Error!Sorted {
    var result: Sorted = .{ .arena = .init(allocator), .value = input };
    errdefer result.deinit();
    if (input != .node) return result;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var graph = try Graph.scan(scratch, input.node);
    if (!graph.nodes.values()[0].dirty) return result;
    var copier: Copier = .{ .graph = &graph, .owner = result.arena.allocator(), .ranker = .init(scratch) };
    result.value = .{ .node = try copier.copy(input.node) };
    return result;
}

const Visit = struct {
    parents: std.ArrayList(usize) = .empty,
    dirty: bool = false,
    copy: ?*Node = null,
};

const Graph = struct {
    nodes: std.AutoArrayHashMapUnmanaged(*const Node, Visit) = .empty,

    fn scan(scratch: Allocator, root: *const Node) Allocator.Error!Graph {
        var graph: Graph = .{};
        try graph.nodes.put(scratch, root, .{});
        var dirty: std.ArrayList(usize) = .empty;
        defer dirty.deinit(scratch);
        var i: usize = 0;
        while (i < graph.nodes.count()) : (i += 1) {
            const current = graph.nodes.keys()[i];
            if (current.kind == .map or current.kind == .set) {
                graph.nodes.values()[i].dirty = true;
                try dirty.append(scratch, i);
            }
            var edges = current.children();
            while (edges.next()) |child| {
                if (child != .node) continue;
                const visit = try graph.nodes.getOrPut(scratch, child.node);
                if (!visit.found_existing) visit.value_ptr.* = .{};
                try visit.value_ptr.parents.append(scratch, i);
            }
        }
        while (dirty.pop()) |index| {
            const visits = graph.nodes.values();
            for (visits[index].parents.items) |parent| {
                if (visits[parent].dirty) continue;
                visits[parent].dirty = true;
                try dirty.append(scratch, parent);
            }
        }
        return graph;
    }
};

const Contents = union(enum) { none, array: []?Value, set: []Value, map: []Entry };
const Frame = struct {
    source: *const Node,
    shell: *Node,
    properties: []Property,
    contents: Contents,
    next_entry: usize = 0,
    next_property: usize = 0,
    filled: bool = false,
};

const Copier = struct {
    graph: *Graph,
    owner: Allocator,
    ranker: Ranker,
    frames: std.ArrayList(Frame) = .empty,

    fn copy(copier: *Copier, root: *const Node) Error!*Node {
        const first = try copier.open(root);
        while (copier.frames.items.len != 0) {
            const frame = &copier.frames.items[copier.frames.items.len - 1];
            if (try copier.copyEntry(frame)) continue;
            if (!frame.filled) {
                try copier.fill(frame);
                frame.filled = true;
            }
            if (try copier.copyProperty(frame)) continue;
            copier.ranker.endCopy(frame.shell);
            _ = copier.frames.pop();
        }
        return first;
    }

    fn open(copier: *Copier, original: *const Node) Error!*Node {
        const visit = copier.graph.nodes.getPtr(original) orelse return error.CanonicalUnsupportedValue;
        const owner = copier.owner;
        const shell = try owner.create(Node);
        const properties = try owner.alloc(Property, original.properties.len);
        const contents: Contents = switch (original.kind) {
            .array => |items| .{ .array = try owner.alloc(?Value, items.len) },
            .set => |items| .{ .set = try owner.alloc(Value, items.len) },
            .map => |items| .{ .map = try owner.alloc(Entry, items.len) },
            .record, .boxed => .none,
            .slotted => return error.CanonicalUnsupportedValue,
        };
        shell.* = .{
            .kind = switch (contents) {
                .none => original.kind,
                .array => .{ .array = &.{} },
                .set => .{ .set = &.{} },
                .map => .{ .map = &.{} },
            },
            .constructor = original.constructor,
            .integrity = original.integrity,
        };
        try copier.ranker.beginCopy(shell);
        try copier.frames.append(copier.ranker.storage.allocator, .{
            .source = original,
            .shell = shell,
            .properties = properties,
            .contents = contents,
        });
        visit.copy = shell;
        return shell;
    }

    /// Null means a child shell was started and belongs at the top of the stack.
    fn resolve(copier: *Copier, source: Value) Error!?Value {
        if (source != .node) return source;
        const visit = copier.graph.nodes.getPtr(source.node) orelse return error.CanonicalUnsupportedValue;
        if (!visit.dirty) return source;
        if (visit.copy) |owned| return .{ .node = owned };
        _ = try copier.open(source.node);
        return null;
    }

    fn copyEntry(copier: *Copier, frame: *Frame) Error!bool {
        const i = frame.next_entry;
        switch (frame.contents) {
            .none => return false,
            .array => |items| {
                if (i >= items.len) return false;
                if (frame.source.kind.array[i]) |item| {
                    items[i] = (try copier.resolve(item)) orelse return true;
                    frame.shell.kind.array = items[0 .. i + 1];
                } else items[i] = null;
            },
            .set => |items| {
                if (i >= items.len) return false;
                items[i] = (try copier.resolve(frame.source.kind.set[i])) orelse return true;
            },
            .map => |items| {
                if (i / 2 >= items.len) return false;
                const entry = frame.source.kind.map[i / 2];
                if (i % 2 == 0) {
                    items[i / 2].key = (try copier.resolve(entry.key)) orelse return true;
                } else {
                    items[i / 2].value = (try copier.resolve(entry.value)) orelse return true;
                }
            },
        }
        frame.next_entry += 1;
        return true;
    }

    fn copyProperty(copier: *Copier, frame: *Frame) Error!bool {
        const i = frame.next_property;
        if (i >= frame.properties.len) return false;
        var property = frame.source.properties[i];
        if (property.slot == .data) property.slot.data = (try copier.resolve(property.slot.data)) orelse return true;
        frame.properties[i] = property;
        frame.next_property += 1;
        frame.shell.properties = frame.properties[0..frame.next_property];
        return true;
    }

    fn fill(copier: *Copier, frame: *Frame) Error!void {
        switch (frame.contents) {
            .none => {},
            .array => |items| frame.shell.kind.array = items,
            .set => |items| {
                try orderEntries(Value, &copier.ranker, items);
                frame.shell.kind.set = items;
            },
            .map => |items| {
                try orderEntries(Entry, &copier.ranker, items);
                frame.shell.kind.map = items;
            },
        }
    }
};

fn orderEntries(comptime T: type, ranker: *Ranker, items: []T) Error!void {
    if (items.len < 2) return;
    const Ranked = struct { rank: rank.Rank, item: T };
    const Context = struct {
        left: []rank.Frame,
        right: []rank.Frame,

        fn lessThan(context: @This(), left: Ranked, right: Ranked) bool {
            return rank.order(left.rank, right.rank, context.left, context.right) == .lt;
        }
    };
    const arena = ranker.storage.allocator;
    const ranked = try arena.alloc(Ranked, items.len);
    defer arena.free(ranked);
    var depth: usize = 0;
    for (ranked, items) |*out, item| {
        const score = if (T == Value) try ranker.value(item) else try ranker.entry(item.key, item.value);
        out.* = .{ .rank = score, .item = item };
        depth = @max(depth, score.depth());
    }
    const first = try arena.alloc(rank.Frame, depth + 1);
    defer arena.free(first);
    const second = try arena.alloc(rank.Frame, depth + 1);
    defer arena.free(second);
    std.mem.sort(Ranked, ranked, Context{ .left = first, .right = second }, Context.lessThan);
    for (items, ranked) |*item, sorted| item.* = sorted.item;
}

test {
    _ = @import("collections_conformance.zig");
}
