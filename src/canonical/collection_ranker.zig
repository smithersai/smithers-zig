//! Iterative ranking of native containers with contextual back edges.
const std = @import("std");
const model = @import("collection_value.zig");
const rank = @import("collection_rank.zig");
const unicode = @import("unicode.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

const Part = union(enum) { text: rank.Rank, node: *const model.Node };
const Frame = struct {
    node: *const model.Node,
    source: []const Part,
    at: usize = 0,
    result: std.ArrayList(rank.Rank) = .empty,
    lowest_dependency: usize,
};

pub const Ranker = struct {
    storage: rank.Storage,
    known: std.AutoHashMapUnmanaged(*const model.Node, rank.Rank) = .empty,
    building: std.AutoHashMapUnmanaged(*const model.Node, void) = .empty,
    enclosing: std.AutoHashMapUnmanaged(*const model.Node, usize) = .empty,
    frames: std.ArrayList(Frame) = .empty,

    pub fn init(arena: Allocator) Ranker {
        return .{ .storage = .{ .allocator = arena } };
    }

    pub fn beginCopy(ranker: *Ranker, node: *const model.Node) Allocator.Error!void {
        try ranker.building.put(ranker.storage.allocator, node, {});
    }

    pub fn endCopy(ranker: *Ranker, node: *const model.Node) void {
        _ = ranker.building.remove(node);
    }

    pub fn entry(ranker: *Ranker, key: model.Value, member: model.Value) rank.Error!rank.Rank {
        const left = try ranker.value(key);
        const right = try ranker.value(member);
        return ranker.storage.join(&.{ left, .{ .text = &.{0} }, right });
    }

    pub fn value(ranker: *Ranker, root: model.Value) rank.Error!rank.Rank {
        const allocator = ranker.storage.allocator;
        if (root == .scalar) {
            var output: Writer.Allocating = .init(allocator);
            defer output.deinit();
            try rank.writeScalar(&output.writer, root.scalar);
            return ranker.storage.text(output.written());
        }
        defer ranker.frames.clearRetainingCapacity();
        defer ranker.enclosing.clearRetainingCapacity();
        if (try ranker.enter(root.node)) |existing| return existing;
        while (ranker.frames.items.len != 0) {
            const i = ranker.frames.items.len - 1;
            const current = &ranker.frames.items[i];
            if (current.at < current.source.len) {
                const part = current.source[current.at];
                current.at += 1;
                const next: rank.Rank = switch (part) {
                    .text => |text| text,
                    .node => |node| (try ranker.enter(node)) orelse continue,
                };
                try ranker.frames.items[i].result.append(allocator, next);
                continue;
            }
            const resolved = try ranker.storage.join(current.result.items);
            const lowest = current.lowest_dependency;
            const node = current.node;
            _ = ranker.enclosing.remove(node);
            current.result.deinit(allocator);
            _ = ranker.frames.pop();
            if (lowest > i) try ranker.known.put(allocator, node, resolved);
            if (i == 0) return resolved;
            const parent = &ranker.frames.items[i - 1];
            parent.lowest_dependency = @min(parent.lowest_dependency, lowest);
            try parent.result.append(allocator, resolved);
        }
        return error.CanonicalUnsupportedValue;
    }

    fn enter(ranker: *Ranker, node: *const model.Node) rank.Error!?rank.Rank {
        const index = ranker.frames.items.len;
        if (ranker.enclosing.get(node)) |previous| {
            const frame = &ranker.frames.items[index - 1];
            frame.lowest_dependency = @min(frame.lowest_dependency, previous);
            var buffer: [32]u8 = undefined;
            const text = std.fmt.bufPrint(&buffer, "^{d}", .{index - previous}) catch return error.CanonicalUnsupportedValue;
            return try ranker.storage.text(text);
        }
        if (ranker.known.get(node)) |known| return known;
        const allocator = ranker.storage.allocator;
        const shape = try Shape.make(&ranker.storage, node);
        try ranker.enclosing.put(allocator, node, index);
        try ranker.frames.append(allocator, .{
            .node = node,
            .source = shape,
            .lowest_dependency = if (ranker.building.contains(node)) 0 else std.math.maxInt(usize),
        });
        return null;
    }
};

const Member = struct {
    name: []const u8,
    slot: @FieldType(model.Property, "slot"),

    fn lessThan(_: void, left: Member, right: Member) bool {
        return unicode.lessThan(left.name, right.name);
    }
};

const Shape = struct {
    storage: *rank.Storage,
    parts: std.ArrayList(Part) = .empty,
    output: Writer.Allocating,

    fn make(storage: *rank.Storage, node: *const model.Node) rank.Error![]const Part {
        var shape: Shape = .{ .storage = storage, .output = .init(storage.allocator) };
        defer shape.output.deinit();
        if (node.kind == .slotted and try shape.slots(node.kind.slotted)) {
            try shape.flush();
            return shape.parts.toOwnedSlice(storage.allocator);
        }
        const writer = &shape.output.writer;
        try rank.emit(writer, "o");
        try rank.writeQuoted(writer, node.typeName());
        switch (node.kind) {
            .boxed => |box| try rank.writeScalar(writer, switch (box) {
                .number => |n| .{ .number = n },
                .string => |text| .{ .string = text },
                .boolean => |truth| .{ .boolean = truth },
                .bigint => |n| .{ .bigint = n },
            }),
            .set => |items| {
                try rank.emit(writer, "S[");
                for (items, 0..) |item, i| {
                    if (i != 0) try rank.emit(writer, ",");
                    try shape.add(item);
                }
                try rank.emit(writer, "]");
            },
            .map => |items| {
                try rank.emit(writer, "M[");
                for (items, 0..) |item, i| {
                    if (i != 0) try rank.emit(writer, ",");
                    try shape.add(item.key);
                    try rank.emit(writer, ":");
                    try shape.add(item.value);
                }
                try rank.emit(writer, "]");
            },
            else => {},
        }
        try shape.properties(node);
        try shape.flush();
        return shape.parts.toOwnedSlice(storage.allocator);
    }

    fn slots(shape: *Shape, state: model.Node.Slots) rank.Error!bool {
        const writer = &shape.output.writer;
        switch (state) {
            .date => |instant| {
                try rank.emit(writer, "d");
                try rank.writeNumber(writer, instant);
            },
            .regexp => |regexp| {
                try rank.emit(writer, "r");
                try rank.writeQuoted(writer, regexp.pattern);
                try rank.writeQuoted(writer, regexp.flags);
            },
            .url => |url| {
                try rank.emit(writer, "l");
                try rank.writeQuoted(writer, url);
            },
            .array_buffer => |bytes| {
                try rank.emit(writer, "a");
                try writeBytes(writer, bytes);
            },
            .view => |view| {
                try rank.emit(writer, "v");
                try rank.writeQuoted(writer, view.name);
                try writeBytes(writer, view.bytes);
            },
            .uninspectable => try rank.emit(writer, "x"),
            .weak_map, .weak_set, .promise => return false,
        }
        return true;
    }

    fn properties(shape: *Shape, node: *const model.Node) rank.Error!void {
        const allocator = shape.storage.allocator;
        var members: std.ArrayList(Member) = .empty;
        defer members.deinit(allocator);
        if (node.kind == .array) {
            const items = node.kind.array;
            for (items, 0..) |item, i| {
                const value = item orelse continue;
                const name = try std.fmt.allocPrint(allocator, "{d}", .{i});
                try members.append(allocator, .{ .name = name, .slot = .{ .data = value } });
            }
            try members.append(allocator, .{ .name = "length", .slot = .{ .data = .{ .scalar = .{ .number = @floatFromInt(items.len) } } } });
        }
        for (node.properties) |property| {
            if (property.key != .text) continue;
            const name = property.key.text;
            if (unicode.kind(name) == .invalid) return error.CanonicalUnsupportedValue;
            try members.append(allocator, .{ .name = name, .slot = property.slot });
        }
        std.mem.sortUnstable(Member, members.items, {}, Member.lessThan);
        const writer = &shape.output.writer;
        try rank.emit(writer, "{");
        for (members.items, 0..) |field, i| {
            if (i != 0) {
                if (std.mem.eql(u8, members.items[i - 1].name, field.name)) return error.CanonicalUnsupportedValue;
                try rank.emit(writer, ",");
            }
            try rank.writeQuoted(writer, field.name);
            try rank.emit(writer, ":");
            switch (field.slot) {
                .accessor => try rank.emit(writer, "get"),
                .data => |value| try shape.add(value),
            }
        }
        try rank.emit(writer, "}");
    }

    fn add(shape: *Shape, value: model.Value) rank.Error!void {
        switch (value) {
            .scalar => |item| try rank.writeScalar(&shape.output.writer, item),
            .node => |node| {
                try shape.flush();
                try shape.parts.append(shape.storage.allocator, .{ .node = node });
            },
        }
    }

    fn flush(shape: *Shape) rank.Error!void {
        const bytes = shape.output.written();
        if (bytes.len == 0) return;
        const text = try shape.storage.text(bytes);
        try shape.parts.append(shape.storage.allocator, .{ .text = text });
        shape.output.clearRetainingCapacity();
    }
};

fn writeBytes(writer: *Writer, bytes: []const u8) Allocator.Error!void {
    try rank.emit(writer, "[");
    for (bytes, 0..) |byte, i| {
        if (i != 0) try rank.emit(writer, ",");
        writer.print("{d}", .{byte}) catch return error.OutOfMemory;
    }
    try rank.emit(writer, "]");
}

test "collection ranker spells sparse arrays, own descriptors, and an enclosing back edge" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var ranker = Ranker.init(arena.allocator());
    var node: model.Node = undefined;
    const items = [_]?model.Value{ null, .{ .node = &node } };
    node = .{
        .kind = .{ .array = &items },
        .properties = &.{.{ .key = .{ .text = "hidden" }, .slot = .{ .accessor = null }, .enumerable = false }},
    };
    const actual = try ranker.value(.{ .node = &node });
    const expected = try ranker.storage.text("o\"Array\"{\"1\":^1,\"hidden\":get,\"length\":n2}");
    var a: [4]rank.Frame = undefined;
    var b: [4]rank.Frame = undefined;
    try std.testing.expectEqual(.eq, rank.order(actual, expected, &a, &b));
    try std.testing.expect(!ranker.known.contains(&node));
}
