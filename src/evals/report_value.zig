//! Bounded normalization of native JSON values for total eval reports.
const std = @import("std");
const canonical = @import("../canonical.zig");
const unicode = @import("../canonical/unicode.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Writer = std.Io.Writer;
pub const max_depth = 64;
pub const max_string_length = 8192;
pub const max_nodes = 2_000_000;
pub const max_units = 33_554_432;
pub const budget_exceeded = "[budget exceeded]";
const unreadable = "[unreadable]";

pub const Options = struct {
    max_string: ?usize = null,
    nodes: usize = max_nodes,
    units: usize = max_units,
};

/// Writes sorted, newline-terminated JSON. Non-JSON native scalar and
/// graph shapes become named markers, and exhausted containers retain one
/// marker for the rest of their members.
pub fn write(allocator: Allocator, writer: *Writer, input: Json, options: Options) (Allocator.Error || Writer.Error)!void {
    var storage: std.heap.ArenaAllocator = .init(allocator);
    defer storage.deinit();
    var walker: Walk = .{
        .arena = storage.allocator(),
        .string_limit = options.max_string,
        .nodes = options.nodes,
        .units = options.units,
    };
    const value = try walker.visit(input, 0);
    canonical.writeWith(allocator, writer, value, .{
        .lone_surrogates = .escape,
        .object_order = .javascript_insertion,
    }) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => |cause| return cause,
        else => return error.WriteFailed,
    };
    try writer.writeByte('\n');
}

const Identity = union(enum) { array: [*]const Json, object: [*]const []const u8 };
const Walk = struct {
    arena: Allocator,
    string_limit: ?usize,
    nodes: usize,
    units: usize,
    parents: [max_depth + 1]?Identity = @splat(null),

    fn spent(walk: *const Walk) bool {
        return walk.nodes == 0 or walk.units == 0;
    }

    fn visit(walk: *Walk, value: Json, depth: usize) Allocator.Error!Json {
        if (walk.spent()) return string(budget_exceeded);
        walk.nodes -= 1;
        const id: ?Identity = switch (value) {
            .array => |array| if (array.items.len != 0) .{ .array = array.items.ptr } else null,
            .object => |object| if (object.count() != 0) .{ .object = object.keys().ptr } else null,
            else => return walk.primitive(value),
        };
        if (id) |identity| {
            for (walk.parents[0..@min(depth, walk.parents.len)]) |prior| {
                if (prior) |ancestor| {
                    if (std.meta.eql(ancestor, identity)) return string("[circular]");
                }
            }
        }
        if (depth > max_depth) return string("[depth exceeded]");
        walk.units -|= 2;
        walk.parents[depth] = id;
        return switch (value) {
            .array => |array| walk.visitArray(array.items, depth),
            .object => |object| walk.visitObject(object, depth),
            else => walk.primitive(value),
        };
    }

    fn primitive(walk: *Walk, value: Json) Allocator.Error!Json {
        const projected = switch (value) {
            .string => |text| string(try walk.truncated(text)),
            .float => |number| floatValue(number),
            .number_string => |encoded| if (std.fmt.parseFloat(f64, encoded)) |number| floatValue(number) else |_| string(unreadable),
            else => value,
        };
        const estimate = if (projected == .string)
            (std.unicode.calcWtf16LeLen(projected.string) catch unreadable.len) +| 2
        else
            8;
        walk.units -|= estimate;
        return projected;
    }

    fn truncated(walk: *Walk, text: []const u8) Allocator.Error![]const u8 {
        if (unicode.kind(text) == .invalid) return unreadable;
        const limit = walk.string_limit orelse return text;
        const length = std.unicode.calcWtf16LeLen(text) catch return unreadable;
        if (length <= limit) return text;
        var cursor = std.unicode.Wtf8View.initUnchecked(text).iterator();
        var units: usize = 0;
        var split_surrogate: [3]u8 = undefined;
        while (units < limit) {
            const start = cursor.i;
            const point = cursor.nextCodepoint() orelse break;
            const width: usize = if (point > 0xffff) 2 else 1;
            if (units + width > limit) {
                // ECMAScript slice keeps the high unit when the cut is inside a pair.
                const high = 0xd800 + ((point - 0x10000) >> 10);
                const size = std.unicode.wtf8Encode(high, &split_surrogate) catch return unreadable;
                return std.fmt.allocPrint(walk.arena, "{s}{s}[truncated {d} chars]", .{
                    text[0..start], split_surrogate[0..size], length - limit,
                });
            }
            units += width;
        }
        return std.fmt.allocPrint(walk.arena, "{s}[truncated {d} chars]", .{ text[0..cursor.i], length - limit });
    }

    fn visitArray(walk: *Walk, items: []const Json, depth: usize) Allocator.Error!Json {
        var result: std.json.Array = .init(walk.arena);
        errdefer result.deinit();
        for (items) |item| {
            if (walk.spent()) {
                try result.append(string(budget_exceeded));
                break;
            }
            try result.append(try walk.visit(item, depth + 1));
        }
        return .{ .array = result };
    }

    fn visitObject(walk: *Walk, input: std.json.ObjectMap, depth: usize) Allocator.Error!Json {
        const ordered = try walk.arena.alloc(Key, input.count());
        defer walk.arena.free(ordered);
        for (input.keys(), ordered, 0..) |key, *slot, index| {
            slot.* = .{
                .bytes = if (unicode.kind(key) == .invalid) "[unreadable key]" else key,
                .index = index,
            };
        }
        std.mem.sortUnstable(Key, ordered, {}, Key.less);
        var output: std.json.ObjectMap = .empty;
        errdefer output.deinit(walk.arena);
        for (ordered) |key| {
            if (walk.spent()) {
                if (!std.mem.eql(u8, key.bytes, "__proto__")) try output.put(walk.arena, key.bytes, string(budget_exceeded));
                break;
            }
            const length = std.unicode.calcWtf16LeLen(key.bytes) catch key.bytes.len;
            walk.units -|= length +| 3;
            const value = try walk.visit(input.values()[key.index], depth + 1);
            // Upstream constructs this object with ordinary ECMAScript assignment.
            if (!std.mem.eql(u8, key.bytes, "__proto__")) try output.put(walk.arena, key.bytes, value);
        }
        return .{ .object = output };
    }
};

const Key = struct {
    bytes: []const u8,
    index: usize,

    fn less(_: void, lhs: Key, rhs: Key) bool {
        if (std.mem.eql(u8, lhs.bytes, rhs.bytes)) return lhs.index < rhs.index;
        return unicode.lessThan(lhs.bytes, rhs.bytes);
    }
};

fn string(bytes: []const u8) Json {
    return .{ .string = bytes };
}

fn floatValue(number: f64) Json {
    if (std.math.isNan(number)) return string("[NaN]");
    if (!std.math.isFinite(number)) return string(if (number < 0) "[-Infinity]" else "[Infinity]");
    return .{ .float = number };
}
