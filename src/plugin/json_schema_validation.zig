//! Validation and property traversal over the resolved schema subset.
const std = @import("std");
const order = @import("../bounded_json/object_order.zig");
const data = @import("json_data.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Object = std.json.ObjectMap;
pub const Segment = union(enum) { field: []const u8, index: usize };
pub const TypeName = enum { object, array, string, integer, number, boolean, null };
const branches = [_][]const u8{ "oneOf", "anyOf" };

/// A checked schema view borrows a resolved tree, and any synthesized union
/// also borrows the arena supplied to property or at.
pub const Schema = struct {
    object: Object,

    pub fn validate(schema: Schema, allocator: Allocator, diagnostics: Allocator, value: Json) Allocator.Error!?[]const u8 {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const invalid = try check(scratch.allocator(), schema.object, value, "$") orelse return null;
        return try diagnostics.dupe(u8, invalid);
    }

    /// Returns fields in first-declaration order. Strings borrow the tree.
    pub fn properties(schema: Schema, arena: Allocator) Allocator.Error![]const []const u8 {
        var names: std.StringArrayHashMapUnmanaged(void) = .{};
        try collectProperties(arena, &names, schema.object);
        return names.keys();
    }

    pub fn property(schema: Schema, arena: Allocator, name: []const u8) Allocator.Error!?Schema {
        const value = try step(arena, schema.object, .{ .field = name }) orelse return null;
        return .{ .object = value.object };
    }

    pub fn at(schema: Schema, arena: Allocator, path: []const Segment) Allocator.Error!?Schema {
        var current: Json = .{ .object = schema.object };
        for (path) |segment| current = try step(arena, current.object, segment) orelse return null;
        return .{ .object = current.object };
    }
};

fn collectProperties(arena: Allocator, names: *std.StringArrayHashMapUnmanaged(void), schema: Object) Allocator.Error!void {
    if (schema.get("properties")) |properties| {
        for (properties.object.keys()) |name| try names.put(arena, name, {});
    }
    for (branches) |branch| {
        if (schema.get(branch)) |alternatives| {
            for (alternatives.array.items) |member| try collectProperties(arena, names, member.object);
        }
    }
}

fn step(arena: Allocator, schema: Object, segment: Segment) Allocator.Error!?Json {
    const direct: ?Json = switch (segment) {
        .index => schema.get("items"),
        .field => |name| if (schema.get("properties")) |properties| properties.object.get(name) else null,
    };
    if (direct) |value| return value;
    var found: std.json.Array = .init(arena);
    for (branches) |branch| {
        if (schema.get(branch)) |alternatives| {
            for (alternatives.array.items) |member| {
                if (try step(arena, member.object, segment)) |value| try found.append(value);
            }
        }
    }
    switch (found.items.len) {
        0 => return null,
        1 => return found.items[0],
        else => {
            var result: Object = .{};
            try result.put(arena, "anyOf", .{ .array = found });
            return .{ .object = result };
        },
    }
}

fn check(arena: Allocator, schema: Object, value: Json, path: []const u8) Allocator.Error!?[]const u8 {
    if (schema.get("type")) |allowed| {
        const names = if (allowed == .array) allowed.array.items else &.{allowed};
        for (names) |name| {
            if (hasType(std.meta.stringToEnum(TypeName, name.string).?, value)) break;
        } else return path;
    }
    if (schema.get("const")) |literal| {
        if (!equal(literal, value)) return path;
    }
    if (schema.get("enum")) |choices| {
        for (choices.array.items) |member| {
            if (equal(member, value)) break;
        } else return path;
    }
    switch (value) {
        .integer, .float, .number_string => {
            if (data.number(value)) |number| {
                if (outOfBounds(schema, number, "minimum", "maximum")) return path;
            }
        },
        .string => |string| {
            const length = std.unicode.utf8CountCodepoints(string) catch return path;
            if (outOfBounds(schema, @floatFromInt(length), "minLength", "maxLength")) return path;
        },
        .array => |array| {
            if (outOfBounds(schema, @floatFromInt(array.items.len), "minItems", "maxItems")) return path;
            if (schema.get("items")) |item_schema| {
                for (array.items, 0..) |item, index| {
                    const item_path = try data.indexPath(arena, path, index);
                    if (try check(arena, item_schema.object, item, item_path)) |invalid| return invalid;
                }
            }
        },
        .object => |object| {
            if (try checkObject(arena, schema, object, path)) |invalid| return invalid;
        },
        .bool, .null => {},
    }
    if (schema.get("anyOf")) |alternatives| {
        for (alternatives.array.items) |member| {
            if (try check(arena, member.object, value, path) == null) break;
        } else return path;
    }
    if (schema.get("oneOf")) |alternatives| {
        var matched = false;
        for (alternatives.array.items) |member| {
            if (try check(arena, member.object, value, path) != null) continue;
            if (matched) return path;
            matched = true;
        }
        if (!matched) return path;
    }
    return null;
}

fn checkObject(arena: Allocator, schema: Object, value: Object, path: []const u8) Allocator.Error!?[]const u8 {
    if (schema.get("required")) |required| {
        for (required.array.items, 0..) |name, ordinal| {
            if (!value.contains(name.string)) return try data.fieldPath(arena, path, name.string, ordinal);
        }
    }
    const declared = schema.get("properties") orelse Json{ .object = .{} };
    const additional = schema.get("additionalProperties") orelse Json{ .bool = true };
    if (declared.object.count() == 0 and additional.bool) return null;
    const keys = value.keys();
    const indices = try order.indices(arena, keys);
    for (0..keys.len) |ordinal| {
        const index = if (indices) |sorted| sorted[ordinal] else ordinal;
        const name = keys[index];
        if (declared.object.get(name)) |member| {
            const member_path = try data.fieldPath(arena, path, name, ordinal);
            if (try check(arena, member.object, value.values()[index], member_path)) |invalid| return invalid;
        } else if (!additional.bool) return try data.fieldPath(arena, path, name, ordinal);
    }
    return null;
}

fn outOfBounds(schema: Object, n: f64, minimum: []const u8, maximum: []const u8) bool {
    if (schema.get(minimum)) |bound| {
        if (n < data.number(bound).?) return true;
    }
    if (schema.get(maximum)) |bound| {
        if (n > data.number(bound).?) return true;
    }
    return false;
}

fn hasType(name: TypeName, value: Json) bool {
    return switch (name) {
        .object => value == .object,
        .array => value == .array,
        .string => value == .string,
        .boolean => value == .bool,
        .null => value == .null,
        .integer, .number => numeric: {
            const number = data.number(value) orelse break :numeric false;
            break :numeric std.math.isFinite(number) and (name == .number or number == @trunc(number));
        },
    };
}

fn equal(literal: Json, actual: Json) bool {
    return switch (literal) {
        .integer, .float, .number_string => data.number(literal) == data.number(actual),
        .bool => |value| actual == .bool and actual.bool == value,
        .null => actual == .null,
        .string => |value| actual == .string and std.mem.eql(u8, actual.string, value),
        .array => |values| result: {
            if (actual != .array or actual.array.items.len != values.items.len) break :result false;
            for (values.items, actual.array.items) |left, right| {
                if (!equal(left, right)) break :result false;
            }
            break :result true;
        },
        .object => |values| result: {
            if (actual != .object or actual.object.count() != values.count()) break :result false;
            for (values.keys(), values.values()) |name, left| {
                const right = actual.object.get(name) orelse break :result false;
                if (!equal(left, right)) break :result false;
            }
            break :result true;
        },
    };
}
