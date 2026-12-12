//! Shared typed JSON projection for model events and response records.
const std = @import("std");
const route = @import("route.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Error = Allocator.Error || error{ InvalidModelWire, InvalidModelWireNumber };

/// Strings borrow the input. The caller's arena owns projected storage.
pub fn event(allocator: Allocator, input: Json) Error!route.ModelEvent {
    if (input != .object) return error.InvalidModelWire;
    const tag = try decode([]const u8, allocator, input.object.get("type") orelse return error.InvalidModelWire);
    const shape = @typeInfo(route.ModelEvent).@"union";
    inline for (shape.field_names, shape.field_types) |name, Type| {
        if (std.mem.eql(u8, tag, name)) return @unionInit(route.ModelEvent, name, try decode(Type, allocator, input));
    }
    return error.InvalidModelWire;
}

pub fn projectEvent(arena: Allocator, value: route.ModelEvent) Error!Json {
    var record: std.json.ObjectMap = .empty;
    try record.put(arena, "type", .{ .string = @tagName(value) });
    switch (value) {
        inline else => |payload| try projectFields(arena, &record, payload),
    }
    return .{ .object = record };
}

pub fn projectFields(arena: Allocator, record: *std.json.ObjectMap, value: anytype) Error!void {
    inline for (@typeInfo(@TypeOf(value)).@"struct".field_names) |name| {
        const member = @field(value, name);
        if (@typeInfo(@TypeOf(member)) == .optional) {
            if (member) |some| try record.put(arena, name, try project(arena, some));
        } else {
            try record.put(arena, name, try project(arena, member));
        }
    }
}

fn project(arena: Allocator, value: anytype) Error!Json {
    const Type = @TypeOf(value);
    return switch (@typeInfo(Type)) {
        .@"struct" => blk: {
            var record: std.json.ObjectMap = .empty;
            try projectFields(arena, &record, value);
            break :blk .{ .object = record };
        },
        .pointer => |shape| blk: {
            if (shape.size == .one) break :blk project(arena, value.*);
            if (shape.child == u8) break :blk .{ .string = value };
            var results = try std.json.Array.initCapacity(arena, value.len);
            for (value) |item| results.appendAssumeCapacity(try project(arena, item));
            break :blk .{ .array = results };
        },
        .@"enum" => .{ .string = @tagName(value) },
        .bool => .{ .bool = value },
        .float => if (std.math.isFinite(value)) .{ .float = value } else error.InvalidModelWireNumber,
        .int => blk: {
            const integer = std.math.cast(i54, value) orelse return error.InvalidModelWireNumber;
            if (integer < -9_007_199_254_740_991) return error.InvalidModelWireNumber;
            break :blk .{ .integer = integer };
        },
        else => @compileError("unsupported model wire field type " ++ @typeName(Type)),
    };
}

// Optional wire members may be absent. Explicit JSON null is not undefined.
// Unknown fields are projected out by the upstream Effect Struct schemas.
pub fn decode(comptime T: type, allocator: Allocator, value: Json) Error!T {
    switch (@typeInfo(T)) {
        .@"struct" => |shape| {
            if (value != .object) return error.InvalidModelWire;
            var result: T = undefined;
            inline for (shape.field_names, shape.field_types, shape.field_attrs) |name, Field, attributes| {
                const input = value.object.get(name);
                if (@typeInfo(Field) == .optional) {
                    @field(result, name) = if (input) |member|
                        try decode(@typeInfo(Field).optional.child, allocator, member)
                    else
                        null;
                } else {
                    @field(result, name) = if (input) |member|
                        try decode(Field, allocator, member)
                    else
                        attributes.defaultValue(Field) orelse return error.InvalidModelWire;
                }
            }
            return result;
        },
        .pointer => |shape| {
            if (shape.size == .one) {
                const result = try allocator.create(shape.child);
                errdefer allocator.destroy(result);
                result.* = try decode(shape.child, allocator, value);
                return result;
            }
            if (shape.child == u8) return if (value == .string) value.string else error.InvalidModelWire;
            if (value != .array) return error.InvalidModelWire;
            const list = try allocator.alloc(shape.child, value.array.items.len);
            for (list, value.array.items) |*output, entry| output.* = try decode(shape.child, allocator, entry);
            return list;
        },
        .@"enum" => return if (value == .string) std.meta.stringToEnum(T, value.string) orelse error.InvalidModelWire else error.InvalidModelWire,
        .bool => return if (value == .bool) value.bool else error.InvalidModelWire,
        .float => return number(value),
        .int => {
            const numeral = try number(value);
            const lower = comptime @as(f64, @floatFromInt(std.math.minInt(T)));
            const upper = comptime @as(f64, @floatFromInt(@as(u128, std.math.maxInt(T)) + 1));
            if (numeral < lower or numeral >= upper or @trunc(numeral) != numeral) return error.InvalidModelWireNumber;
            if (T == i64 and @abs(numeral) > 9_007_199_254_740_991) return error.InvalidModelWireNumber;
            return @intFromFloat(numeral);
        },
        else => @compileError("unsupported model wire field type " ++ @typeName(T)),
    }
}

pub fn number(value: Json) Error!f64 {
    const actual = switch (value) {
        .integer => |integer| @as(f64, @floatFromInt(integer)),
        .float => |numeral| numeral,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch return error.InvalidModelWire,
        else => return error.InvalidModelWire,
    };
    if (!std.math.isFinite(actual)) return error.InvalidModelWireNumber;
    return actual;
}
