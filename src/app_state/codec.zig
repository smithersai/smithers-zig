//! Typed tagged JSON used by the app-state decision and replay boundary.
const std = @import("std");
const json = @import("../rpc/json.zig");

pub const Limits = json.Limits;
pub const DecodeError = json.DecodeError;
pub const Json = json.Json;
pub const max_safe_integer = json.max_safe_integer;

pub fn parse(comptime T: type, allocator: std.mem.Allocator, input: []const u8, limits: Limits) DecodeError!std.json.Parsed(T) {
    const doc = try json.parse(allocator, input, limits);
    errdefer doc.deinit();
    const decoded = try read(T, doc.arena.allocator(), doc.value);
    return .{ .arena = doc.arena, .value = decoded };
}

pub fn read(comptime T: type, allocator: std.mem.Allocator, value: Json) DecodeError!T {
    if (T == Json) return value;
    return switch (@typeInfo(T)) {
        .int => std.math.cast(T, try json.integer(value)) orelse error.InvalidPayload,
        .bool => if (value == .bool) value.bool else error.InvalidPayload,
        .@"enum" => std.meta.stringToEnum(T, try json.string(value)) orelse error.InvalidPayload,
        .optional => |optional| if (value == .null) null else try read(optional.child, allocator, value),
        .pointer => |pointer| blk: {
            if (pointer.size != .slice) @compileError("Expected a JSON slice type");
            if (pointer.child == u8) break :blk try json.string(value);
            if (value != .array) return error.InvalidPayload;
            const items = try allocator.alloc(pointer.child, value.array.items.len);
            errdefer allocator.free(items);
            for (items, value.array.items) |*out, item| out.* = try read(pointer.child, allocator, item);
            break :blk items;
        },
        .@"struct" => try readRecord(T, allocator, try json.object(value)),
        .@"union" => |info| blk: {
            const object = try json.object(value);
            const tag = try json.field(object, "_tag");
            inline for (info.field_names, info.field_types) |name, Body| {
                if (std.mem.eql(u8, tag, name)) break :blk @unionInit(T, name, try readRecord(Body, allocator, object));
            }
            break :blk error.InvalidPayload;
        },
        else => @compileError("Unsupported app state field: " ++ @typeName(T)),
    };
}

fn readRecord(comptime T: type, allocator: std.mem.Allocator, object: json.Object) DecodeError!T {
    var record: T = undefined;
    const info = @typeInfo(T).@"struct";
    inline for (info.field_names, info.field_types, info.field_attrs) |name, Field, attrs| {
        if (object.get(name)) |value| {
            @field(record, name) = try read(Field, allocator, value);
        } else {
            const default = attrs.defaultValue(Field) orelse return error.InvalidPayload;
            @field(record, name) = default;
        }
    }
    return record;
}

pub fn writeTagged(value: anytype, stream: *std.json.Stringify) std.Io.Writer.Error!void {
    try stream.beginObject();
    try stream.objectField("_tag");
    try stream.write(@tagName(value));
    switch (value) {
        inline else => |body| {
            inline for (@typeInfo(@TypeOf(body)).@"struct".field_names) |name| {
                try stream.objectField(name);
                try stream.write(@field(body, name));
            }
        },
    }
    try stream.endObject();
}
