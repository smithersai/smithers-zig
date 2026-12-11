//! The pinned MCP client's compatible subset of structured-output schemas.
const std = @import("std");
const canonical = @import("../canonical.zig");
const json = @import("../rpc/json.zig");
const rpc = @import("client_rpc.zig");

const Allocator = std.mem.Allocator;
const Json = json.Json;
const Error = rpc.Error;
const Kind = enum { null, boolean, object, array, number, string, integer };
const Types = std.EnumSet(Kind);

pub const Validator = struct {
    types: Types = .empty,
    values: ?std.StringHashMapUnmanaged(void) = null,
    required: []const []const u8 = &.{},
    properties: []const Property = &.{},
    items: ?*const Validator = null,

    const Property = struct { key: []const u8, validator: *const Validator };

    pub fn compile(arena: Allocator, io: std.Io, schema: json.Object) Error!*const Validator {
        var budget: Work = .{ .io = io };
        return compileNode(arena, &budget, schema);
    }

    pub fn matches(validator: *const Validator, arena: Allocator, io: std.Io, value: Json) Error!bool {
        var budget: Work = .{ .io = io };
        return validator.matchNode(arena, &budget, value);
    }

    fn compileNode(arena: Allocator, budget: *Work, schema: json.Object) Error!*const Validator {
        try budget.step();
        const result = try arena.create(Validator);
        result.* = .{};
        if (schema.get("type")) |types| {
            if (types == .array) {
                for (types.array.items) |candidate| {
                    try budget.step();
                    addType(&result.types, candidate);
                }
            } else addType(&result.types, types);
        }
        if (schema.get("enum")) |values| if (values == .array) {
            var members: std.StringHashMapUnmanaged(void) = .empty;
            for (values.array.items) |member| {
                try budget.step();
                try members.put(arena, try valueKey(arena, member), {});
            }
            result.values = members;
        };
        if (schema.get("required")) |keys| if (keys == .array) {
            var names: std.ArrayList([]const u8) = .empty;
            for (keys.array.items) |key| {
                try budget.step();
                if (key == .string) try names.append(arena, key.string);
            }
            result.required = names.items;
        };
        if (schema.get("properties")) |properties| if (properties == .object) {
            var children: std.ArrayList(Property) = .empty;
            for (properties.object.keys(), properties.object.values()) |key, child| {
                try budget.step();
                if (child != .object) continue;
                try children.append(arena, .{ .key = key, .validator = try compileNode(arena, budget, child.object) });
            }
            result.properties = children.items;
        };
        if (schema.get("items")) |items| if (items == .object) {
            result.items = try compileNode(arena, budget, items.object);
        };
        return result;
    }

    fn matchNode(node: *const Validator, arena: Allocator, budget: *Work, value: Json) Error!bool {
        try budget.step();
        if (node.values) |members| {
            const key = try valueKey(arena, value);
            defer arena.free(key);
            if (!members.contains(key)) return false;
        }
        if (node.types.count() != 0 and !accepts(node.types, value)) return false;
        switch (value) {
            .object => |record| {
                for (node.required) |key| {
                    try budget.step();
                    if (!record.contains(key)) return false;
                }
                for (node.properties) |child| {
                    try budget.step();
                    const property = record.get(child.key) orelse continue;
                    if (!try child.validator.matchNode(arena, budget, property)) return false;
                }
            },
            .array => |array| if (node.items) |items| {
                for (array.items) |value_item| if (!try items.matchNode(arena, budget, value_item)) return false;
            },
            else => {},
        }
        return true;
    }
};

fn addType(types: *Types, candidate: Json) void {
    if (candidate != .string) return;
    if (std.meta.stringToEnum(Kind, candidate.string)) |kind| types.insert(kind);
}

fn accepts(types: Types, value: Json) bool {
    return switch (value) {
        .null => types.contains(.null),
        .bool => types.contains(.boolean),
        .object => types.contains(.object),
        .array => types.contains(.array),
        .string => types.contains(.string),
        .integer => types.contains(.number) or types.contains(.integer),
        .float => |n| types.contains(.number) or (types.contains(.integer) and n == @trunc(n)),
        .number_string => |text| acceptsNumberString(types, text),
    };
}

fn acceptsNumberString(types: Types, text: []const u8) bool {
    const number = std.fmt.parseFloat(f64, text) catch return false;
    return std.math.isFinite(number) and (types.contains(.number) or (types.contains(.integer) and number == @trunc(number)));
}

fn valueKey(allocator: Allocator, value: Json) Error![]u8 {
    return canonical.serialize(allocator, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
}

const Work = struct {
    io: std.Io,
    remaining: usize = 1,

    fn step(work: *Work) Error!void {
        work.remaining -= 1;
        if (work.remaining != 0) return;
        try work.io.checkCancel();
        work.remaining = 1_024;
    }
};
