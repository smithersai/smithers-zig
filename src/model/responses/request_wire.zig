//! Bounded JSON fields used by the Responses request projection.
const std = @import("std");
const route = @import("../route.zig");

pub const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const Error = route.ProtocolError;
pub const Continuation = enum { stored, encrypted };

pub fn object(allocator: Allocator, fields: anytype) Allocator.Error!Json {
    var value: std.json.ObjectMap = .empty;
    errdefer value.deinit(allocator);
    try value.ensureTotalCapacity(allocator, @typeInfo(@TypeOf(fields)).@"struct".field_names.len);
    inline for (@typeInfo(@TypeOf(fields)).@"struct".field_names) |name| {
        const entry = @field(fields, name);
        value.putAssumeCapacityNoClobber(name, if (@TypeOf(entry) == Json) entry else .{ .string = entry });
    }
    return .{ .object = value };
}

pub fn field(value: Json, key: []const u8) ?Json {
    return if (value == .object) value.object.get(key) else null;
}

pub fn text(value: Json) Error![]const u8 {
    if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return error.InvalidRequest;
    return value.string;
}

pub fn string(value: Json, key: []const u8) Error![]const u8 {
    return text(field(value, key) orelse return error.InvalidRequest);
}

pub fn optionalString(value: Json, key: []const u8) Error!?[]const u8 {
    return if (field(value, key)) |raw| try text(raw) else null;
}

pub fn array(value: Json, key: []const u8) Error![]const Json {
    const found = field(value, key) orelse return error.InvalidRequest;
    if (found != .array) return error.InvalidRequest;
    return found.array.items;
}

pub fn optionalArray(value: Json, key: []const u8) Error![]const Json {
    const found = field(value, key) orelse return &.{};
    if (found != .array) return error.InvalidRequest;
    return found.array.items;
}

pub fn flag(value: Json, key: []const u8) Error!bool {
    const found = field(value, key) orelse return false;
    if (found != .bool) return error.InvalidRequest;
    return found.bool;
}

pub fn finite(value: Json) bool {
    switch (value) {
        .integer => return true,
        .float => |number| return std.math.isFinite(number),
        .number_string => |number| return std.math.isFinite(std.fmt.parseFloat(f64, number) catch return false),
        else => return false,
    }
}

pub fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
