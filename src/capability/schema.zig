//! Data-only projections of Effect's labeled capability Class schemas.
const std = @import("std");
const capability = @import("../capability.zig");

pub const ShapeError = error{InvalidCapabilityPayload};

pub fn record(input: std.json.Value) ShapeError!std.json.ObjectMap {
    return if (input == .object) input.object else error.InvalidCapabilityPayload;
}

pub fn member(fields: std.json.ObjectMap, name: []const u8) ShapeError!std.json.Value {
    return fields.get(name) orelse error.InvalidCapabilityPayload;
}

pub fn text(fields: std.json.ObjectMap, name: []const u8) ShapeError![]const u8 {
    const value = try member(fields, name);
    return if (value == .string) value.string else error.InvalidCapabilityPayload;
}

pub fn decodeResource(comptime T: type, comptime Actions: type, input: std.json.Value) capability.SchemaError!T {
    const fields = try record(input);
    const action = std.meta.stringToEnum(Actions, try text(fields, "action")) orelse return error.InvalidCapabilityAction;
    return T.init(action, try text(fields, "resource"));
}
