//! Shared validation of native JSON RPC fields.
const std = @import("std");

pub const Json = std.json.Value;
pub const Object = std.json.ObjectMap;
pub const max_safe_integer = 9_007_199_254_740_991;
pub const DecodeError = std.mem.Allocator.Error || error{ InvalidPayload, InvalidJson, ResourceLimit };

pub const Limits = struct {
    max_frame: usize = 16 * 1024 * 1024,
    max_depth: usize = 128,
    max_tokens: usize = 1_000_000,
    finite_numbers: bool = true,
};

pub fn preflight(allocator: std.mem.Allocator, text: []const u8, limits: Limits) DecodeError!void {
    if (text.len > limits.max_frame) return error.ResourceLimit;
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidJson;
    var scanner = std.json.Scanner.initCompleteInput(allocator, text);
    defer scanner.deinit();
    var tokens: usize = 0;
    while (true) {
        const token = scanner.next() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
        if (token == .end_of_document) return;
        if (tokens == limits.max_tokens or scanner.stackHeight() > limits.max_depth) return error.ResourceLimit;
        tokens += 1;
        if (limits.finite_numbers and token == .number) {
            const number = std.fmt.parseFloat(f64, token.number) catch return error.InvalidJson;
            if (!std.math.isFinite(number)) return error.InvalidJson;
        }
    }
}

pub fn parse(
    allocator: std.mem.Allocator,
    text: []const u8,
    limits: Limits,
) DecodeError!std.json.Parsed(Json) {
    try preflight(allocator, text, limits);
    return std.json.parseFromSlice(Json, allocator, text, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidJson,
    };
}

pub fn parseTyped(
    comptime T: type,
    allocator: std.mem.Allocator,
    text: []const u8,
    limits: Limits,
    ignore_unknown_fields: bool,
) DecodeError!std.json.Parsed(T) {
    const document = try parse(allocator, text, limits);
    errdefer document.deinit();
    try validateType(T, document.value);
    const value = std.json.parseFromValueLeaky(T, document.arena.allocator(), document.value, .{
        .ignore_unknown_fields = ignore_unknown_fields,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPayload,
    };
    return .{ .arena = document.arena, .value = value };
}

fn validateType(comptime T: type, value: Json) error{InvalidPayload}!void {
    if (T == Json) return;
    switch (@typeInfo(T)) {
        .bool => if (value != .bool) return error.InvalidPayload,
        .int => _ = try integer(value),
        .float => if (value != .float and value != .integer and value != .number_string)
            return error.InvalidPayload,
        .@"enum" => _ = try string(value),
        .optional => |optional_info| if (value != .null) try validateType(optional_info.child, value),
        .pointer => |pointer| {
            if (pointer.size != .slice) @compileError("RPC contracts use slices");
            if (pointer.child == u8) {
                _ = try string(value);
            } else {
                if (value != .array) return error.InvalidPayload;
                for (value.array.items) |item| try validateType(pointer.child, item);
            }
        },
        .@"struct" => |info| {
            const record = try object(value);
            inline for (info.field_names, info.field_types, info.field_attrs) |name, Field, attrs| {
                if (record.get(name)) |field_value| {
                    if (attrs.default_value_ptr != null and @typeInfo(Field) == .optional and field_value == .null)
                        return error.InvalidPayload;
                    try validateType(Field, field_value);
                }
            }
        },
        else => @compileError("Unsupported RPC contract type: " ++ @typeName(T)),
    }
}

pub fn object(value: Json) error{InvalidPayload}!Object {
    if (value != .object) return error.InvalidPayload;
    return value.object;
}

pub fn require(record: Object, name: []const u8) error{InvalidPayload}!Json {
    return record.get(name) orelse error.InvalidPayload;
}

pub fn string(value: Json) error{InvalidPayload}![]const u8 {
    if (value != .string) return error.InvalidPayload;
    return value.string;
}

pub fn field(record: Object, name: []const u8) error{InvalidPayload}![]const u8 {
    return string(try require(record, name));
}

pub fn optional(record: Object, name: []const u8) error{InvalidPayload}!?[]const u8 {
    const value = record.get(name) orelse return null;
    return try string(value);
}

pub fn nullable(record: Object, name: []const u8) error{InvalidPayload}!?[]const u8 {
    const value = try require(record, name);
    return if (value == .null) null else try string(value);
}

pub fn integer(value: Json) error{InvalidPayload}!i64 {
    switch (value) {
        .integer => |n| {
            if (n < -max_safe_integer or n > max_safe_integer) return error.InvalidPayload;
            return n;
        },
        .float => |n| {
            if (!std.math.isFinite(n) or @abs(n) > max_safe_integer or @trunc(n) != n) return error.InvalidPayload;
            return @intFromFloat(n);
        },
        else => return error.InvalidPayload,
    }
}

pub fn natur(record: Object, key: []const u8) error{InvalidPayload}!u64 {
    const n = try integer(try require(record, key));
    if (n < 0) return error.InvalidPayload;
    return @intCast(n);
}

pub fn utf16Length(value: []const u8) ?usize {
    const view = std.unicode.Utf8View.init(value) catch return null;
    var points = view.iterator();
    var length: usize = 0;
    while (points.nextCodepoint()) |point| length += if (point > 0xffff) @as(usize, 2) else 1;
    return length;
}
