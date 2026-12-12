//! Shared v1 action fact JSON fields and bounded native payload admission.
const std = @import("std");
const canonical = @import("../canonical.zig");

const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const Object = std.json.ObjectMap;
pub const Error = Allocator.Error || error{InvalidActionFact};
pub const max_safe_integer = (1 << 53) - 1;

pub fn object(value: Json) error{InvalidActionFact}!Object {
    return if (value == .object) value.object else error.InvalidActionFact;
}

pub fn required(fields: Object, key: []const u8) error{InvalidActionFact}!Json {
    return fields.get(key) orelse error.InvalidActionFact;
}

pub fn string(value: Json) error{InvalidActionFact}![]const u8 {
    if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return error.InvalidActionFact;
    return value.string;
}

pub fn number(value: Json) error{InvalidActionFact}!f64 {
    return switch (value) {
        .integer => |n| @floatFromInt(n),
        .float => |n| n,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch error.InvalidActionFact,
        else => error.InvalidActionFact,
    };
}

pub fn integer(value: Json, minimum: i64) error{InvalidActionFact}!i64 {
    const n = try number(value);
    if (!std.math.isFinite(n) or n > max_safe_integer or n < @as(f64, @floatFromInt(minimum)) or @trunc(n) != n)
        return error.InvalidActionFact;
    return @intFromFloat(n);
}

pub fn enumeration(comptime T: type, value: Json) error{InvalidActionFact}!T {
    return std.meta.stringToEnum(T, try string(value)) orelse error.InvalidActionFact;
}

pub fn version(fields: Object) error{InvalidActionFact}!void {
    if (try integer(try required(fields, "version"), 0) != 1) return error.InvalidActionFact;
}

/// Canonical ordering changes no JSON byte counts. The native JSON writer
/// applies the same number formatting and character escapes as JSON.stringify.
pub fn jsonSize(scratch: Allocator, value: Json) Error!usize {
    var counter: std.Io.Writer.Discarding = .init(&.{});
    canonical.write(scratch, &counter.writer, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidActionFact,
    };
    return counter.fullCount();
}

pub fn json(scratch: Allocator, value: Json) Error!Json {
    _ = try jsonSize(scratch, value);
    return value;
}

/// Decode persisted success as data, independently of the action's service
/// context. Stored executable bytes stay in their attempt.
pub fn parse(scratch: Allocator, bytes: []const u8) Error!Json {
    return std.json.parseFromSliceLeaky(Json, scratch, bytes, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidActionFact,
    };
}

pub fn record(scratch: Allocator, pairs: []const struct { []const u8, Json }) Allocator.Error!Json {
    var fields: Object = .{};
    errdefer fields.deinit(scratch);
    try fields.ensureTotalCapacity(scratch, pairs.len);
    for (pairs) |pair| fields.putAssumeCapacityNoClobber(pair[0], pair[1]);
    return .{ .object = fields };
}

pub fn text(value: []const u8) Json {
    return .{ .string = value };
}

pub fn natural(value: i64) Json {
    return .{ .integer = value };
}
