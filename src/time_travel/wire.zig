//! Strict readers and builders for persisted time-travel JSON.
const std = @import("std");
const canonical = @import("../canonical.zig");
const travel = @import("../time_travel.zig");

const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const DecodeError = Allocator.Error || error{Malformed};

/// The parsed value lives in `arena`.
pub fn parse(arena: Allocator, text: []const u8) DecodeError!Json {
    const parsed = canonical.parseDocumentWith(arena, text, .{ .lone_surrogates = .escape }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Malformed,
    };
    return parsed.value;
}

/// Reads fields the way a decoder with exact optional keys does: an absent
/// key is allowed where a null value is not.
pub const Reader = struct {
    object: std.json.ObjectMap,

    pub fn init(value: ?Json) error{Malformed}!Reader {
        const present = value orelse return error.Malformed;
        return if (present == .object) .{ .object = present.object } else error.Malformed;
    }

    pub fn raw(reader: Reader, name: []const u8) ?Json {
        return reader.object.get(name);
    }

    pub fn string(reader: Reader, name: []const u8) error{Malformed}!?[]const u8 {
        const value = reader.raw(name) orelse return null;
        return if (value == .string) value.string else error.Malformed;
    }

    /// An identifier that is present but empty is malformed.
    pub fn identifier(reader: Reader, key: []const u8) error{Malformed}!?[]const u8 {
        const value = try reader.string(key) orelse return null;
        return if (value.len != 0) value else error.Malformed;
    }

    pub fn boolean(reader: Reader, key: []const u8) error{Malformed}!?bool {
        const value = reader.raw(key) orelse return null;
        return if (value == .bool) value.bool else error.Malformed;
    }

    pub fn integer(reader: Reader, key: []const u8) error{Malformed}!?u64 {
        const value = reader.raw(key) orelse return null;
        return safeInteger(value) orelse error.Malformed;
    }

    pub fn literal(reader: Reader, comptime Literals: type, key: []const u8) error{Malformed}!?Literals {
        const value = try reader.string(key) orelse return null;
        return std.meta.stringToEnum(Literals, value) orelse error.Malformed;
    }

    pub fn names(reader: Reader, arena: Allocator, key: []const u8) DecodeError!?[]const []const u8 {
        const value = reader.raw(key) orelse return null;
        if (value != .array) return error.Malformed;
        const items = try arena.alloc([]const u8, value.array.items.len);
        for (items, value.array.items) |*item, element| {
            if (element != .string or element.string.len == 0) return error.Malformed;
            item.* = element.string;
        }
        return items;
    }
};

pub fn required(value: anytype) error{Malformed}!@typeInfo(@TypeOf(value)).optional.child {
    return value orelse error.Malformed;
}

/// JSON numbers have one kind, so an integral float is still an integer.
pub fn safeInteger(value: Json) ?u64 {
    const number: f64 = switch (value) {
        .integer => |integer| return if (integer >= 0 and integer <= travel.max_safe_integer) @intCast(integer) else null,
        .float => |float| float,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch return null,
        else => return null,
    };
    if (!(number >= 0 and number <= travel.max_safe_integer) or @trunc(number) != number) return null;
    return @trunc(number);
}

/// Collects object members in insertion order and skips absent values.
pub const Builder = struct {
    arena: Allocator,
    object: std.json.ObjectMap = .{},

    pub fn put(builder: *Builder, name: []const u8, value: Json) Allocator.Error!void {
        try builder.object.put(builder.arena, name, value);
    }

    pub fn text(builder: *Builder, name: []const u8, value: ?[]const u8) Allocator.Error!void {
        if (value) |present| try builder.put(name, .{ .string = present });
    }

    pub fn number(builder: *Builder, name: []const u8, value: ?u64) Allocator.Error!void {
        if (value) |present| try builder.put(name, .{ .integer = @intCast(present) });
    }

    pub fn any(builder: *Builder, name: []const u8, value: ?Json) Allocator.Error!void {
        if (value) |present| try builder.put(name, present);
    }

    pub fn texts(builder: *Builder, name: []const u8, items: []const []const u8) Allocator.Error!void {
        var array: std.json.Array = .init(builder.arena);
        try array.ensureTotalCapacityPrecise(items.len);
        for (items) |item| array.appendAssumeCapacity(.{ .string = item });
        try builder.put(name, .{ .array = array });
    }

    pub fn build(builder: Builder) Json {
        return .{ .object = builder.object };
    }
};

const max_depth = 1_000;

/// Copies plain data and everything it points at. JSON nested past the depth
/// bound is refused.
pub fn clone(comptime T: type, arena: Allocator, value: T) DecodeError!T {
    if (T == Json) return cloneAt(arena, value, 0);
    switch (@typeInfo(T)) {
        .optional => |optional| return if (value) |present| try clone(optional.child, arena, present) else null,
        .pointer => |pointer| {
            comptime std.debug.assert(pointer.size == .slice);
            const items = try arena.alloc(pointer.child, value.len);
            for (items, value) |*item, source| item.* = try clone(pointer.child, arena, source);
            return items;
        },
        .@"struct" => {
            var copy = value;
            inline for (comptime std.meta.fieldNames(T)) |name| {
                @field(copy, name) = try clone(@FieldType(T, name), arena, @field(value, name));
            }
            return copy;
        },
        else => return value,
    }
}

fn cloneAt(arena: Allocator, value: Json, depth: usize) DecodeError!Json {
    if (depth > max_depth) return error.Malformed;
    switch (value) {
        .null, .bool, .integer, .float => return value,
        .number_string => |text| return .{ .number_string = try arena.dupe(u8, text) },
        .string => |text| return .{ .string = try arena.dupe(u8, text) },
        .array => |array| {
            var copy: std.json.Array = .init(arena);
            try copy.ensureTotalCapacityPrecise(array.items.len);
            for (array.items) |item| copy.appendAssumeCapacity(try cloneAt(arena, item, depth + 1));
            return .{ .array = copy };
        },
        .object => |object| {
            var copy: std.json.ObjectMap = .{};
            try copy.ensureTotalCapacity(arena, object.count());
            for (object.keys(), object.values()) |key, item| {
                copy.putAssumeCapacity(try arena.dupe(u8, key), try cloneAt(arena, item, depth + 1));
            }
            return .{ .object = copy };
        },
    }
}

/// Structural equality in which object member order carries no meaning.
/// Values nested past the depth bound compare as different.
pub fn equal(left: Json, right: Json) bool {
    return equalAt(left, right, 0);
}

fn equalAt(left: Json, right: Json, depth: usize) bool {
    if (depth > max_depth) return false;
    return switch (left) {
        .null => right == .null,
        .bool => |value| right == .bool and value == right.bool,
        .integer, .float, .number_string => sameNumber(left, right),
        .string => |value| right == .string and std.mem.eql(u8, value, right.string),
        .array => |value| {
            if (right != .array or value.items.len != right.array.items.len) return false;
            for (value.items, right.array.items) |a, b| if (!equalAt(a, b, depth + 1)) return false;
            return true;
        },
        .object => |value| {
            if (right != .object or value.count() != right.object.count()) return false;
            for (value.keys(), value.values()) |key, item| {
                if (!equalAt(item, right.object.get(key) orelse return false, depth + 1)) return false;
            }
            return true;
        },
    };
}

fn sameNumber(left: Json, right: Json) bool {
    return (toFloat(left) orelse return false) == (toFloat(right) orelse return false);
}

fn toFloat(value: Json) ?f64 {
    return switch (value) {
        .integer => |integer| @floatFromInt(integer),
        .float => |float| float,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch null,
        else => null,
    };
}

test "integers follow JSON number semantics inside the safe range" {
    try std.testing.expectEqual(@as(?u64, 3), safeInteger(.{ .float = 3.0 }));
    try std.testing.expectEqual(@as(?u64, travel.max_safe_integer), safeInteger(.{ .integer = travel.max_safe_integer }));
    try std.testing.expectEqual(@as(?u64, null), safeInteger(.{ .integer = travel.max_safe_integer + 1 }));
    try std.testing.expectEqual(@as(?u64, null), safeInteger(.{ .integer = -1 }));
    try std.testing.expectEqual(@as(?u64, null), safeInteger(.{ .float = 1.5 }));
    try std.testing.expectEqual(@as(?u64, null), safeInteger(.{ .float = std.math.nan(f64) }));
    try std.testing.expectEqual(@as(?u64, null), safeInteger(.{ .string = "3" }));
}
