//! JSON conversions and bounded contribution paths.
const std = @import("std");
const path_data = @import("../bounded_json/path.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub fn number(value: Json) ?f64 {
    return switch (value) {
        .integer => |n| @floatFromInt(n),
        .float => |n| n,
        .number_string => |n| std.fmt.parseFloat(f64, n) catch null,
        else => null,
    };
}

pub fn hasText(value: ?Json, expected: []const u8) bool {
    const present = value orelse return false;
    return present == .string and std.mem.eql(u8, present.string, expected);
}

pub fn fieldPath(allocator: Allocator, path: []const u8, field: []const u8, ordinal: usize) Allocator.Error![]const u8 {
    if (!pathIdentifier(field)) return std.fmt.allocPrint(allocator, "{s}[key:{d}]", .{ path, ordinal });
    return std.mem.concat(allocator, u8, &.{ path, if (path.len == 0) "" else ".", field });
}

pub fn indexPath(allocator: Allocator, path: []const u8, index: usize) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(allocator, "{s}[{d}]", .{ path, index });
}

pub fn prefixPath(allocator: Allocator, path: []const u8, relative: []const u8) Allocator.Error![]const u8 {
    const separator = if (path.len == 0 or std.mem.startsWith(u8, relative, "[")) "" else ".";
    return std.mem.concat(allocator, u8, &.{ path, separator, relative });
}

pub const pathIdentifier = path_data.isBoundedIdentifier;
