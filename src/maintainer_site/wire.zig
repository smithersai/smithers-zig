//! JSON.stringify ordering for the maintainer queue's existing SHA-256 receipts.
const std = @import("std");
const canonical = @import("../canonical.zig");
const validation = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const Object = std.json.ObjectMap;
pub const Error = Allocator.Error || error{ InvalidData, ResourceLimit };
pub const maximum_document = 8 * 1024 * 1024;
pub const maximum_depth = 64;

pub fn parse(allocator: Allocator, bytes: []const u8, limit: usize) Error!std.json.Parsed(Json) {
    return validation.parse(allocator, bytes, .{ .max_frame = limit, .max_depth = maximum_depth, .max_tokens = 250_000 }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ResourceLimit => error.ResourceLimit,
        else => error.InvalidData,
    };
}

pub fn serialize(allocator: Allocator, value: Json) Error![]u8 {
    var writer: std.Io.Writer.Allocating = .init(allocator);
    defer writer.deinit();
    try output(allocator, &writer, value, 0);
    return writer.toOwnedSlice();
}

fn output(allocator: Allocator, writer: *std.Io.Writer.Allocating, value: Json, depth: usize) Error!void {
    if (depth > maximum_depth or writer.written().len >= maximum_document) return error.ResourceLimit;
    const stream = &writer.writer;
    switch (value) {
        .array => |items| {
            stream.writeByte('[') catch return error.OutOfMemory;
            for (items.items, 0..) |item, index| {
                if (index != 0) stream.writeByte(',') catch return error.OutOfMemory;
                try output(allocator, writer, item, depth + 1);
            }
            stream.writeByte(']') catch return error.OutOfMemory;
        },
        .object => |map| {
            var indices: std.ArrayList(Index) = .empty;
            defer indices.deinit(allocator);
            for (map.keys(), 0..) |key, index| {
                if (arrayIndex(key)) |array_index| try indices.append(allocator, .{ .key = array_index, .position = index });
            }
            std.mem.sortUnstable(Index, indices.items, {}, smaller);
            stream.writeByte('{') catch return error.OutOfMemory;
            var comma = false;
            for (indices.items) |entry| try member(allocator, writer, map, entry.position, depth, &comma);
            for (map.keys(), 0..) |key, index| {
                if (arrayIndex(key) == null) try member(allocator, writer, map, index, depth, &comma);
            }
            stream.writeByte('}') catch return error.OutOfMemory;
        },
        else => {
            const scalar = if (value == .integer and (value.integer < -validation.max_safe_integer or value.integer > validation.max_safe_integer))
                Json{ .float = @floatFromInt(value.integer) }
            else
                value;
            canonical.write(allocator, stream, scalar) catch |err| switch (err) {
                error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
                else => return error.InvalidData,
            };
        },
    }
    if (writer.written().len > maximum_document) return error.ResourceLimit;
}

const Index = struct { key: u32, position: usize };
fn smaller(_: void, left: Index, right: Index) bool {
    return left.key < right.key;
}

fn member(allocator: Allocator, writer: *std.Io.Writer.Allocating, map: Object, index: usize, depth: usize, comma: *bool) Error!void {
    const stream = &writer.writer;
    if (comma.*) stream.writeByte(',') catch return error.OutOfMemory;
    comma.* = true;
    try output(allocator, writer, .{ .string = map.keys()[index] }, depth + 1);
    stream.writeByte(':') catch return error.OutOfMemory;
    try output(allocator, writer, map.values()[index], depth + 1);
}

fn arrayIndex(value: []const u8) ?u32 {
    if (value.len == 0 or value.len > 10 or (value.len > 1 and value[0] == '0')) return null;
    if (!digits(value)) return null;
    const index = std.fmt.parseInt(u32, value, 10) catch return null;
    return if (index == std.math.maxInt(u32)) null else index;
}

pub fn digits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |digit| if (!std.ascii.isDigit(digit)) return false;
    return true;
}

pub fn field(value: Json, key: []const u8) Json {
    return if (value == .object) value.object.get(key) orelse .null else .null;
}

pub fn text(value: Json, key: []const u8) ?[]const u8 {
    const entry = field(value, key);
    return if (entry == .string) entry.string else null;
}

pub fn str(value: []const u8) Json {
    return .{ .string = value };
}

pub fn number(value: Json) f64 {
    const result: f64 = switch (value) {
        .float => |n| n,
        .integer => |n| @floatFromInt(n),
        .string, .number_string => |s| std.fmt.parseFloat(f64, std.mem.trim(u8, s, " \t\r\n")) catch 0,
        .bool => |b| if (b) 1 else 0,
        else => 0,
    };
    return if (std.math.isFinite(result)) result else 0;
}
