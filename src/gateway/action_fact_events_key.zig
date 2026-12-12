//! JavaScript tuple keys for native and historical Control event identity.
const std = @import("std");
const canonical = @import("../canonical.zig");
const unicode = @import("../canonical/unicode.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Writer = std.Io.Writer;
pub const Error = Allocator.Error || error{InvalidProjectionEvent};
const WriteError = Error || Writer.Error;
const max_depth = 256;

pub fn tuple(allocator: Allocator, items: []const Json) Error![]u8 {
    var output: Writer.Allocating = .init(allocator);
    defer output.deinit();
    writeArray(allocator, &output.writer, items, 0) catch |err| return fromWriter(err);
    return output.toOwnedSlice();
}

pub fn copy(arena: Allocator, input: Json) Error!Json {
    return copyValue(arena, input, 0);
}

fn copyValue(arena: Allocator, input: Json, depth: usize) Error!Json {
    if (depth > max_depth) return error.InvalidProjectionEvent;
    return switch (input) {
        .null, .bool, .integer, .float => input,
        .number_string => |number| .{ .number_string = try arena.dupe(u8, number) },
        .string => |string| .{ .string = try arena.dupe(u8, string) },
        .array => |array| owned: {
            var output = try std.array_list.Managed(Json).initCapacity(arena, array.items.len);
            for (array.items) |item| output.appendAssumeCapacity(try copyValue(arena, item, depth + 1));
            break :owned .{ .array = output };
        },
        .object => |object| owned: {
            var output: std.json.ObjectMap = .{};
            try output.ensureTotalCapacity(arena, object.count());
            for (object.keys(), object.values()) |key, value| {
                const name = try arena.dupe(u8, key);
                output.putAssumeCapacityNoClobber(name, try copyValue(arena, value, depth + 1));
            }
            break :owned .{ .object = output };
        },
    };
}

pub fn text(value: ?[]const u8) Json {
    return if (value) |present| .{ .string = present } else .null;
}

fn fromWriter(err: WriteError) Error {
    return switch (err) {
        error.WriteFailed, error.OutOfMemory => error.OutOfMemory,
        error.InvalidProjectionEvent => error.InvalidProjectionEvent,
    };
}

fn write(allocator: Allocator, stream: *Writer, value: Json, depth: usize) WriteError!void {
    if (depth > max_depth) return error.InvalidProjectionEvent;
    return switch (value) {
        .null => stream.writeAll("null"),
        .bool => |flag| stream.writeAll(if (flag) "true" else "false"),
        .string => |string| writeString(stream, string),
        .integer => |integer| writeNumber(stream, @floatFromInt(integer)),
        .float => |number| writeNumber(stream, number),
        .number_string => |string| writeNumber(stream, std.fmt.parseFloat(f64, string) catch return error.InvalidProjectionEvent),
        .array => |array| writeArray(allocator, stream, array.items, depth),
        .object => |object| writeObject(allocator, stream, object, depth),
    };
}

fn writeString(stream: *Writer, value: []const u8) WriteError!void {
    const encoding = unicode.kind(value);
    if (encoding == .invalid) return error.InvalidProjectionEvent;
    try unicode.writeString(stream, value, encoding);
}

fn writeNumber(stream: *Writer, number: f64) WriteError!void {
    if (!std.math.isFinite(number)) return stream.writeAll("null");
    canonical.writeNumber(stream, number) catch |err| switch (err) {
        error.WriteFailed => return error.WriteFailed,
        else => return error.InvalidProjectionEvent,
    };
}

fn writeArray(allocator: Allocator, stream: *Writer, items: []const Json, depth: usize) WriteError!void {
    try stream.writeByte('[');
    for (items, 0..) |item, index| {
        if (index != 0) try stream.writeByte(',');
        try write(allocator, stream, item, depth + 1);
    }
    try stream.writeByte(']');
}

fn writeObject(allocator: Allocator, stream: *Writer, object: std.json.ObjectMap, depth: usize) WriteError!void {
    const keys = object.keys();
    const items = object.values();
    const order = try indexedOrder(allocator, keys);
    defer if (order) |indices| allocator.free(indices);
    try stream.writeByte('{');
    for (0..keys.len) |position| {
        const index = if (order) |indices| indices[position] else position;
        if (position != 0) try stream.writeByte(',');
        try writeString(stream, keys[index]);
        try stream.writeByte(':');
        try write(allocator, stream, items[index], depth + 1);
    }
    try stream.writeByte('}');
}

// JSON.stringify lists array-index properties first, then preserves the
// insertion order of all remaining properties, including nested scope data.
fn indexedOrder(allocator: Allocator, keys: []const []const u8) Allocator.Error!?[]usize {
    for (keys) |key| {
        if (propertyIndex(key) == null) continue;
        const indices = try allocator.alloc(usize, keys.len);
        for (indices, 0..) |*slot, index| slot.* = index;
        std.mem.sortUnstable(usize, indices, keys, less);
        return indices;
    }
    return null;
}

fn less(keys: []const []const u8, left: usize, right: usize) bool {
    const a = propertyIndex(keys[left]);
    const b = propertyIndex(keys[right]);
    return if (a) |index| if (b) |other| index < other else true else b == null and left < right;
}

fn propertyIndex(key: []const u8) ?u32 {
    if (key.len == 0 or key.len > 10 or (key[0] == '0' and key.len != 1)) return null;
    for (key) |digit| if (digit < '0' or digit > '9') return null;
    const index = std.fmt.parseInt(u32, key, 10) catch return null;
    return if (index == std.math.maxInt(u32)) null else index;
}
