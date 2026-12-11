//! Stable journal JSON with ECMAScript own-key enumeration for index keys.
const std = @import("std");
const canonical = @import("../canonical.zig");
const model = @import("model.zig");
const redaction = @import("redaction.zig");

pub fn serialize(allocator: std.mem.Allocator, value: std.json.Value, limit: usize) model.JournalError![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    write(allocator, &output, value, limit, 0) catch |err| switch (err) {
        error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
        else => return error.InvalidEvent,
    };
    return output.toOwnedSlice();
}

fn write(
    allocator: std.mem.Allocator,
    output: *std.Io.Writer.Allocating,
    value: std.json.Value,
    limit: usize,
    depth: usize,
) canonical.CanonicalError!void {
    if (depth > redaction.max_depth or output.written().len >= limit) return error.CanonicalUnsupportedValue;
    const writer = &output.writer;
    switch (value) {
        .array => |array| {
            if (array.items.len > limit) return error.CanonicalUnsupportedValue;
            try writer.writeByte('[');
            for (array.items, 0..) |item, i| {
                if (i != 0) try writer.writeByte(',');
                try write(allocator, output, item, limit, depth + 1);
            }
            try writer.writeByte(']');
        },
        .object => |object| try writeObject(allocator, output, object, limit, depth),
        .string => |text| {
            if (text.len > limit - output.written().len) return error.CanonicalUnsupportedValue;
            try canonical.write(allocator, writer, value);
        },
        else => try canonical.write(allocator, writer, value),
    }
    if (output.written().len > limit) return error.CanonicalUnsupportedValue;
}

fn writeObject(
    allocator: std.mem.Allocator,
    output: *std.Io.Writer.Allocating,
    object: std.json.ObjectMap,
    limit: usize,
    depth: usize,
) canonical.CanonicalError!void {
    const keys = object.keys();
    if (keys.len > limit) return error.CanonicalUnsupportedValue;
    const order = try allocator.alloc(usize, keys.len);
    defer allocator.free(order);
    for (keys, order, 0..) |key, *slot, i| {
        if (!std.unicode.utf8ValidateSlice(key)) return error.CanonicalLoneSurrogate;
        if (key.len > limit) return error.CanonicalUnsupportedValue;
        slot.* = i;
    }
    std.mem.sortUnstable(usize, order, keys, lessThan);
    try output.writer.writeByte('{');
    for (order, 0..) |index, i| {
        if (i != 0) try output.writer.writeByte(',');
        try std.json.Stringify.encodeJsonString(keys[index], .{}, &output.writer);
        try output.writer.writeByte(':');
        try write(allocator, output, object.values()[index], limit, depth + 1);
    }
    try output.writer.writeByte('}');
}

fn lessThan(keys: []const []const u8, a: usize, b: usize) bool {
    const left = keys[a];
    const right = keys[b];
    if (arrayIndex(left)) |index| return index < (arrayIndex(right) orelse std.math.maxInt(u32));
    if (arrayIndex(right) != null) return false;
    var lhs = (std.unicode.Utf8View.initUnchecked(left)).iterator();
    var rhs = (std.unicode.Utf8View.initUnchecked(right)).iterator();
    while (lhs.nextCodepoint()) |l| {
        const r = rhs.nextCodepoint() orelse return false;
        if (l != r) return utf16Rank(l) < utf16Rank(r);
    }
    return rhs.nextCodepoint() != null;
}

fn arrayIndex(key: []const u8) ?u32 {
    if (key.len == 0 or key.len > 10 or (key.len > 1 and key[0] == '0')) return null;
    for (key) |digit| if (!std.ascii.isDigit(digit)) return null;
    const number = std.fmt.parseInt(u32, key, 10) catch return null;
    if (number == std.math.maxInt(u32)) return null;
    return number;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

test "ECMAScript property order puts array indices ahead of sorted ordinary keys" {
    const allocator = std.testing.allocator;
    const input = "{\"z\":0,\"10\":1,\"2\":2,\"01\":3,\"4294967295\":4,\"4294967294\":5,\"a\":{\"11\":6,\"9\":7}}";
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, input, .{});
    defer parsed.deinit();
    const output = try serialize(allocator, parsed.value, 120);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(
        "{\"2\":2,\"10\":1,\"4294967294\":5,\"01\":3,\"4294967295\":4,\"a\":{\"9\":7,\"11\":6},\"z\":0}",
        output,
    );
    try std.testing.expectError(error.InvalidEvent, serialize(allocator, parsed.value, 8));
}
