//! RFC 8785 canonical serialization of the Zig JSON value model.
const std = @import("std");

pub const max_depth = 10_000;

pub const CanonicalError = std.mem.Allocator.Error || std.Io.Writer.Error || error{
    CanonicalCircular,
    CanonicalDepthExceeded,
    CanonicalLoneSurrogate,
    CanonicalNan,
    CanonicalNonFinite,
    CanonicalUnsupportedValue,
};

const Container = union(enum) {
    array: []const std.json.Value,
    object: struct { map: std.json.ObjectMap, order: []usize },
};

const Frame = struct {
    container: Container,
    index: usize = 0,

    fn deinit(frame: Frame, allocator: std.mem.Allocator) void {
        switch (frame.container) {
            .array => {},
            .object => |object| allocator.free(object.order),
        }
    }
};

const Identity = struct {
    kind: enum { array, object },
    address: usize,
};

/// The caller owns the returned canonical UTF-8 bytes.
pub fn serialize(allocator: std.mem.Allocator, value: std.json.Value) CanonicalError![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    write(allocator, &output.writer, value) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |other| return other,
    };
    return output.toOwnedSlice();
}

/// Writes JSON incrementally. The caller must discard partial output on failure.
pub fn write(allocator: std.mem.Allocator, writer: *std.Io.Writer, root: std.json.Value) CanonicalError!void {
    var stack: std.ArrayList(Frame) = .empty;
    defer {
        for (stack.items) |frame| frame.deinit(allocator);
        stack.deinit(allocator);
    }
    var ancestors: std.AutoHashMapUnmanaged(Identity, void) = .empty;
    defer ancestors.deinit(allocator);

    var next: ?std.json.Value = root;
    while (true) {
        if (next) |value| {
            if (stack.items.len > max_depth) return error.CanonicalDepthExceeded;
            next = null;
            const container = switch (value) {
                .array => |array| Container{ .array = array.items },
                .object => |object| try sortObject(allocator, object),
                else => {
                    try writeScalar(allocator, writer, value);
                    continue;
                },
            };
            const frame: Frame = .{ .container = container };
            errdefer frame.deinit(allocator);
            if (identity(container)) |key| {
                const entry = try ancestors.getOrPut(allocator, key);
                if (entry.found_existing) return error.CanonicalCircular;
            }
            try writer.writeByte(if (container == .array) '[' else '{');
            try stack.append(allocator, frame);
        }

        if (stack.items.len == 0) return;
        const top = &stack.items[stack.items.len - 1];
        next = try take(writer, top);
        if (next == null) {
            const frame = top.*;
            stack.items.len -= 1;
            defer frame.deinit(allocator);
            if (identity(frame.container)) |key| _ = ancestors.remove(key);
            try writer.writeByte(if (frame.container == .array) ']' else '}');
        }
    }
}

fn identity(container: Container) ?Identity {
    return switch (container) {
        .array => |items| if (items.len > 0) .{ .kind = .array, .address = @intFromPtr(items.ptr) } else null,
        .object => |obj| if (obj.order.len > 0)
            .{ .kind = .object, .address = @intFromPtr(obj.map.keys().ptr) }
        else
            null,
    };
}

fn sortObject(allocator: std.mem.Allocator, object: std.json.ObjectMap) CanonicalError!Container {
    const keys = object.keys();
    const order = try allocator.alloc(usize, keys.len);
    errdefer allocator.free(order);
    for (keys, order, 0..) |key, *index, i| {
        if (!std.unicode.utf8ValidateSlice(key)) return error.CanonicalLoneSurrogate;
        index.* = i;
    }
    std.mem.sortUnstable(usize, order, keys, lessThan);
    return .{ .object = .{ .map = object, .order = order } };
}

fn lessThan(keys: []const []const u8, a: usize, b: usize) bool {
    return utf16LessThan(keys[a], keys[b]);
}

/// Compares well-formed UTF-8 strings in UTF-16 code unit order.
pub fn utf16LessThan(first: []const u8, second: []const u8) bool {
    var left = (std.unicode.Utf8View.initUnchecked(first)).iterator();
    var right = (std.unicode.Utf8View.initUnchecked(second)).iterator();
    while (left.nextCodepoint()) |l| {
        const r = right.nextCodepoint() orelse return false;
        if (l != r) return utf16Rank(l) < utf16Rank(r);
    }
    return right.nextCodepoint() != null;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}

fn take(writer: *std.Io.Writer, frame: *Frame) CanonicalError!?std.json.Value {
    const index = frame.index;
    switch (frame.container) {
        .array => |items| {
            if (index == items.len) return null;
            if (index != 0) try writer.writeByte(',');
            frame.index += 1;
            return items[index];
        },
        .object => |object| {
            if (index == object.order.len) return null;
            if (index != 0) try writer.writeByte(',');
            const i = object.order[index];
            try std.json.Stringify.encodeJsonString(object.map.keys()[i], .{}, writer);
            try writer.writeByte(':');
            frame.index += 1;
            return object.map.values()[i];
        },
    }
}

fn writeScalar(allocator: std.mem.Allocator, writer: *std.Io.Writer, value: std.json.Value) CanonicalError!void {
    switch (value) {
        .null => try writer.writeAll("null"),
        .bool => |flag| try writer.writeAll(if (flag) "true" else "false"),
        .integer => |number| try writeNumber(writer, @floatFromInt(number)),
        .float => |number| try writeNumber(writer, number),
        .number_string => |s| {
            var scanner = std.json.Scanner.initCompleteInput(allocator, s);
            defer scanner.deinit();
            const token = scanner.next() catch return error.CanonicalUnsupportedValue;
            if (token != .number or token.number.len != s.len) return error.CanonicalUnsupportedValue;
            const number = std.fmt.parseFloat(f64, s) catch return error.CanonicalUnsupportedValue;
            try writeNumber(writer, number);
        },
        .string => |s| {
            if (!std.unicode.utf8ValidateSlice(s)) return error.CanonicalLoneSurrogate;
            try std.json.Stringify.encodeJsonString(s, .{}, writer);
        },
        .array, .object => return error.CanonicalUnsupportedValue,
    }
}

pub fn writeNumber(writer: *std.Io.Writer, number: f64) CanonicalError!void {
    if (std.math.isNan(number)) return error.CanonicalNan;
    if (!std.math.isFinite(number)) return error.CanonicalNonFinite;
    if (number == 0) return writer.writeByte('0');
    var buffer: [64]u8 = undefined;
    const magnitude = @abs(number);
    if (magnitude >= 1e-6 and magnitude < 1e21) {
        return writer.writeAll(std.fmt.bufPrint(&buffer, "{d}", .{number}) catch return error.WriteFailed);
    }
    const formatted = std.fmt.bufPrint(&buffer, "{e}", .{number}) catch return error.WriteFailed;
    const exp = std.mem.indexOfScalar(u8, formatted, 'e') orelse return error.CanonicalUnsupportedValue;
    try writer.writeAll(formatted[0 .. exp + 1]);
    if (formatted[exp + 1] != '-') try writer.writeByte('+');
    try writer.writeAll(formatted[exp + 1 ..]);
}

test "RFC 8785 string, number, UTF-16 ordering and JSON punctuation" {
    const allocator = std.testing.allocator;
    const input =
        "{\"\\ue000\":false,\"\\ud83d\\ude00\":true,\"a\":[-0.0,1e+21,1e-6,1e-7,333333333.33333329,\"\\u000f\"]}";
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, input, .{});
    defer parsed.deinit();
    const result = try serialize(allocator, parsed.value);
    defer allocator.free(result);
    try std.testing.expectEqualStrings(
        "{\"a\":[0,1e+21,0.000001,1e-7,333333333.3333333,\"\\u000f\"],\"😀\":true,\"\u{e000}\":false}",
        result,
    );
}

test "canonical serialization refuses malformed and non-finite data" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.CanonicalLoneSurrogate, serialize(allocator, .{ .string = "\xed\xa0\x80" }));
    try std.testing.expectError(error.CanonicalNonFinite, serialize(allocator, .{ .number_string = "1e400" }));
    try std.testing.expectError(error.CanonicalUnsupportedValue, serialize(allocator, .{ .number_string = " 1" }));
    try std.testing.expectError(error.CanonicalNan, serialize(allocator, .{ .float = std.math.nan(f64) }));
}
