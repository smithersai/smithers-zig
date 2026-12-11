//! JSON.stringify-compatible metadata ordering over Zig's native JSON values.
const std = @import("std");
const canonical = @import("../canonical.zig");
const object_order = @import("../bounded_json/object_order.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Value = std.json.Value;

const Identity = struct { array: bool, address: usize };
const Frame = struct {
    value: Value,
    keys: ?[]const usize = null,
    index: usize = 0,

    fn identity(frame: Frame) ?Identity {
        return switch (frame.value) {
            .array => |items| if (items.items.len > 0) .{ .array = true, .address = @intFromPtr(items.items.ptr) } else null,
            .object => |object| if (object.count() > 0) .{ .array = false, .address = @intFromPtr(object.values().ptr) } else null,
            else => unreachable,
        };
    }
};

pub fn write(allocator: Allocator, output: *std.json.Stringify, root: Value) Writer.Error!void {
    const options = output.options;
    if (options.whitespace != .minified or options.emit_nonportable_numbers_as_strings or options.emit_strings_as_arrays) {
        return output.write(root);
    }
    try output.beginWriteRaw();
    const writer = output.writer;
    var stack = std.ArrayList(Frame).empty;
    defer {
        for (stack.items) |frame| if (frame.keys) |keys| allocator.free(keys);
        stack.deinit(allocator);
    }
    var ancestors: std.AutoHashMapUnmanaged(Identity, void) = .empty;
    defer ancestors.deinit(allocator);

    var next: ?Value = root;
    while (true) {
        if (next) |value| {
            next = null;
            switch (value) {
                .array, .object => {
                    const keys = if (value == .object) object_order.indices(allocator, value.object.keys()) catch return error.WriteFailed else null;
                    errdefer if (keys) |indices| allocator.free(indices);
                    const frame: Frame = .{ .value = value, .keys = keys };
                    if (frame.identity()) |id| {
                        const active = ancestors.getOrPut(allocator, id) catch return error.WriteFailed;
                        if (active.found_existing) return error.WriteFailed;
                    }
                    try writer.writeByte(if (value == .array) '[' else '{');
                    stack.append(allocator, frame) catch return error.WriteFailed;
                },
                else => {
                    try scalar(allocator, writer, value, options);
                    continue;
                },
            }
        }
        if (stack.items.len == 0) break;
        const frame = &stack.items[stack.items.len - 1];
        next = try item(writer, frame, options);
        if (next != null) continue;
        if (frame.identity()) |id| _ = ancestors.remove(id);
        try writer.writeByte(if (frame.value == .array) ']' else '}');
        if (frame.keys) |keys| allocator.free(keys);
        _ = stack.pop();
    }
    output.endWriteRaw();
}

fn item(writer: *Writer, frame: *Frame, options: std.json.Stringify.Options) Writer.Error!?Value {
    const index = frame.index;
    frame.index += 1;
    return switch (frame.value) {
        .array => |array| blk: {
            if (index == array.items.len) return null;
            if (index != 0) try writer.writeByte(',');
            break :blk array.items[index];
        },
        .object => |object| blk: {
            if (index == object.count()) return null;
            if (index != 0) try writer.writeByte(',');
            const position = if (frame.keys) |keys| keys[index] else index;
            const key = object.keys()[position];
            if (!std.unicode.utf8ValidateSlice(key)) return error.WriteFailed;
            try std.json.Stringify.encodeJsonString(key, options, writer);
            try writer.writeByte(':');
            break :blk object.values()[position];
        },
        else => unreachable,
    };
}

fn scalar(allocator: Allocator, writer: *Writer, value: Value, options: std.json.Stringify.Options) Writer.Error!void {
    switch (value) {
        .null => try writer.writeAll("null"),
        .bool => |selected| try writer.writeAll(if (selected) "true" else "false"),
        .string => |s| {
            if (!std.unicode.utf8ValidateSlice(s)) return error.WriteFailed;
            try std.json.Stringify.encodeJsonString(s, options, writer);
        },
        .integer => |n| try number(writer, @floatFromInt(n)),
        .float => |n| try number(writer, n),
        .number_string => |s| {
            var scan = std.json.Scanner.initCompleteInput(allocator, s);
            defer scan.deinit();
            const token = scan.next() catch return error.WriteFailed;
            if (token != .number or token.number.len != s.len) return error.WriteFailed;
            try number(writer, std.fmt.parseFloat(f64, s) catch return error.WriteFailed);
        },
        .object, .array => unreachable,
    }
}

fn number(writer: *Writer, value: f64) Writer.Error!void {
    if (!std.math.isFinite(value)) return writer.writeAll("null");
    canonical.writeNumber(writer, value) catch return error.WriteFailed;
}
