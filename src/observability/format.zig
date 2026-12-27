//! Effect Logger.formatStructured and Cause.pretty over detached native JSON.
const std = @import("std");
const canonical = @import("../canonical.zig");
const object_order = @import("../bounded_json/object_order.zig");
const record = @import("record.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Writer = std.Io.Writer;
pub const Error = Allocator.Error || Writer.Error || error{InvalidRecord};

pub fn structured(allocator: Allocator, writer: *Writer, raw: Json, limit: usize) Error!void {
    if (raw != .object or raw.object.count() > record.maximum_snapshot_members) return error.InvalidRecord;
    var draft = try raw.object.clone(allocator);
    defer draft.deinit(allocator);
    const rendered = if (draft.getPtr("cause")) |cause| blk: {
        const text_bytes = try causeText(allocator, cause.*, limit);
        cause.* = record.str(text_bytes);
        break :blk text_bytes;
    } else null;
    defer if (rendered) |text_bytes| allocator.free(text_bytes);
    try writeJson(allocator, writer, .{ .object = draft });
}

pub fn causeText(allocator: Allocator, cause: Json, limit: usize) Error![]const u8 {
    const reasons = field(cause, "reasons") orelse return error.InvalidRecord;
    if (reasons != .array or reasons.array.items.len == 0 or reasons.array.items.len > record.maximum_snapshot_members) return error.InvalidRecord;
    const buffer = try allocator.alloc(u8, limit);
    errdefer allocator.free(buffer);
    var writer: Writer = .fixed(buffer);
    var rendered = false;
    for (reasons.array.items) |reason| {
        const tag = text(field(reason, "_tag")) orelse return error.InvalidRecord;
        const name = if (equal(tag, "Fail")) "error" else if (equal(tag, "Die")) "defect" else if (equal(tag, "Interrupt")) continue else return error.InvalidRecord;
        if (rendered) try writer.writeByte('\n');
        try writeError(allocator, &writer, field(reason, name) orelse return error.InvalidRecord, 0);
        rendered = true;
    }
    if (!rendered) {
        try writer.writeAll("InterruptError: All fibers interrupted without error {\n  [cause]: InterruptCause: The fiber was interrupted by:");
        for (reasons.array.items) |reason| {
            const fiber = field(reason, "fiberId") orelse return error.InvalidRecord;
            switch (fiber) {
                .null => try writer.writeAll("\n      at fiber (unknown)"),
                .integer => |value| try writer.print("\n      at fiber (#{d})", .{value}),
                else => return error.InvalidRecord,
            }
        }
        try writer.writeAll("\n}");
    }
    return allocator.realloc(buffer, writer.buffered().len);
}

pub const ErrorHeader = struct { name: []const u8, message: []const u8 };

/// The name and message of the first error `causeText` renders for a cause that
/// is not empty. The result borrows the cause and `arena`.
pub fn errorHeader(arena: Allocator, cause: []const record.CauseReason) Error!ErrorHeader {
    const value = for (cause) |reason| switch (reason) {
        .fail, .die => |detail| break detail,
        .interrupt => {},
    } else return .{ .name = "InterruptError", .message = "All fibers interrupted without error" };
    const name = text(field(value, "name")) orelse "Error";
    if (text(field(value, "message"))) |message| return .{ .name = name, .message = message };
    var output: Writer.Allocating = .init(arena);
    errdefer output.deinit();
    if (!truthy(value)) try output.writer.writeAll("Unknown error: ");
    if (value == .string) try output.writer.writeAll(value.string) else try writeJson(arena, &output.writer, value);
    return .{ .name = name, .message = try output.toOwnedSlice() };
}

fn writeError(allocator: Allocator, writer: *Writer, value: Json, depth: usize) Error!void {
    if (depth > record.maximum_snapshot_depth) return error.InvalidRecord;
    const name = text(field(value, "name")) orelse "Error";
    if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidRecord;
    const prefix = depth * 2;
    if (depth != 0) {
        try writer.splatByteAll(' ', prefix);
        try writer.writeAll("[cause]: ");
    }
    if (value == .object or value == .array) {
        const message = text(field(value, "message"));
        try writer.writeAll(name);
        try writer.writeAll(": ");
        if (message) |human_text| {
            try lines(writer, human_text, prefix, false);
        } else {
            try writeJson(allocator, writer, value);
        }
        if (text(field(value, "stack"))) |stack| {
            const tail = stackTail(name, message, stack);
            try lines(writer, tail, prefix, true);
        }
    } else {
        try writer.writeAll("Error: ");
        if (!truthy(value)) try writer.writeAll("Unknown error: ");
        if (value == .string) try lines(writer, value.string, prefix, false) else try writeJson(allocator, writer, value);
    }
    if (field(value, "cause")) |nested| {
        try writer.writeAll(" {\n");
        try writeError(allocator, writer, nested, depth + 1);
        try writer.writeByte('\n');
        try writer.splatByteAll(' ', prefix);
        try writer.writeByte('}');
    }
}

fn stackTail(name: []const u8, message: ?[]const u8, stack: []const u8) []const u8 {
    const human_text = message orelse return stack;
    if (!std.mem.startsWith(u8, stack, name)) return stack;
    const after_name = stack[name.len..];
    if (!std.mem.startsWith(u8, after_name, ": ")) return stack;
    const after_separator = after_name[2..];
    if (!std.mem.startsWith(u8, after_separator, human_text)) return stack;
    return after_separator[human_text.len..];
}

fn lines(writer: *Writer, string: []const u8, prefix: usize, stack: bool) Error!void {
    if (!std.unicode.utf8ValidateSlice(string)) return error.InvalidRecord;
    var parts = std.mem.splitScalar(u8, string, '\n');
    // Effect replaces the stack's opening line with its sanitized error header.
    const first = parts.first();
    if (!stack) try writer.writeAll(first);
    while (parts.next()) |line| {
        if (stack and (std.mem.find(u8, line, "Generator.next") != null or
            std.mem.find(u8, line, "~effect/Effect") != null or std.mem.find(u8, line, "~effect/Utils") != null)) break;
        try writer.writeByte('\n');
        try writer.splatByteAll(' ', prefix);
        try writer.writeAll(line);
    }
}

fn truthy(value: Json) bool {
    return switch (value) {
        .null => false,
        .bool => value.bool,
        .integer => value.integer != 0,
        .float => value.float != 0 and !std.math.isNan(value.float),
        .number_string => if (std.fmt.parseFloat(f64, value.number_string)) |number| number != 0 and !std.math.isNan(number) else |_| false,
        .string => value.string.len != 0,
        else => true,
    };
}

/// JavaScript JSON.stringify enumerates array-index properties before insertion order.
pub fn writeJson(allocator: Allocator, writer: *Writer, value: Json) Error!void {
    var remaining: usize = record.maximum_snapshot_members + 1;
    try writeValue(allocator, writer, value, 0, &remaining);
}

fn writeValue(allocator: Allocator, writer: *Writer, value: Json, depth: usize, remaining: *usize) Error!void {
    if (depth > record.maximum_snapshot_depth or remaining.* == 0) return error.InvalidRecord;
    remaining.* -= 1;
    switch (value) {
        .object => |object| {
            if (object.count() > remaining.*) return error.InvalidRecord;
            const keys = object.keys();
            const order = try object_order.indices(allocator, keys);
            defer if (order) |indices| allocator.free(indices);
            try writer.writeByte('{');
            for (0..keys.len) |position| {
                if (position != 0) try writer.writeByte(',');
                const index = if (order) |indices| indices[position] else position;
                try writeString(writer, keys[index]);
                try writer.writeByte(':');
                try writeValue(allocator, writer, object.values()[index], depth + 1, remaining);
            }
            try writer.writeByte('}');
        },
        .array => |array| {
            if (array.items.len > remaining.*) return error.InvalidRecord;
            try writer.writeByte('[');
            for (array.items, 0..) |item, index| {
                if (index != 0) try writer.writeByte(',');
                try writeValue(allocator, writer, item, depth + 1, remaining);
            }
            try writer.writeByte(']');
        },
        .string => |string| try writeString(writer, string),
        else => canonical.write(allocator, writer, value) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => |specific| return specific,
            else => return error.InvalidRecord,
        },
    }
}

fn writeString(writer: *Writer, value: []const u8) Error!void {
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidRecord;
    try std.json.Stringify.encodeJsonString(value, .{}, writer);
}

pub fn field(value: Json, key: []const u8) ?Json {
    return if (value == .object) value.object.get(key) else null;
}

pub fn text(value: ?Json) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
