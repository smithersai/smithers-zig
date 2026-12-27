//! Readable text for fuzz inputs, laid out like the pinned Effect formatter.
const std = @import("std");
const canonical = @import("../canonical.zig");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Json = std.json.Value;

const Error = Writer.Error || error{DepthLimit};
const max_depth = 256;

/// Renders one generated value. `space` is the indentation unit, or zero for
/// the single-line form. The callback allocates its result from the supplied
/// allocator.
pub fn Format(comptime Value: type) type {
    return struct {
        context: ?*anyopaque = null,
        write: *const fn (context: ?*anyopaque, allocator: Allocator, io: std.Io, value: Value, space: u8) anyerror![]const u8,
    };
}

/// A ready-made Format for JSON values and plain Zig data. Structs print as
/// objects, enums as strings, and tagged unions as an object with one member.
pub fn native(comptime Value: type) Format(Value) {
    return .{ .write = struct {
        fn write(_: ?*anyopaque, allocator: Allocator, _: std.Io, value: Value, space: u8) anyerror![]const u8 {
            return formatAlloc(allocator, value, space);
        }
    }.write };
}

pub fn formatAlloc(allocator: Allocator, value: anytype, space: u8) (Allocator.Error || error{DepthLimit})![]u8 {
    return printAlloc(allocator, value, .{ .space = space });
}

/// The same value as one line of JSON that std.json parses back. Numbers use
/// the JavaScript spelling, and non-finite ones are strings, so the text
/// matches what the pinned schema codec stores.
pub fn jsonAlloc(allocator: Allocator, value: anytype) (Allocator.Error || error{DepthLimit})![]u8 {
    return printAlloc(allocator, value, .{ .strict = true });
}

const Style = struct { space: u8 = 0, strict: bool = false };

fn printAlloc(allocator: Allocator, value: anytype, style: Style) (Allocator.Error || error{DepthLimit})![]u8 {
    var text: Writer.Allocating = .init(allocator);
    defer text.deinit();
    const printer: Printer = .{ .writer = &text.writer, .style = style };
    printer.any(value, 0, 0) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        error.DepthLimit => return error.DepthLimit,
    };
    return text.toOwnedSlice();
}

pub fn writeString(writer: *Writer, text: []const u8) Writer.Error!void {
    return std.json.Stringify.encodeJsonString(text, .{}, writer);
}

const Printer = struct {
    writer: *Writer,
    style: Style,

    /// `indent` counts printed indentation, which nested single-member
    /// collections do not add to. `depth` bounds native recursion.
    fn any(printer: Printer, value: anytype, indent: usize, depth: usize) Error!void {
        if (depth == max_depth) return error.DepthLimit;
        const T = @TypeOf(value);
        if (T == Json) return printer.json(value, indent, depth);
        const writer = printer.writer;
        switch (@typeInfo(T)) {
            .void => return writer.writeAll(if (printer.style.strict) "null" else "undefined"),
            .null => return writer.writeAll("null"),
            .bool => return writer.writeAll(if (value) "true" else "false"),
            .int, .comptime_int => return writer.print("{d}", .{value}),
            .float, .comptime_float => return printer.number(@floatCast(value)),
            .optional => return if (value) |present| printer.any(present, indent, depth) else writer.writeAll("null"),
            .@"enum", .enum_literal => return writeString(writer, @tagName(value)),
            .array => |array| return printer.sequence(array.child, &value, indent, depth),
            .pointer => |pointer| switch (pointer.size) {
                .slice => return printer.sequence(pointer.child, value, indent, depth),
                .one => switch (@typeInfo(pointer.child)) {
                    .array => |array| return printer.sequence(array.child, value, indent, depth),
                    else => return printer.any(value.*, indent, depth + 1),
                },
                else => {},
            },
            .@"struct" => |info| {
                const names = @typeInfo(T).@"struct".field_names;
                const list: List = .init(printer, names.len, indent, if (info.is_tuple) "[]" else "{}");
                try list.open();
                inline for (names, 0..) |name, index| {
                    try list.next(index);
                    if (!info.is_tuple) try list.key(name);
                    try printer.any(@field(value, name), list.indent, depth + 1);
                }
                return list.close();
            },
            .@"union" => |info| if (info.tag_type != null) switch (value) {
                inline else => |payload, tag| {
                    const list: List = .init(printer, 1, indent, "{}");
                    try list.open();
                    try list.key(@tagName(tag));
                    // std.json reads an absent payload from an empty object.
                    if (@TypeOf(payload) == void) try writer.writeAll("{}") else try printer.any(payload, list.indent, depth + 1);
                    return list.close();
                },
            },
            else => {},
        }
        @compileError("no native fuzz format for " ++ @typeName(T) ++ "; supply a Format callback");
    }

    fn sequence(printer: Printer, comptime Child: type, items: []const Child, indent: usize, depth: usize) Error!void {
        if (Child == u8 and std.unicode.utf8ValidateSlice(items)) return writeString(printer.writer, items);
        const list: List = .init(printer, items.len, indent, "[]");
        try list.open();
        for (items, 0..) |item, index| {
            try list.next(index);
            try printer.any(item, list.indent, depth + 1);
        }
        return list.close();
    }

    fn json(printer: Printer, value: Json, indent: usize, depth: usize) Error!void {
        if (depth == max_depth) return error.DepthLimit;
        switch (value) {
            .null => return printer.writer.writeAll("null"),
            .bool => |flag| return printer.writer.writeAll(if (flag) "true" else "false"),
            .integer => |number_| return if (printer.style.strict) printer.writer.print("{d}", .{number_}) else printer.number(@floatFromInt(number_)),
            .float => |number_| return printer.number(number_),
            .number_string => |text| {
                if (printer.style.strict) return printer.writer.writeAll(text);
                return printer.number(std.fmt.parseFloat(f64, text) catch return printer.writer.writeAll(text));
            },
            .string => |text| return writeString(printer.writer, text),
            .array => |array| return printer.sequence(Json, array.items, indent, depth),
            .object => |object| {
                const list: List = .init(printer, object.count(), indent, "{}");
                try list.open();
                var order: PropertyOrder = .{ .names = object.keys() };
                var index: usize = 0;
                while (order.next()) |member| : (index += 1) {
                    try list.next(index);
                    try list.key(object.keys()[member]);
                    try printer.json(object.values()[member], list.indent, depth + 1);
                }
                return list.close();
            },
        }
    }

    fn number(printer: Printer, value: f64) Error!void {
        if (std.math.isFinite(value)) return canonical.writeNumber(printer.writer, value) catch error.WriteFailed;
        const name = if (std.math.isNan(value)) "NaN" else if (value > 0) "Infinity" else "-Infinity";
        return if (printer.style.strict) writeString(printer.writer, name) else printer.writer.writeAll(name);
    }
};

/// Collections with at most one member stay on one line even when indented.
const List = struct {
    printer: Printer,
    brackets: *const [2]u8,
    broken: bool,
    indent: usize,

    fn init(printer: Printer, len: usize, indent: usize, brackets: *const [2]u8) List {
        const broken = printer.style.space != 0 and len > 1;
        return .{ .printer = printer, .brackets = brackets, .broken = broken, .indent = if (broken) indent + 1 else indent };
    }

    fn open(list: List) Writer.Error!void {
        return list.printer.writer.writeByte(list.brackets[0]);
    }

    fn next(list: List, index: usize) Writer.Error!void {
        if (index != 0) try list.printer.writer.writeByte(',');
        if (list.broken) try list.line(list.indent);
    }

    fn key(list: List, name: []const u8) Writer.Error!void {
        try writeString(list.printer.writer, name);
        return list.printer.writer.writeAll(if (list.broken) ": " else ":");
    }

    fn close(list: List) Writer.Error!void {
        if (list.broken) try list.line(list.indent - 1);
        return list.printer.writer.writeByte(list.brackets[1]);
    }

    fn line(list: List, indent: usize) Writer.Error!void {
        try list.printer.writer.writeByte('\n');
        return list.printer.writer.splatByteAll(' ', indent * list.printer.style.space);
    }
};

/// JavaScript lists array-index names in ascending order before the others,
/// which keep insertion order. Both sources and object members print this way.
pub const PropertyOrder = struct {
    names: []const []const u8,
    last: ?u32 = null,
    position: usize = 0,
    named: bool = false,

    pub fn next(order: *PropertyOrder) ?usize {
        if (!order.named) {
            var found: ?usize = null;
            var smallest: u32 = undefined;
            for (order.names, 0..) |name, index| {
                const number = arrayIndex(name) orelse continue;
                if (order.last) |last| if (number <= last) continue;
                if (found != null and number >= smallest) continue;
                found = index;
                smallest = number;
            }
            if (found != null) {
                order.last = smallest;
                return found;
            }
            order.named = true;
        }
        while (order.position < order.names.len) {
            defer order.position += 1;
            if (arrayIndex(order.names[order.position]) == null) return order.position;
        }
        return null;
    }

    fn arrayIndex(name: []const u8) ?u32 {
        if (name.len == 0 or name.len > 10 or (name[0] == '0' and name.len > 1)) return null;
        for (name) |byte| if (!std.ascii.isDigit(byte)) return null;
        const number = std.fmt.parseInt(u32, name, 10) catch return null;
        return if (number == std.math.maxInt(u32)) null else number;
    }
};
