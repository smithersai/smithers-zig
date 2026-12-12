const std = @import("std");

pub const Segment = union(enum) {
    key: []const u8,
    index: usize,
    key_position: usize,
};

pub fn write(writer: *std.Io.Writer, segment: Segment) std.Io.Writer.Error!void {
    switch (segment) {
        .index => |i| try writer.print("[{d}]", .{i}),
        .key_position => |i| try writer.print("[key:{d}]", .{i}),
        .key => |key| {
            if (isIdentifier(key)) {
                try writer.writeByte('.');
                try writer.writeAll(key);
                return;
            }
            try writer.writeByte('[');
            if (std.unicode.utf8ValidateSlice(key)) {
                try std.json.Stringify.encodeJsonString(key, .{}, writer);
            } else {
                // Native malformed UTF-8 has no exact JSON string representation.
                try writer.writeAll("\"\\uFFFD\"");
            }
            try writer.writeByte(']');
        },
    }
}

pub fn writeBoundedDot(writer: *std.Io.Writer, segment: Segment, first: *bool) std.Io.Writer.Error!void {
    try writer.writeByte(if (first.*) '"' else '.');
    first.* = false;
    switch (segment) {
        .index, .key_position => |index| try writer.print("{d}", .{index}),
        .key => |key| {
            const limited = key[0..@min(key.len, 64 * 4)];
            var units: usize = 0;
            var rest = limited;
            while (rest.len != 0 and units < 64) {
                const bytes = std.unicode.utf8ByteSequenceLength(rest[0]) catch 0;
                if (bytes == 0 or bytes > rest.len or !std.unicode.utf8ValidateSlice(rest[0..bytes])) {
                    try writer.writeAll("�");
                    rest = rest[1..];
                    units += 1;
                    continue;
                }
                const width: usize = if (bytes == 4) 2 else 1;
                if (width > 64 - units) break;
                try writer.writeAll(rest[0..bytes]);
                rest = rest[bytes..];
                units += width;
            }
        },
    }
}

pub fn writeRedacted(writer: *std.Io.Writer, segment: Segment, depth: usize) std.Io.Writer.Error!void {
    switch (segment) {
        .index => |index| try writer.print("[{d}]", .{index}),
        .key_position => |index| try writer.print("[key:{d}]", .{index}),
        .key => |key| {
            if (isBoundedIdentifier(key)) {
                if (depth != 0) try writer.writeByte('.');
                try writer.writeAll(key);
                return;
            }
            if (unsignedIndex(key)) |index| {
                try writer.print("[{d}]", .{index});
                return;
            }
            try writer.print("[key:{d}]", .{depth});
        },
    }
}

pub fn isBoundedIdentifier(field: []const u8) bool {
    if (field.len == 0 or field.len > 64) return false;
    if (!std.ascii.isAlphabetic(field[0]) and field[0] != '_' and field[0] != '$') return false;
    for (field[1..]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '$' and byte != '-') return false;
    }
    return true;
}

fn unsignedIndex(field: []const u8) ?u64 {
    if (field.len == 0) return null;
    for (field) |byte| if (!std.ascii.isDigit(byte)) return null;
    return std.fmt.parseInt(u53, field, 10) catch null;
}

fn isIdentifier(name: []const u8) bool {
    if (name.len == 0 or std.ascii.isDigit(name[0])) return false;
    for (name) |c| if (c != '_' and c != '$' and !std.ascii.isAlphanumeric(c)) return false;
    return true;
}
