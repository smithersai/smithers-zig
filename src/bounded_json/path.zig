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

fn isIdentifier(name: []const u8) bool {
    if (name.len == 0 or std.ascii.isDigit(name[0])) return false;
    for (name) |c| if (c != '_' and c != '$' and !std.ascii.isAlphanumeric(c)) return false;
    return true;
}
