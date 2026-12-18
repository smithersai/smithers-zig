//! Keep each human-readable CLI record on its own line.
const std = @import("std");

pub fn oneLine(output: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    const view = std.unicode.Wtf8View.init(text) catch {
        for (text) |byte| try writeByte(output, byte);
        return;
    };
    var cursor = view.iterator();
    while (cursor.nextCodepointSlice()) |part| {
        if (part.len == 1) {
            try writeByte(output, part[0]);
        } else if (part.len == 3 and part[0] == 0xed and part[1] >= 0xa0) {
            // The console receives UTF-8. Node replaces lone UTF-16 units.
            try output.writeAll("\xef\xbf\xbd");
        } else {
            try output.writeAll(part);
        }
    }
}

fn writeByte(output: *std.Io.Writer, byte: u8) std.Io.Writer.Error!void {
    switch (byte) {
        0...31, 127 => try output.print("\\x{x:0>2}", .{byte}),
        else => try output.writeByte(byte),
    }
}
