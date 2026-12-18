//! Keep each human-readable CLI record on its own line.
const std = @import("std");

pub fn oneLine(output: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    for (text) |byte| switch (byte) {
        0...31, 127 => try output.print("\\x{x:0>2}", .{byte}),
        else => try output.writeByte(byte),
    };
}
