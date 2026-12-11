const std = @import("std");
const smithers = @import("smithers");

pub fn main(init: std.process.Init) !void {
    var input_buffer: [4096]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(init.io, &input_buffer);
    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    const client: smithers.Client = .{ .input = &input.interface, .output = &output.interface };
    const result = try client.call(init.arena.allocator(), "echo", .{ .message = "Zig Code Mode" });
    try client.done(result);
}
