const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const argv = try init.minimal.args.toSlice(init.arena.allocator());
    if (argv.len != 2 or !std.mem.eql(u8, argv[1], "--version")) return error.UnexpectedArguments;
    if (init.environ_map.get("SMITHERS_CLOUD_TOKEN") != null or init.environ_map.get("OPENAI_API_KEY") != null or
        !std.mem.eql(u8, init.environ_map.get("HOME") orelse "", "/work")) return error.UnexpectedEnvironment;
    if (std.Io.Dir.cwd().openFile(init.io, "host-marker", .{})) |file| {
        file.close(init.io);
        return error.UnexpectedWorkingDirectory;
    } else |err| if (err != error.FileNotFound) return err;

    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    try output.interface.writeAll("\x1b[32mfixture v6.5.4\x1b[0m\n");
    var diagnostic = std.Io.File.stderr().writerStreaming(init.io, &.{});
    try diagnostic.interface.writeAll("synthetic version diagnostic\n");
}
