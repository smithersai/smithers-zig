const std = @import("std");
const smithers = @import("smithers");

const help =
    \\Usage: smithers-zig canonical | key | codemode <source.zig>
    \\canonical and key accept JSON on stdin.
    \\codemode requires SMITHERS_ZIG_ROOT, SMITHERS_BUBBLEWRAP and SMITHERS_CODEMODE_SCRATCH.
    \\
;

pub fn main(init: std.process.Init) !void {
    var buffer: [4096]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const code = execute(init, &output.interface, args[1..]) catch |err| {
        var diagnostics = std.Io.File.stderr().writerStreaming(init.io, &.{});
        try diagnostics.interface.print("smithers-zig: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    try output.interface.flush();
    if (code != 0) std.process.exit(code);
}

fn execute(init: std.process.Init, output: *std.Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 0 or std.mem.eql(u8, args[0], "--help")) {
        try output.writeAll(help);
        return 0;
    }
    if (args.len == 1 and (std.mem.eql(u8, args[0], "canonical") or std.mem.eql(u8, args[0], "key"))) {
        try jsonCommand(init, output, std.mem.eql(u8, args[0], "key"));
        return 0;
    }
    if (args.len == 2 and std.mem.eql(u8, args[0], "codemode")) {
        try codeMode(init, output, args[1]);
        return 0;
    }
    try output.writeAll(help);
    return 2;
}

fn jsonCommand(init: std.process.Init, output: *std.Io.Writer, derive: bool) !void {
    const allocator = init.arena.allocator();
    var buffer: [4096]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    const bytes = try input.interface.allocRemaining(allocator, .limited(8 * 1024 * 1024));
    const value = try std.json.parseFromSliceLeaky(std.json.Value, allocator, bytes, .{});
    if (derive) {
        const key = try smithers.keys.deriveKey(allocator, .standard, value);
        try output.writeAll(&key.text());
    } else {
        const canonical = try smithers.canonical.serialize(allocator, value);
        try output.writeAll(canonical);
    }
    try output.writeByte('\n');
}

fn codeMode(init: std.process.Init, output: *std.Io.Writer, source: []const u8) !void {
    const Services = struct {
        fn observe(_: ?*anyopaque, digest: [64]u8, phase: smithers.linux_sandbox.Phase) void {
            std.log.info("code mode script={s} phase={t}", .{ &digest, phase });
        }

        fn failure(_: ?*anyopaque, digest: [64]u8, event: smithers.linux_sandbox.Failure) void {
            std.log.warn("code mode script={s} phase={t} reason={s} elapsed_ms={d}", .{
                &digest, event.phase, @errorName(event.reason), event.elapsed_ms,
            });
        }

        fn call(
            _: ?*anyopaque,
            _: std.mem.Allocator,
            _: std.Io,
            request: smithers.codemode.Request,
        ) smithers.codemode.ScriptFailure!std.json.Value {
            if (std.mem.eql(u8, request.name, "echo")) return request.payload;
            return error.ToolDenied;
        }
    };
    const env = init.environ_map;
    const sandbox: smithers.linux_sandbox.Sandbox = .{
        .zig_root = env.get("SMITHERS_ZIG_ROOT") orelse return error.RunnerUnavailable,
        .bubblewrap = env.get("SMITHERS_BUBBLEWRAP") orelse return error.RunnerUnavailable,
        .scratch = env.get("SMITHERS_CODEMODE_SCRATCH") orelse return error.RunnerUnavailable,
        .digester = .standard,
        .observer = .{ .context = null, .event_fn = Services.observe, .failure_fn = Services.failure },
    };
    const allocator = init.arena.allocator();
    const data = try std.Io.Dir.cwd().readFileAlloc(init.io, source, allocator, .limited(1024 * 1024));
    const script = try smithers.codemode.Script.make(sandbox.digester, data);
    const handler: smithers.codemode.Handler = .{ .context = null, .call_fn = Services.call };
    var result = try sandbox.runnerService().run(init.gpa, init.io, script, handler);
    defer result.deinit();
    switch (result.value) {
        .done => |value| try std.json.Stringify.value(.{ ._tag = "Done", .value = value }, .{}, output),
        .to => |next| try std.json.Stringify.value(
            .{ ._tag = "To", .script = .{ .text = next.text, .digest = &next.digest } },
            .{},
            output,
        ),
        .park => |reason| try std.json.Stringify.value(.{ ._tag = "Park", .reason = reason }, .{}, output),
    }
    try output.writeByte('\n');
}
