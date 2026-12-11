const std = @import("std");
const smithers = @import("smithers");
const options = @import("sandbox_options");
const runner = smithers.codemode;
const linux = smithers.linux_sandbox;

const echo =
    \\const std = @import("std");
    \\const sdk = @import("smithers");
    \\pub fn main(init: std.process.Init) !void {
    \\    var buffer: [1024]u8 = undefined;
    \\    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: sdk.Client = .{ .input = &input.interface, .output = &output.interface };
    \\    const value = try client.call(init.arena.allocator(), "echo", 17);
    \\    try client.done(value);
    \\}
;

const checks =
    \\const std = @import("std");
    \\const sdk = @import("smithers");
    \\const os = std.os.linux;
    \\pub fn main(init: std.process.Init) !void {
    \\    var input: std.Io.Reader = .fixed("");
    \\    var output = std.Io.File.stdout().writerStreaming(init.io, &.{});
    \\    const client: sdk.Client = .{ .input = &input, .output = &output.interface };
    \\    const file = os.openat(os.AT.FDCWD, "/etc/hostname", .{}, 0);
    \\    const network = os.socket(os.AF.INET, os.SOCK.STREAM, 0);
    \\    try client.done(os.errno(file) == .NOSYS and os.errno(network) == .NOSYS);
    \\}
;

const forever =
    \\pub fn main() void {
    \\    while (true) asm volatile ("");
    \\}
;

const Harness = struct {
    allow: bool,
    calls: u32 = 0,
    complete: u32 = 0,
    failure: ?linux.Failure = null,

    fn observe(context: ?*anyopaque, _: [64]u8, phase: linux.Phase) void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        if (phase == .complete) self.complete += 1;
    }

    fn observeFailure(context: ?*anyopaque, _: [64]u8, event: linux.Failure) void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.failure = event;
    }

    fn call(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: runner.Request) runner.ScriptFailure!std.json.Value {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        if (!self.allow or !std.mem.eql(u8, request.name, "echo") or request.ordinal != 0) return error.ToolDenied;
        return request.payload;
    }

    fn sandbox(self: *Harness, scratch: []const u8) linux.Sandbox {
        return .{
            .zig_root = options.zig_root,
            .bubblewrap = options.bubblewrap,
            .scratch = scratch,
            .digester = .standard,
            .observer = .{ .context = self, .event_fn = observe, .failure_fn = observeFailure },
        };
    }

    fn handler(self: *Harness) runner.Handler {
        return .{ .context = self, .call_fn = call };
    }
};

test "native code mode settles tools and enforces filesystem and socket restrictions" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    var harness: Harness = .{ .allow = true };
    const sandbox = harness.sandbox(path[0..len]);
    const service = sandbox.runnerService();
    var first = try service.run(allocator, io, try runner.Script.make(.standard, echo), harness.handler());
    defer first.deinit();
    var second = try service.run(allocator, io, try runner.Script.make(.standard, checks), harness.handler());
    defer second.deinit();
    try std.testing.expectEqual(@as(i64, 17), first.value.done.integer);
    try std.testing.expect(second.value.done.bool);
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
    try std.testing.expectEqual(@as(u32, 2), harness.complete);
}

test "native code mode refuses compiler failures, unauthorized calls and exhausted execution" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    var harness: Harness = .{ .allow = false };
    const sandbox = harness.sandbox(path[0..len]);
    const service = sandbox.runnerService();
    for ([_][]const u8{ "pub fn main(", echo, forever }, [_]runner.ScriptFailure{ error.Compile, error.ToolDenied, error.ResourceLimit }, [_]linux.Phase{ .compile, .execute, .execute }) |source, err, phase| {
        try std.testing.expectError(err, service.run(allocator, io, try runner.Script.make(.standard, source), harness.handler()));
        const incident = harness.failure orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(phase, incident.phase);
        try std.testing.expectEqual(err, incident.reason);
        try std.testing.expect(incident.elapsed_ms >= 0);
    }
    try std.testing.expectEqual(@as(u32, 1), harness.calls);
    try std.testing.expectEqual(@as(u32, 0), harness.complete);
}
