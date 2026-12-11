const std = @import("std");
const table = @import("process_table.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

const Synthetic = struct {
    argv: []const []const u8,
    environment: []const table.Environment,
    timeout_ms: ?u64 = null,
    stdout: []const u8 = "",
    term: std.process.Child.Term = .{ .exited = 0 },
    failure: ?anyerror = null,
    count: usize = 0,

    fn transport(self: *Synthetic) table.Transport {
        return .{ .context = self, .run = run };
    }

    fn run(context: ?*anyopaque, owner: std.mem.Allocator, _: std.Io, request: table.Request) anyerror!std.process.RunResult {
        const self: *Synthetic = @ptrCast(@alignCast(context.?));
        self.count += 1;
        try testing.expectEqual(self.argv.len, request.argv.len);
        for (self.argv, request.argv) |expected, actual| try testing.expectEqualStrings(expected, actual);
        try testing.expectEqual(self.environment.len, request.environment.len);
        for (self.environment, request.environment) |expected, actual| {
            try testing.expectEqualStrings(expected.name, actual.name);
            try testing.expectEqualStrings(expected.value, actual.value);
        }
        try testing.expectEqual(self.timeout_ms, request.timeout_ms);
        try testing.expectEqual(@as(usize, 64 * 1024 * 1024), request.max_buffer_bytes);
        if (self.failure) |failure| return failure;
        const stdout = try owner.dupe(u8, self.stdout);
        errdefer owner.free(stdout);
        return .{ .term = self.term, .stdout = stdout, .stderr = try owner.dupe(u8, "synthetic diagnostics") };
    }
};

const posix_env: []const table.Environment = &.{
    .{ .name = "LC_ALL", .value = "C" },
    .{ .name = "PATH", .value = "/usr/bin:/bin" },
};

test "ProcessTable POSIX explicit no-header columns and byte-preserving output" {
    var synthetic: Synthetic = .{
        .argv = &.{ "ps", "-A", "-ww", "-o", "pid=,ppid=,pgid=,stat=,comm=" },
        .environment = posix_env,
        .timeout_ms = 2000,
        .stdout = " 1 0 1 Ss /sbin/init\n",
    };
    const actual = try table.query(allocator, io, .{
        .columns = &.{ .pid, .ppid, .pgid, .stat, .comm },
        .timeout_ms = 2000,
    }, synthetic.transport());
    defer allocator.free(actual);
    try testing.expectEqualStrings(synthetic.stdout, actual);
    try testing.expectEqual(@as(usize, 1), synthetic.count);
}

test "ProcessTable POSIX distinguishes a missing pid from failed probes" {
    var synthetic: Synthetic = .{
        .argv = &.{ "ps", "-p", "73", "-ww", "-o", "pid=,args=" },
        .environment = posix_env,
        .stdout = "\r\n\xc2\xa0",
        .term = .{ .exited = 1 },
    };
    const query: table.Query = .{ .columns = &.{ .pid, .args }, .pid = 73 };
    const missing = try table.query(allocator, io, query, synthetic.transport());
    defer allocator.free(missing);
    try testing.expectEqualStrings(synthetic.stdout, missing);
    synthetic.term = .{ .exited = 0 };
    try testing.expectError(error.ProcessProbeFailed, table.query(allocator, io, query, synthetic.transport()));
    synthetic.term = .{ .exited = 2 };
    synthetic.stdout = " 73 synthetic child\n";
    try testing.expectError(error.ProcessProbeFailed, table.query(allocator, io, query, synthetic.transport()));
    synthetic.term = .{ .unknown = 42 };
    try testing.expectError(error.ProcessProbeFailed, table.query(allocator, io, query, synthetic.transport()));
    synthetic.failure = error.TestTransportDenied;
    try testing.expectError(error.TestTransportDenied, table.query(allocator, io, query, synthetic.transport()));
    try testing.expectEqual(@as(usize, 5), synthetic.count);
}

test "ProcessTable Windows uses a qualified injected path and projects matching CIM fields" {
    var synthetic: Synthetic = .{
        .argv = &.{
            "d:\\Windows Root\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference = 'Stop'; foreach ($p in (Get-CimInstance Win32_Process -Filter 'ProcessId = 73')) { [Console]::Out.WriteLine((@([string]$p.ProcessId, [string][math]::Ceiling([double]$p.WorkingSetSize / 1024)) -join ' ')) }",
        },
        .environment = &.{
            .{ .name = "SystemRoot", .value = "d:\\Windows Root" },
            .{ .name = "PATH", .value = "d:\\Windows Root\\System32" },
        },
    };
    const query: table.Query = .{
        .columns = &.{ .pid, .rss },
        .pid = 73,
        .platform = .windows,
        .system_root = "d:\\Windows Root",
    };
    const missing = try table.query(allocator, io, query, synthetic.transport());
    defer allocator.free(missing);
    try testing.expectEqualStrings("", missing);
    try testing.expectEqual(@as(usize, 1), synthetic.count);

    const invalid_roots = [_][]const u8{ "", ".", "Windows", "C:Windows", "/Windows", "\\\\server" };
    for (invalid_roots) |root| {
        var invalid = query;
        invalid.system_root = root;
        try testing.expectError(error.InvalidProcessSystemRoot, table.query(allocator, io, invalid, synthetic.transport()));
    }
    var invalid = query;
    invalid.columns = &.{ .pid, .pgid };
    try testing.expectError(error.UnsupportedProcessGroup, table.query(allocator, io, invalid, synthetic.transport()));
    invalid = query;
    invalid.pid = 0;
    try testing.expectError(error.InvalidProcessId, table.query(allocator, io, invalid, synthetic.transport()));
    invalid = query;
    invalid.columns = &.{};
    try testing.expectError(error.InvalidProcessColumns, table.query(allocator, io, invalid, synthetic.transport()));
    try testing.expectEqual(@as(usize, 1), synthetic.count);
}

test "ProcessTable rejects a full empty POSIX probe and malformed UTF-8" {
    var synthetic: Synthetic = .{ .argv = &.{ "ps", "-A", "-ww", "-o", "pid=" }, .environment = posix_env };
    try testing.expectError(error.ProcessProbeFailed, table.query(allocator, io, .{ .columns = &.{.pid} }, synthetic.transport()));
    synthetic.stdout = "\xff";
    try testing.expectError(error.InvalidProcessProbeOutput, table.query(allocator, io, .{ .columns = &.{.pid} }, synthetic.transport()));
}

test "ProcessTable releases owned buffers under injected allocator failure" {
    try testing.checkAllAllocationFailures(allocator, struct {
        fn run(owner: std.mem.Allocator) !void {
            var synthetic: Synthetic = .{
                .argv = &.{ "ps", "-p", "9", "-ww", "-o", "pid=" },
                .environment = posix_env,
                .stdout = " 9\n",
            };
            const output = try table.query(owner, io, .{ .columns = &.{.pid}, .pid = 9 }, synthetic.transport());
            defer owner.free(output);
            try testing.expectEqualStrings(" 9\n", output);
        }
    }.run, .{});
}
