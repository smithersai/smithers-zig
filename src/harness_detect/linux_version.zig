//! A descriptor-pinned, no-network Linux sandbox for literal version probes.
const std = @import("std");
const builtin = @import("builtin");
const detect = @import("../harness_detect.zig");
const kernel = @import("../kernel.zig");
const platform = @import("../platform_node.zig");
const linux_host = @import("../codemode/linux_host.zig");
const seccomp = @import("../codemode/seccomp.zig");
const process_io = @import("../platform_node/process_io.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = kernel.HostError;
const supported = builtin.os.tag == .linux and (builtin.cpu.arch == .x86_64 or builtin.cpu.arch == .aarch64);
const max_runtime_files = 64;

pub const RuntimeFile = struct {
    path: []const u8,
    /// A borrowed regular file resolved through a trusted host root.
    target: kernel.Target,
};

pub const Sandbox = struct {
    bubblewrap: []const u8,
    timeout: []const u8 = "/usr/bin/timeout",
    prlimit: []const u8 = "/usr/bin/prlimit",
    runtime: []const RuntimeFile = &.{},

    pub fn service(sandbox: *Sandbox) detect.NativeVersionProcess {
        return .{ .context = sandbox, .contained = supported, .run = run };
    }

    fn run(raw: ?*anyopaque, allocator: Allocator, io: Io, executable: kernel.Target, cwd: kernel.Target, command: kernel.Command) Error!std.process.RunResult {
        if (comptime !supported) return error.ProcessConfinementUnavailable;
        const sandbox: *const Sandbox = @ptrCast(@alignCast(raw orelse return error.InvalidResource));
        if (command.argv.len != 2 or !std.mem.eql(u8, command.argv[1], "--version") or
            command.cwd != null or command.output != null or command.stderr_limit != 0 or command.stdout_limit == 0 or
            command.stdout_limit > detect.version_max_output or command.timeout != .deadline or
            command.timeout.deadline.clock != .awake) return error.InvalidResource;
        if (sandbox.runtime.len > max_runtime_files) return error.ResourceLimit;
        const pinned_file = try platform.pinnedFile(executable);
        const directory = try platform.pinnedDirectory(cwd);
        const deadline = command.timeout.deadline;
        try io.checkCancel();

        const wrapper = linux_host.Executable.open(io, sandbox.bubblewrap) catch |err| return sandboxError(err);
        defer wrapper.file.close(io);
        const timer = linux_host.Executable.open(io, sandbox.timeout) catch |err| return sandboxError(err);
        defer timer.file.close(io);
        const limits = linux_host.Executable.open(io, sandbox.prlimit) catch |err| return sandboxError(err);
        defer limits.file.close(io);
        const filter = try makeFilter(io);
        defer filter.close(io);

        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const remaining = deadline.durationFromNow(io).raw.nanoseconds;
        if (remaining <= 0 or remaining > detect.version_timeout_ms * std.time.ns_per_ms) return error.ResourceLimit;
        const ms: u32 = @intCast(@divTrunc(remaining + std.time.ns_per_ms - 1, std.time.ns_per_ms));
        const duration = try std.fmt.allocPrint(scratch, "{d}.{d:0>3}s", .{ ms / 1000, ms % 1000 });
        const number = try std.fmt.allocPrint(scratch, "{d}", .{filter.handle});
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(scratch, &.{
            sandbox.timeout,            "--signal=KILL",    "--kill-after=1s",   duration,         sandbox.prlimit,
            "--core=0",                 "--as=536870912",   "--cpu=3",           "--fsize=0",      "--nofile=128",
            "--",                       sandbox.bubblewrap, "--unshare-all",     "--unshare-user", "--disable-userns",
            "--assert-userns-disabled", "--new-session",    "--die-with-parent", "--cap-drop",     "ALL",
            "--clearenv",               "--setenv",         "NO_COLOR",          "1",              "--setenv",
            "HOME",                     "/work",            "--setenv",          "PATH",           "/usr/bin:/bin",
            "--setenv",                 "TMPDIR",           "/tmp",              "--dir",          "/work",
            "--size",                   "1048576",          "--tmpfs",           "/tmp",
        });
        var files: [max_runtime_files + 2]Io.File = undefined;
        files[0] = filter;
        files[1] = pinned_file;
        try addMount(&argv, scratch, pinned_file, "/probe/agent");
        for (sandbox.runtime, 0..) |dependency, index| {
            if (!validRuntimePath(dependency.path)) return error.InvalidResource;
            for (sandbox.runtime[0..index]) |existing| {
                if (std.mem.eql(u8, existing.path, dependency.path)) return error.InvalidResource;
            }
            const file = try platform.pinnedFile(dependency.target);
            files[index + 2] = file;
            try addMount(&argv, scratch, file, dependency.path);
        }
        if (command.environment) |values| {
            for ([_][]const u8{ "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TZ" }) |key| {
                if (values.get(key)) |value| {
                    if (value.len > 256 or std.mem.findScalar(u8, value, 0) != null) return error.InvalidResource;
                    try argv.appendSlice(scratch, &.{ "--setenv", key, value });
                }
            }
        }
        try argv.appendSlice(scratch, &.{ "--remount-ro", "/", "--chdir", "/work", "--seccomp", number, "/probe/agent", "--version" });
        try verify(wrapper, io, sandbox.bubblewrap);
        try verify(timer, io, sandbox.timeout);
        try verify(limits, io, sandbox.prlimit);

        var environment: std.process.Environ.Map = .init(scratch);
        defer environment.deinit();
        const port: process_io.Port = .{ .context = null, .spawn = spawn, .poll = process_io.Port.native.poll, .reap = process_io.Port.native.reap };
        var bounds = command;
        bounds.stderr_limit = detect.version_max_output;
        const captured = process_io.run(allocator, io, port, .{
            .exe = .{ .file = timer.file },
            .argv = argv.items,
            .cwd = .{ .dir = directory },
            .environ_map = &environment,
            .inherit_files = files[0 .. 2 + sandbox.runtime.len],
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        }, bounds, deadline, null, .{ .context = sandbox, .check = checkCancel }) catch |err| return sandboxError(err);
        allocator.free(captured.stderr);
        return .{ .term = captured.term, .stdout = captured.stdout, .stderr = &.{} };
    }
};

fn validRuntimePath(path: []const u8) bool {
    if (!std.fs.path.isAbsolute(path) or path.len > 4096 or std.mem.findScalar(u8, path, 0) != null) return false;
    var components = std.mem.splitScalar(u8, path[1..], '/');
    while (components.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    for ([_][]const u8{ "/usr/bin/", "/usr/lib/", "/usr/lib64/", "/bin/", "/lib/", "/lib64/" }) |parent| {
        if (std.mem.startsWith(u8, path, parent)) return true;
    }
    return false;
}

fn addMount(argv: *std.ArrayList([]const u8), allocator: Allocator, file: Io.File, path: []const u8) Allocator.Error!void {
    const fd = try std.fmt.allocPrint(allocator, "{d}", .{file.handle});
    try argv.appendSlice(allocator, &.{ "--ro-bind-fd", fd, path });
}

fn makeFilter(io: Io) Error!Io.File {
    const fd = std.posix.memfd_createZ("smithers-version-filter", std.posix.MFD.CLOEXEC) catch |err| return sandboxError(err);
    const file: Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    errdefer file.close(io);
    file.writePositionalAll(io, seccomp.versionBytes(), 0) catch |err| return sandboxError(err);
    return file;
}

fn verify(executable: linux_host.Executable, io: Io, path: []const u8) Error!void {
    executable.verify(io, path) catch |err| return sandboxError(err);
}

fn spawn(_: ?*anyopaque, _: Allocator, io: Io, options: std.process.SpawnOptions) process_io.Error!std.process.Child {
    return std.process.spawn(io, options) catch |err| return sandboxError(err);
}

fn checkCancel(_: *const anyopaque, io: Io) process_io.Error!void {
    try io.checkCancel();
}

fn sandboxError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.InvalidResource, error.PermissionDenied, error.ResourceLimit => |cause| cause,
        error.TimedOut, error.ResourceLimitReached => error.ResourceLimit,
        else => error.ProcessConfinementUnavailable,
    };
}
