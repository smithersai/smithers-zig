//! Portable direct-child I/O and cancellation for trusted host commands.
const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("../kernel.zig");
const ledger = @import("process_ledger.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const File = Io.File;
const Child = std.process.Child;

pub const Error = kernel.HostError || error{ NotFound, SpawnFailed, TimedOut, CleanupFailed, ProcessIdentityUnavailable, ProcessLedgerWriteFailed };

pub const Port = struct {
    context: ?*anyopaque,
    spawn: *const fn (?*anyopaque, Allocator, Io, std.process.SpawnOptions) Error!Child,
    /// A terminal result has reaped the PID and released its pipes.
    poll: *const fn (?*anyopaque, Io, *Child) Error!?Child.Term,
    /// Takes ownership of the remaining direct child on failure or cancellation.
    reap: *const fn (?*anyopaque, Io, *Child) Error!void,

    pub const native: Port = .{ .context = null, .spawn = spawnNative, .poll = pollNative, .reap = reapNative };
};

pub fn run(allocator: Allocator, io: Io, port: Port, spawn: std.process.SpawnOptions, command: kernel.Command, deadline: Io.Clock.Timestamp, tracker: ?ledger.Tracker) Error!std.process.RunResult {
    try checkDeadline(io, deadline);
    var tracked: ?ledger.Record = null;
    var child = acquire: {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const started = if (tracker) |tracking| tracking.startedAt(io) else 0;
        var child = try port.spawn(port.context, allocator, io, spawn);
        if (tracker) |tracking| {
            tracked = tracking.acquire(allocator, io, &child, command.argv[0], started) catch |err| {
                try reapOwned(port, io, &child);
                return trackingError(err);
            };
        }
        break :acquire child;
    };
    var terminal = false;
    const result = capture(allocator, io, port, &child, command, deadline, &terminal);
    errdefer if (result) |complete| {
        allocator.free(complete.stdout);
        allocator.free(complete.stderr);
    } else |_| {};
    if (child.id != null or (terminal and tracked != null)) {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (child.id != null) {
            try reapOwned(port, io, &child);
            terminal = true;
        }
        if (terminal) if (tracked) |record| {
            tracker.?.ledger.append(allocator, io, record, .exited) catch |err| return trackingError(err);
        };
    }
    return result;
}

fn reapOwned(port: Port, io: Io, child: *Child) Error!void {
    try port.reap(port.context, io, child);
    if (child.id != null) return error.CleanupFailed;
}

fn trackingError(err: ledger.Error) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.ProcessIdentityUnavailable => error.ProcessIdentityUnavailable,
        else => error.ProcessLedgerWriteFailed,
    };
}

fn capture(allocator: Allocator, io: Io, port: Port, child: *Child, command: kernel.Command, deadline: Io.Clock.Timestamp, terminal: *bool) Error!std.process.RunResult {
    const stdout = child.stdout orelse return error.SpawnFailed;
    const stderr = child.stderr orelse return error.SpawnFailed;
    var storage: Io.File.MultiReader.Buffer(2) = undefined;
    var reader: Io.File.MultiReader = undefined;
    reader.init(allocator, io, storage.toStreams(), &.{ stdout, stderr });
    defer reader.deinit();
    while (true) {
        try checkDeadline(io, deadline);
        reader.fill(4096, .{ .deadline = deadline }) catch |err| switch (err) {
            error.EndOfStream => break,
            error.Canceled => return error.Canceled,
            error.Timeout => return error.TimedOut,
            error.ConcurrencyUnavailable => return error.HostUnavailable,
        };
        if (reader.reader(0).bufferedLen() > command.stdout_limit or reader.reader(1).bufferedLen() > command.stderr_limit)
            return error.ResourceLimit;
    }
    reader.checkAnyError() catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        else => return error.HostUnavailable,
    };
    // A command can close both pipes before exiting. The same deadline also
    // covers its wait, and a canceled wait cannot invalidate the owned PID.
    const term = while (true) {
        try checkDeadline(io, deadline);
        if (try port.poll(port.context, io, child)) |term| break term;
        const remaining = deadline.durationFromNow(io).raw;
        try io.sleep(.fromNanoseconds(@max(0, @min(remaining.nanoseconds, 5 * std.time.ns_per_ms))), .awake);
    };
    if (child.id != null) return error.CleanupFailed;
    terminal.* = true;
    const output = try reader.toOwnedSlice(0);
    errdefer allocator.free(output);
    const diagnostics = try reader.toOwnedSlice(1);
    return .{ .term = term, .stdout = output, .stderr = diagnostics };
}

fn checkDeadline(io: Io, deadline: Io.Clock.Timestamp) Error!void {
    try io.checkCancel();
    if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.TimedOut;
}

fn spawnNative(_: ?*anyopaque, allocator: Allocator, io: Io, options: std.process.SpawnOptions) Error!Child {
    if (comptime builtin.os.tag == .linux) return spawnLinux(allocator, io, options);
    if (comptime builtin.os.tag != .macos) return error.HostUnavailable;
    return std.process.spawn(io, options) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.FileNotFound => error.NotFound,
        error.AccessDenied, error.PermissionDenied => error.PermissionDenied,
        error.ResourceLimitReached => error.ResourceLimit,
        else => error.SpawnFailed,
    };
}

// Zig's Threaded POSIX spawner can lose the child and pipe handles when the
// child's pre-exec step fails. Keep custody across the exec acknowledgement.
fn spawnLinux(allocator: Allocator, io: Io, options: std.process.SpawnOptions) Error!Child {
    const linux = std.os.linux;
    if (options.exe != .file or options.cwd != .dir or options.stdin != .ignore or
        options.stdout != .pipe or options.stderr != .pipe or options.argv.len == 0)
        return error.InvalidResource;
    if (options.exe.file.handle < 3 or options.cwd.dir.handle < 3) return error.HostUnavailable;
    const environment = options.environ_map orelse return error.InvalidResource;
    var storage = std.heap.ArenaAllocator.init(allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    const argv = try arena.allocSentinel(?[*:0]const u8, options.argv.len, null);
    for (options.argv, argv) |argument, *slot| slot.* = try arena.dupeSentinel(u8, argument, 0);
    const env = try environment.createPosixBlock(arena, .{});
    const input = Io.Dir.openFileAbsolute(io, "/dev/null", .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.HostUnavailable,
    };
    defer input.close(io);
    if (input.handle < 3) return error.HostUnavailable;
    const out = try openPipe();
    errdefer _ = linux.close(out[0]);
    defer _ = linux.close(out[1]);
    const diagnostic = try openPipe();
    errdefer _ = linux.close(diagnostic[0]);
    defer _ = linux.close(diagnostic[1]);
    const ack = try openPipe();
    defer _ = linux.close(ack[0]);

    const forked = linux.fork();
    if (linux.errno(forked) != .SUCCESS) {
        _ = linux.close(ack[1]);
        return linuxSpawnError(linux.errno(forked));
    }
    if (forked == 0) {
        // Touch only memory prepared above and async-signal-safe syscalls.
        const descriptors = linux.errno(linux.close_range(3, -1, .{ .UNSHARE = false, .CLOEXEC = true }));
        if (descriptors != .SUCCESS) failLinuxChild(ack[1], descriptors);
        const cwd = linux.errno(linux.fchdir(options.cwd.dir.handle));
        if (cwd != .SUCCESS) failLinuxChild(ack[1], cwd);
        for ([_]linux.fd_t{ input.handle, out[1], diagnostic[1] }, 0..) |fd, target| {
            const reason = linux.errno(linux.dup3(fd, @intCast(target), 0));
            if (reason != .SUCCESS) failLinuxChild(ack[1], reason);
        }
        const reason = linux.errno(linux.execveat(options.exe.file.handle, "", argv.ptr, env.slice.ptr, .{
            .SYMLINK_NOFOLLOW = true,
            .EMPTY_PATH = true,
        }));
        failLinuxChild(ack[1], reason);
    }
    _ = linux.close(ack[1]);
    var child: Child = .{
        .id = @intCast(forked),
        .thread_handle = {},
        // Keep the parent pipe defers responsible for startup failures.
        .stdin = null,
        .stdout = null,
        .stderr = null,
        .request_resource_usage_statistics = false,
    };
    var code: [1]u8 = undefined;
    while (true) {
        const count = linux.read(ack[0], &code, code.len);
        switch (linux.errno(count)) {
            .SUCCESS => {
                if (count == 0) break;
                _ = try waitNative(io, &child, false);
                return linuxSpawnError(@fromBackingInt(@intCast(code[0])));
            },
            .INTR => continue,
            else => {
                try reapNative(null, io, &child);
                return error.SpawnFailed;
            },
        }
    }
    child.stdout = .{ .handle = out[0], .flags = .{ .nonblocking = false } };
    child.stderr = .{ .handle = diagnostic[0], .flags = .{ .nonblocking = false } };
    return child;
}

fn openPipe() Error![2]std.os.linux.fd_t {
    const linux = std.os.linux;
    var handles: [2]linux.fd_t = undefined;
    const status = linux.errno(linux.pipe2(&handles, .{ .CLOEXEC = true }));
    if (status != .SUCCESS) return linuxSpawnError(status);
    if (handles[0] < 3 or handles[1] < 3) {
        _ = linux.close(handles[0]);
        _ = linux.close(handles[1]);
        return error.HostUnavailable;
    }
    return handles;
}

fn failLinuxChild(fd: std.os.linux.fd_t, err: std.os.linux.E) noreturn {
    const linux = std.os.linux;
    const code = [_]u8{std.math.cast(u8, @backingInt(err)) orelse 255};
    while (linux.errno(linux.write(fd, &code, code.len)) == .INTR) {}
    linux.exit(126);
}

fn linuxSpawnError(err: std.os.linux.E) Error {
    return switch (err) {
        .NOENT => error.NotFound,
        .ACCES, .PERM => error.PermissionDenied,
        .NOMEM => error.OutOfMemory,
        .AGAIN, .MFILE, .NFILE, .@"2BIG" => error.ResourceLimit,
        else => error.SpawnFailed,
    };
}

fn pollNative(_: ?*anyopaque, io: Io, child: *Child) Error!?Child.Term {
    return waitNative(io, child, true);
}

fn reapNative(_: ?*anyopaque, io: Io, child: *Child) Error!void {
    if (comptime !supported) return error.HostUnavailable;
    if (child.id == null) return;
    const exited = waitNative(io, child, true) catch |err| {
        release(io, child);
        return err;
    };
    if (exited != null) return;
    const pid = child.id orelse return error.CleanupFailed;
    // Never signal a process group or a PID that has already been reaped.
    if (pid <= 0) return error.CleanupFailed;
    std.posix.kill(pid, .KILL) catch |err| switch (err) {
        error.ProcessNotFound => {},
        else => {
            release(io, child);
            return error.CleanupFailed;
        },
    };
    _ = waitNative(io, child, false) catch |err| {
        release(io, child);
        return err;
    };
}

const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

fn waitNative(io: Io, child: *Child, nohang: bool) Error!?Child.Term {
    if (comptime !supported) return error.HostUnavailable;
    const pid = child.id orelse return error.CleanupFailed;
    if (pid <= 0) return error.CleanupFailed;
    while (true) {
        try io.checkCancel();
        var status: i32 = undefined;
        const result, const reason = switch (comptime builtin.os.tag) {
            .linux => blk: {
                const linux = std.os.linux;
                const result = linux.waitpid(pid, &status, if (nohang) linux.W.NOHANG else 0);
                break :blk .{ result, linux.errno(result) };
            },
            .macos => blk: {
                const result = std.c.waitpid(pid, &status, if (nohang) std.c.W.NOHANG else 0);
                break :blk .{ result, std.posix.errno(result) };
            },
            else => unreachable,
        };
        switch (reason) {
            .SUCCESS => {
                if (result == 0) return null;
                release(io, child);
                return Io.Threaded.statusToTerm(@bitCast(status));
            },
            .INTR => continue,
            .CHILD => {
                // A different owner already reaped this PID. It may be reused.
                release(io, child);
                return error.CleanupFailed;
            },
            else => return error.CleanupFailed,
        }
    }
}

fn release(io: Io, child: *Child) void {
    for ([_]?File{ child.stdin, child.stdout, child.stderr }) |pipe| if (pipe) |file| file.close(io);
    child.stdin = null;
    child.stdout = null;
    child.stderr = null;
    child.id = null;
}
