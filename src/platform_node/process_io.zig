//! Portable direct-child I/O and cancellation for trusted host commands.
const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("../kernel.zig");
const ledger = @import("process_ledger.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const File = Io.File;
const Child = std.process.Child;

pub const Error = kernel.HostError || error{ NotFound, SpawnFailed, TimedOut, CleanupFailed, ProcessIdentityUnavailable, ProcessLedgerWriteFailed, ProcessPreparationUnavailable };

pub const Activation = struct {
    pub const State = union(enum) { socket: ?File, context: ?*anyopaque };

    state: State,
    start: *const fn (*State, Io, ?Io.Clock.Timestamp) Error!void,
    /// Releases or aborts a private activation channel. Only start may send
    /// approval to the child. Closing before start must leave it inert.
    close: *const fn (*State, Io) void,
};

pub const Prepared = struct { child: Child, activation: Activation };
pub const BeforeActivation = struct {
    context: *const anyopaque,
    check: *const fn (*const anyopaque, Io) Error!void,
};

pub const Port = struct {
    context: ?*anyopaque,
    spawn: *const fn (?*anyopaque, Allocator, Io, std.process.SpawnOptions) Error!Child,
    /// A terminal result has reaped the PID and released its pipes.
    poll: *const fn (?*anyopaque, Io, *Child) Error!?Child.Term,
    /// Takes ownership of the remaining direct child on failure or cancellation.
    reap: *const fn (?*anyopaque, Io, *Child) Error!void,
    /// Returns a direct child that awaits explicit activation. The port
    /// retains cleanup responsibility on any preparation failure.
    prepare: ?*const fn (?*anyopaque, Allocator, Io, std.process.SpawnOptions, Io.Clock.Timestamp) Error!Prepared = null,

    pub const native: Port = .{
        .context = null,
        .spawn = spawnNative,
        .poll = pollNative,
        .reap = reapNative,
        .prepare = if (builtin.os.tag == .linux) prepareNative else null,
    };
};

pub fn run(allocator: Allocator, io: Io, port: Port, spawn: std.process.SpawnOptions, command: kernel.Command, deadline: Io.Clock.Timestamp, tracker: ?ledger.Tracker, before: BeforeActivation) Error!std.process.RunResult {
    try checkDeadline(io, deadline);
    var owned = try acquire(allocator, io, port, spawn, command.argv[0], deadline, tracker);
    const activated: Error!void = start: {
        const activation = if (owned.activation) |*gate| gate else break :start {};
        defer activation.close(&activation.state, io);
        before.check(before.context, io) catch |err| break :start err;
        checkDeadline(io, deadline) catch |err| break :start err;
        break :start activation.start(&activation.state, io, deadline);
    };
    var terminal = false;
    const result = if (activated) |_| capture(allocator, io, port, &owned.child, command, deadline, &terminal) else |err| err;
    errdefer if (result) |complete| {
        allocator.free(complete.stdout);
        allocator.free(complete.stderr);
    } else |_| {};
    if (owned.child.id != null or (terminal and owned.record != null)) {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (owned.child.id != null) {
            try reapOwned(port, io, &owned.child);
            terminal = true;
        }
        if (terminal) if (owned.record) |record| {
            tracker.?.ledger.append(allocator, io, record, .exited) catch |err| return trackingError(err);
        };
    }
    return result;
}

const Owned = struct { child: Child, activation: ?Activation, record: ?ledger.Record = null };

fn acquire(allocator: Allocator, io: Io, port: Port, spawn: std.process.SpawnOptions, executable: []const u8, deadline: Io.Clock.Timestamp, tracker: ?ledger.Tracker) Error!Owned {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    const started = if (tracker) |tracking| tracking.startedAt(io) else 0;
    var owned: Owned = if (tracker != null and tracker.?.start == .prepared) prepared: {
        const prepare = port.prepare orelse return error.ProcessPreparationUnavailable;
        const staged = try prepare(port.context, allocator, io, spawn, deadline);
        break :prepared .{ .child = staged.child, .activation = staged.activation };
    } else .{ .child = try port.spawn(port.context, allocator, io, spawn), .activation = null };
    if (tracker) |tracking| {
        owned.record = tracking.acquire(allocator, io, &owned.child, executable, started) catch |err| {
            if (owned.activation) |*activation| activation.close(&activation.state, io);
            try reapOwned(port, io, &owned.child);
            return trackingError(err);
        };
    }
    return owned;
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
    const progress = command.output;
    defer if (progress) |observer| observer.close(observer.context, io);
    var reported = [2]usize{ 0, 0 };
    while (true) {
        try checkDeadline(io, deadline);
        const filled = reader.fill(4096, .{ .deadline = deadline });
        const eof = if (filled) |_| false else |err| switch (err) {
            error.EndOfStream => true,
            error.Canceled => return error.Canceled,
            error.Timeout => return error.TimedOut,
            error.ConcurrencyUnavailable => return error.HostUnavailable,
        };
        if (reader.reader(0).bufferedLen() > command.stdout_limit or reader.reader(1).bufferedLen() > command.stderr_limit)
            return error.ResourceLimit;
        if (progress) |observer| {
            for ([_]kernel.CommandOutput.Stream{ .stdout, .stderr }, &reported, 0..) |stream, *previous, index| {
                const available = reader.reader(index).buffered();
                if (available.len <= previous.*) continue;
                observer.chunk(observer.context, io, stream, available[previous.*..]);
                previous.* = available.len;
            }
        }
        if (eof) break;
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
    if (comptime builtin.os.tag == .linux) {
        var staged = try prepareLinux(allocator, io, options, null, false);
        defer staged.activation.close(&staged.activation.state, io);
        staged.activation.start(&staged.activation.state, io, null) catch |err| {
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            staged.activation.close(&staged.activation.state, io);
            try reapNative(null, io, &staged.child);
            return err;
        };
        return staged.child;
    }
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

fn prepareNative(_: ?*anyopaque, allocator: Allocator, io: Io, options: std.process.SpawnOptions, deadline: Io.Clock.Timestamp) Error!Prepared {
    if (comptime builtin.os.tag != .linux) return error.ProcessPreparationUnavailable;
    return prepareLinux(allocator, io, options, deadline, true);
}

const ready_byte = 0;
const start_byte = 1;

// Zig's Threaded POSIX spawner can lose the child and pipe handles when the
// child's pre-exec step fails. Keep custody across the private handshake.
fn prepareLinux(allocator: Allocator, io: Io, options: std.process.SpawnOptions, deadline: ?Io.Clock.Timestamp, guard_parent: bool) Error!Prepared {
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
    const control = try openControl();
    errdefer _ = linux.close(control[0]);
    const owner = linux.getpid();

    const forked = linux.fork();
    if (linux.errno(forked) != .SUCCESS) {
        _ = linux.close(control[1]);
        return linuxSpawnError(linux.errno(forked));
    }
    if (forked == 0) {
        // Touch only memory prepared above and async-signal-safe syscalls.
        _ = linux.close(control[0]);
        const peer = control[1];
        if (guard_parent) {
            const watched = linux.errno(linux.prctl(@backingInt(linux.PR.SET_PDEATHSIG), @backingInt(linux.SIG.KILL), 0, 0, 0));
            if (watched != .SUCCESS) failLinuxChild(peer, watched);
            // The parent might have died before the kernel installed the signal.
            if (linux.getppid() != owner) linux.exit(126);
        }
        const cwd = linux.errno(linux.fchdir(options.cwd.dir.handle));
        if (cwd != .SUCCESS) failLinuxChild(peer, cwd);
        for ([_]linux.fd_t{ input.handle, out[1], diagnostic[1] }, 0..) |fd, target| {
            const reason = linux.errno(linux.dup3(fd, @intCast(target), 0));
            if (reason != .SUCCESS) failLinuxChild(peer, reason);
        }
        retainLinuxDescriptors(peer, options.exe.file.handle);
        sendLinuxByte(peer, ready_byte) catch linux.exit(126);
        waitForLinuxStart(peer);
        if (guard_parent and linux.getppid() != owner) linux.exit(126);
        const reason = linux.errno(linux.execveat(options.exe.file.handle, "", argv.ptr, env.slice.ptr, .{
            .SYMLINK_NOFOLLOW = true,
            .EMPTY_PATH = true,
        }));
        failLinuxChild(peer, reason);
    }
    _ = linux.close(control[1]);
    var child: Child = .{
        .id = @intCast(forked),
        .thread_handle = {},
        // Keep the parent pipe defers responsible for startup failures.
        .stdin = null,
        .stdout = null,
        .stderr = null,
        .request_resource_usage_statistics = false,
    };
    verifyReady(io, control[0], deadline) catch |err| {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        try reapNative(null, io, &child);
        return err;
    };
    child.stdout = .{ .handle = out[0], .flags = .{ .nonblocking = false } };
    child.stderr = .{ .handle = diagnostic[0], .flags = .{ .nonblocking = false } };
    return .{ .child = child, .activation = .{
        .state = .{ .socket = .{ .handle = control[0], .flags = .{ .nonblocking = false } } },
        .start = startLinux,
        .close = closeLinuxControl,
    } };
}

fn retainLinuxDescriptors(peer: std.os.linux.fd_t, executable: std.os.linux.fd_t) void {
    const linux = std.os.linux;
    const low = @min(peer, executable);
    const high = @max(peer, executable);
    // Other forks may briefly inherit activation peers. Drop every unrelated
    // descriptor before acknowledging readiness, including those private peers.
    const keep = linux.errno(linux.fcntl(executable, linux.F.SETFD, linux.FD_CLOEXEC));
    if (keep != .SUCCESS) failLinuxChild(peer, keep);
    const above: linux.fd_t = @bitCast(@as(u32, @intCast(high)) + 1);
    for ([_][2]linux.fd_t{ .{ 3, low - 1 }, .{ low + 1, high - 1 }, .{ above, -1 } }) |range| {
        if (range[1] >= 0 and range[0] > range[1]) continue;
        const closed = linux.errno(linux.close_range(range[0], range[1], .{ .UNSHARE = false, .CLOEXEC = false }));
        if (closed != .SUCCESS) failLinuxChild(peer, closed);
    }
}

fn openControl() Error![2]std.os.linux.fd_t {
    const linux = std.os.linux;
    var sockets: [2]linux.fd_t = undefined;
    const status = linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sockets));
    if (status != .SUCCESS) return linuxSpawnError(status);
    if (sockets[0] < 3 or sockets[1] < 3) {
        _ = linux.close(sockets[0]);
        _ = linux.close(sockets[1]);
        return error.HostUnavailable;
    }
    return sockets;
}

fn verifyReady(io: Io, peer: std.os.linux.fd_t, deadline: ?Io.Clock.Timestamp) Error!void {
    const code = (try readLinuxByte(io, peer, deadline)) orelse return error.SpawnFailed;
    if (code != ready_byte) return linuxSpawnError(@fromBackingInt(@intCast(code)));
}

fn startLinux(state: *Activation.State, io: Io, deadline: ?Io.Clock.Timestamp) Error!void {
    const peer = (state.socket orelse return error.SpawnFailed).handle;
    if (deadline) |end| try checkDeadline(io, end);
    try sendLinuxByte(peer, start_byte);
    if (try readLinuxByte(io, peer, deadline)) |code| return linuxSpawnError(@fromBackingInt(@intCast(code)));
}

fn closeLinuxControl(state: *Activation.State, io: Io) void {
    const socket = state.socket orelse return;
    state.socket = null;
    socket.close(io);
}

fn readLinuxByte(io: Io, peer: std.os.linux.fd_t, deadline: ?Io.Clock.Timestamp) Error!?u8 {
    const linux = std.os.linux;
    while (true) {
        try io.checkCancel();
        if (deadline) |end| {
            const remaining = end.durationFromNow(io).raw.nanoseconds;
            if (remaining <= 0) return error.TimedOut;
            const duration: i32 = @intCast(@min(5, @divFloor(remaining - 1, std.time.ns_per_ms) + 1));
            var waiting = [_]linux.pollfd{.{ .fd = peer, .events = linux.POLL.IN }};
            const ready = linux.poll(&waiting, 1, duration);
            switch (linux.errno(ready)) {
                .SUCCESS => if (ready == 0) continue,
                .INTR => continue,
                else => return error.SpawnFailed,
            }
        }
        var bytes: [1]u8 = undefined;
        const read = linux.read(peer, &bytes, bytes.len);
        switch (linux.errno(read)) {
            .SUCCESS => return if (read == 0) null else bytes[0],
            .INTR => continue,
            else => return error.SpawnFailed,
        }
    }
}

fn sendLinuxByte(peer: std.os.linux.fd_t, byte: u8) error{SpawnFailed}!void {
    const linux = std.os.linux;
    const bytes = [_]u8{byte};
    while (true) {
        const written = linux.sendto(peer, &bytes, bytes.len, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(written)) {
            .SUCCESS => if (written == bytes.len) return else return error.SpawnFailed,
            .INTR => continue,
            else => return error.SpawnFailed,
        }
    }
}

fn waitForLinuxStart(peer: std.os.linux.fd_t) void {
    const linux = std.os.linux;
    while (true) {
        var bytes: [1]u8 = undefined;
        const read = linux.read(peer, &bytes, bytes.len);
        switch (linux.errno(read)) {
            .SUCCESS => if (read == bytes.len and bytes[0] == start_byte) return,
            .INTR => continue,
            else => {},
        }
        linux.exit(126);
    }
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
    sendLinuxByte(fd, std.math.cast(u8, @backingInt(err)) orelse 255) catch linux.exit(126);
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
