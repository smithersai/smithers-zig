//! Native direct-child custody for the guarded PTY activation handoff.
const std = @import("std");
const linux = std.os.linux;
const process = @import("process_io.zig");
const pty = @import("terminal_pty_posix.zig");

const Io = std.Io;
const File = Io.File;
const Fd = linux.fd_t;
const Term = std.process.Child.Term;
pub const Error = process.Error || error{ ChildIdentityMismatch, ActivationUncertain };

const ready_byte = 0;
const start_byte = 1;
const failed_byte = 2;

const CloneArgs = extern struct {
    flags: u64 = 0x1000, // CLONE_PIDFD
    pidfd: u64,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = @backingInt(linux.SIG.CHLD),
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
};

pub const Prepared = struct {
    pid: u31,
    pidfd: File,
    channel: ?File,

    pub fn closeChannel(prepared: *Prepared, io: Io) void {
        if (prepared.channel) |file| file.close(io);
        prepared.channel = null;
    }

    pub fn awaitReady(prepared: Prepared, io: Io, deadline: Io.Clock.Timestamp) Error!void {
        const channel = prepared.channel orelse return error.SpawnFailed;
        if ((try readStatus(io, channel.handle, deadline)) != ready_byte) return error.SpawnFailed;
    }

    pub fn activate(prepared: *Prepared, io: Io, deadline: Io.Clock.Timestamp) Error!void {
        const channel = prepared.channel orelse return error.InvalidResource;
        try checkDeadline(io, deadline);
        defer prepared.closeChannel(io);
        if (!send(channel.handle, start_byte)) return error.SpawnFailed;
        // EOF may also mean kernel death before exec. Final status comes
        // from the owned waiter. A missed acknowledgement cannot be retried.
        if (readStatus(io, channel.handle, deadline) catch return error.ActivationUncertain) |byte| {
            return if (byte == failed_byte) error.SpawnFailed else error.ActivationUncertain;
        }
    }

    pub fn observe(prepared: Prepared, io: Io, consume: bool) Error!?Term {
        while (true) {
            try io.checkCancel();
            var info = std.mem.zeroes(linux.siginfo_t);
            const flags = linux.W.EXITED | linux.W.NOHANG | if (consume) @as(u32, 0) else linux.W.NOWAIT;
            switch (linux.errno(linux.waitid(.PIDFD, prepared.pidfd.handle, &info, flags, null))) {
                .SUCCESS => {
                    if (info.code == 0) return null;
                    if (info.fields.common.first.piduid.pid != prepared.pid) return error.ChildIdentityMismatch;
                    const status = info.fields.common.second.sigchld.status;
                    return switch (@as(linux.CLD, @fromBackingInt(@intCast(info.code)))) {
                        .EXITED => .{ .exited = std.math.cast(u8, status) orelse return error.CleanupFailed },
                        .KILLED, .DUMPED => .{ .signal = std.enums.fromInt(std.posix.SIG, status) orelse return error.CleanupFailed },
                        else => error.CleanupFailed,
                    };
                },
                .INTR => continue,
                .CHILD, .SRCH => return error.ChildIdentityMismatch,
                else => return error.CleanupFailed,
            }
        }
    }

    pub fn verifyTerminal(prepared: Prepared, master: File) Error!void {
        var sid: linux.pid_t = 0;
        if (linux.errno(linux.ioctl(master.handle, linux.T.IOCGSID, @intFromPtr(&sid))) != .SUCCESS or sid != prepared.pid)
            return error.ChildIdentityMismatch;
        if ((pty.foreground(master.handle) catch return error.ChildIdentityMismatch) != prepared.pid)
            return error.ChildIdentityMismatch;
    }

    pub fn kill(prepared: Prepared) Error!void {
        while (true) switch (linux.errno(linux.pidfd_send_signal(prepared.pidfd.handle, .KILL, null, 0))) {
            .SUCCESS, .SRCH => return,
            .INTR => continue,
            else => return error.CleanupFailed,
        };
    }

    /// The bounded, pre-activation child executes only this file's fixed
    /// syscall sequence. Keep its kernel handle until the failure is reaped.
    pub fn abortSetup(prepared: *Prepared, io: Io) Error!void {
        const previous = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(previous);
        prepared.closeChannel(io);
        defer prepared.pidfd.close(io);
        try prepared.kill();
        while (true) {
            var info = std.mem.zeroes(linux.siginfo_t);
            switch (linux.errno(linux.waitid(.PIDFD, prepared.pidfd.handle, &info, linux.W.EXITED, null))) {
                .SUCCESS => return,
                .INTR => continue,
                else => return error.CleanupFailed,
            }
        }
    }
};

pub fn spawn(
    allocator: std.mem.Allocator,
    io: Io,
    exe: File,
    cwd: Io.Dir,
    slave: File,
    args: []const []const u8,
    environment: *const std.process.Environ.Map,
) Error!Prepared {
    if (exe.handle < 3 or cwd.handle < 3 or slave.handle < 3) return error.ProcessPreparationUnavailable;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const argv = try arena.allocSentinel(?[*:0]const u8, args.len, null);
    for (args, argv) |argument, *slot| slot.* = try arena.dupeSentinel(u8, argument, 0);
    const env = try environment.createPosixBlock(arena, .{});
    var sockets: [2]Fd = undefined;
    const socket_status = linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sockets));
    if (socket_status != .SUCCESS) return setupError(socket_status);
    defer _ = linux.close(sockets[1]);
    errdefer _ = linux.close(sockets[0]);
    if (sockets[0] < 3 or sockets[1] < 3) return error.ProcessPreparationUnavailable;
    try io.checkCancel();

    // In the child, no inherited handler may run between clone and exec.
    var mask: linux.sigset_t = undefined;
    const all = linux.sigfillset();
    if (linux.errno(linux.sigprocmask(linux.SIG.BLOCK, &all, &mask)) != .SUCCESS)
        return error.ProcessPreparationUnavailable;
    var pidfd: Fd = undefined;
    const args_clone: CloneArgs = .{ .pidfd = @intFromPtr(&pidfd) };
    const owner = linux.getpid();
    const pid = linux.syscall2(.clone3, @intFromPtr(&args_clone), @sizeOf(CloneArgs));
    if (pid == 0) {
        _ = linux.close(sockets[0]);
        childSetup(sockets[1], owner, cwd.handle, slave.handle, exe.handle, argv.ptr, env.slice.ptr);
    }
    const restore = linux.errno(linux.sigprocmask(linux.SIG.SETMASK, &mask, null));
    const status = linux.errno(pid);
    if (status != .SUCCESS) return setupError(status);
    var prepared: Prepared = .{
        .pid = @intCast(pid),
        .pidfd = .{ .handle = pidfd, .flags = .{ .nonblocking = false } },
        .channel = .{ .handle = sockets[0], .flags = .{ .nonblocking = false } },
    };
    if (restore != .SUCCESS) {
        // The outer errdefer still owns the parent channel.
        prepared.channel = null;
        try prepared.abortSetup(io);
        return error.ProcessPreparationUnavailable;
    }
    return prepared;
}

fn childSetup(
    peer: Fd,
    parent: linux.pid_t,
    cwd: Fd,
    slave: Fd,
    exe: Fd,
    argv: [*:null]const ?[*:0]const u8,
    env: [*:null]const ?[*:0]const u8,
) noreturn {
    // Strictly async-signal-safe raw syscalls after clone.
    if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_PDEATHSIG), @backingInt(linux.SIG.KILL), 0, 0, 0)) != .SUCCESS)
        fail(peer);
    if (linux.getppid() != parent) linux.exit(126);
    if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) fail(peer);
    if (linux.errno(linux.fchdir(cwd)) != .SUCCESS) fail(peer);
    if (linux.errno(linux.setsid()) != .SUCCESS) fail(peer);
    if (linux.errno(linux.ioctl(slave, linux.T.IOCSCTTY, 0)) != .SUCCESS) fail(peer);
    for (0..3) |fd| if (linux.errno(linux.dup3(slave, @intCast(fd), 0)) != .SUCCESS) fail(peer);

    const keep = linux.errno(linux.fcntl(exe, linux.F.SETFD, linux.FD_CLOEXEC));
    if (keep != .SUCCESS) fail(peer);
    const low = @min(peer, exe);
    const high = @max(peer, exe);
    for ([_][2]Fd{ .{ 3, low - 1 }, .{ low + 1, high - 1 }, .{ high + 1, -1 } }) |range| {
        if (range[1] >= 0 and range[0] > range[1]) continue;
        if (linux.errno(linux.close_range(range[0], range[1], .{ .UNSHARE = false, .CLOEXEC = false })) != .SUCCESS) fail(peer);
    }

    const default: linux.Sigaction = .{ .handler = .{ .handler = null }, .mask = linux.sigemptyset(), .flags = 0 };
    var number: u32 = 1;
    while (number < linux.NSIG) : (number += 1) {
        const signal: linux.SIG = @fromBackingInt(@intCast(number));
        if (signal == .STOP or signal == .KILL) continue;
        if (linux.errno(linux.sigaction(signal, &default, null)) != .SUCCESS) fail(peer);
    }

    if (!send(peer, ready_byte)) linux.exit(126);
    while (true) {
        var byte: u8 = undefined;
        const count = linux.read(peer, @as([*]u8, @ptrCast(&byte)), 1);
        switch (linux.errno(count)) {
            .SUCCESS => if (count == 1 and byte == start_byte) break,
            .INTR => continue,
            else => {},
        }
        linux.exit(126);
    }
    if (linux.getppid() != parent) linux.exit(126);
    const empty = linux.sigemptyset();
    if (linux.errno(linux.sigprocmask(linux.SIG.SETMASK, &empty, null)) != .SUCCESS) fail(peer);
    _ = linux.execveat(exe, "", argv, env, .{ .SYMLINK_NOFOLLOW = true, .EMPTY_PATH = true });
    fail(peer);
}

pub fn checkDeadline(io: Io, deadline: Io.Clock.Timestamp) Error!void {
    try io.checkCancel();
    if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.TimedOut;
}

fn readStatus(io: Io, peer: Fd, deadline: Io.Clock.Timestamp) Error!?u8 {
    while (true) {
        try checkDeadline(io, deadline);
        if (!(pty.ready(io, peer, .output, deadline) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.SpawnFailed,
        })) return error.TimedOut;
        var byte: u8 = undefined;
        const length = linux.read(peer, @as([*]u8, @ptrCast(&byte)), 1);
        switch (linux.errno(length)) {
            .SUCCESS => return if (length == 0) null else byte,
            .INTR => continue,
            else => return error.SpawnFailed,
        }
    }
}

fn send(peer: Fd, byte: u8) bool {
    return while (true) {
        const bytes = [_]u8{byte};
        const result = linux.sendto(peer, &bytes, bytes.len, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(result)) {
            .SUCCESS => break result == bytes.len,
            .INTR => continue,
            else => break false,
        }
    };
}

fn fail(peer: Fd) noreturn {
    _ = send(peer, failed_byte);
    linux.exit(126);
}

fn setupError(err: linux.E) Error {
    return switch (err) {
        .ACCES, .PERM, .NOSYS, .INVAL => error.ProcessPreparationUnavailable,
        .NOMEM => error.OutOfMemory,
        .AGAIN, .MFILE, .NFILE => error.ResourceLimit,
        else => error.SpawnFailed,
    };
}
