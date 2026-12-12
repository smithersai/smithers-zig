//! Descriptor operations for an already opened nonblocking PTY master.
const std = @import("std");
const builtin = @import("builtin");
const terminal = @import("terminal.zig");

const posix = std.posix;
const linux = std.os.linux;
const Io = std.Io;
const Error = terminal.Error;

pub const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

pub const darwin = struct {
    // Darwin SDK <sys/ttycom.h>.
    pub const master_name = 0x40807453;
    pub const foreground = 0x40047477;
    pub const set_size = 0x80087467;
    extern "c" fn ioctl(fd: c_int, request: c_ulong, ...) c_int;
};

pub fn verifyMaster(fd: posix.fd_t) Error!void {
    if (comptime !supported) return error.DriverFailed;
    if (fd < 3) return error.InvalidSession;
    const flags = switch (comptime builtin.os.tag) {
        .linux => blk: {
            const flags = linux.fcntl(fd, linux.F.GETFL, 0);
            if (linux.errno(flags) != .SUCCESS) return error.InvalidSession;
            break :blk @as(u32, @intCast(flags));
        },
        .macos => blk: {
            const flags = std.c.fcntl(fd, std.c.F.GETFL);
            if (posix.errno(flags) != .SUCCESS) return error.InvalidSession;
            break :blk @as(u32, @bitCast(flags));
        },
        else => unreachable,
    };
    const options: posix.O = @bitCast(flags);
    if (!options.NONBLOCK or options.ACCMODE != .RDWR) return error.InvalidSession;
    if (comptime builtin.os.tag == .linux) {
        var index: c_uint = undefined;
        if (control(fd, linux.T.IOCGPTN, @intFromPtr(&index)) != .SUCCESS) return error.InvalidSession;
    } else {
        var name: [128]u8 = @splat(0);
        if (control(fd, darwin.master_name, @intFromPtr(&name)) != .SUCCESS) return error.InvalidSession;
        if (!std.mem.startsWith(u8, &name, "/dev/") or std.mem.findScalar(u8, &name, 0) == null)
            return error.InvalidSession;
    }
}

pub fn duplicate(fd: posix.fd_t) Error!Io.File {
    if (comptime !supported) return error.DriverFailed;
    const result, const status = switch (comptime builtin.os.tag) {
        .linux => blk: {
            const copy = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
            break :blk .{ copy, linux.errno(copy) };
        },
        .macos => blk: {
            const copy = std.c.fcntl(fd, std.c.F.DUPFD_CLOEXEC, @as(c_int, 3));
            break :blk .{ copy, posix.errno(copy) };
        },
        else => unreachable,
    };
    return switch (status) {
        .SUCCESS => .{ .handle = @intCast(result), .flags = .{ .nonblocking = true } },
        .MFILE, .NFILE, .NOMEM => error.ResourceLimit,
        else => error.DriverFailed,
    };
}

pub fn deadline(io: Io, timeout: Io.Timeout, budget_ms: u32) Io.Clock.Timestamp {
    const maximum: Io.Duration = .fromMilliseconds(budget_ms);
    const duration = if (timeout.toDurationFromNow(io)) |requested|
        Io.Duration.fromNanoseconds(@min(maximum.nanoseconds, requested.raw.nanoseconds))
    else
        maximum;
    return .fromNow(io, .{ .clock = .awake, .raw = duration });
}

pub const Direction = enum { output, input };

/// Cancelable readiness wait over a pinned descriptor. Poll in short slices so
/// cancellation never depends on delivering a signal to the native syscall.
pub fn ready(io: Io, fd: posix.fd_t, direction: Direction, until: Io.Clock.Timestamp) Error!bool {
    if (comptime !supported) return error.DriverFailed;
    const mask: i16 = if (direction == .output) posix.POLL.IN else posix.POLL.OUT;
    while (true) {
        try io.checkCancel();
        const ns = until.durationFromNow(io).raw.nanoseconds;
        if (ns <= 0) return false;
        const ms: c_int = @intCast(@min(5, @divFloor(ns - 1, std.time.ns_per_ms) + 1));
        var poll: [1]posix.pollfd = .{.{ .fd = fd, .events = mask, .revents = 0 }};
        const result, const status = switch (comptime builtin.os.tag) {
            .linux => blk: {
                const result = linux.poll(&poll, 1, ms);
                break :blk .{ result, linux.errno(result) };
            },
            .macos => blk: {
                const result = std.c.poll(&poll, 1, ms);
                break :blk .{ result, posix.errno(result) };
            },
            else => unreachable,
        };
        switch (status) {
            .SUCCESS => if (result != 0) {
                if (poll[0].revents & posix.POLL.NVAL != 0) return error.DriverFailed;
                return true;
            },
            .INTR => continue,
            else => return error.DriverFailed,
        }
    }
}

pub const Transfer = union(enum) { bytes: usize, again, end };

pub fn read(fd: posix.fd_t, buffer: []u8) Error!Transfer {
    if (comptime !supported) return error.DriverFailed;
    const count, const status = switch (comptime builtin.os.tag) {
        .linux => blk: {
            const count = linux.read(fd, buffer.ptr, buffer.len);
            break :blk .{ count, linux.errno(count) };
        },
        .macos => blk: {
            const count = std.c.read(fd, buffer.ptr, buffer.len);
            break :blk .{ count, posix.errno(count) };
        },
        else => unreachable,
    };
    return switch (status) {
        .SUCCESS => if (count == 0) .end else .{ .bytes = @intCast(count) },
        .INTR, .AGAIN => .again,
        .IO => .end, // Linux PTY master when the final slave is closed.
        else => error.DriverFailed,
    };
}

pub fn write(fd: posix.fd_t, bytes: []const u8) Error!Transfer {
    if (comptime !supported) return error.DriverFailed;
    const count, const status = switch (comptime builtin.os.tag) {
        .linux => blk: {
            const count = linux.write(fd, bytes.ptr, bytes.len);
            break :blk .{ count, linux.errno(count) };
        },
        .macos => blk: {
            const count = std.c.write(fd, bytes.ptr, bytes.len);
            break :blk .{ count, posix.errno(count) };
        },
        else => unreachable,
    };
    return switch (status) {
        .SUCCESS => if (count == 0) .end else .{ .bytes = @intCast(count) },
        .INTR, .AGAIN => .again,
        else => error.DriverFailed,
    };
}

pub fn foreground(fd: posix.fd_t) Error!posix.pid_t {
    if (comptime !supported) return error.DriverFailed;
    var pid: posix.pid_t = 0;
    const request = if (comptime builtin.os.tag == .linux) linux.T.IOCGPGRP else darwin.foreground;
    if (control(fd, request, @intFromPtr(&pid)) != .SUCCESS or pid <= 0) return error.ChildIdentityMismatch;
    return pid;
}

pub fn resize(fd: posix.fd_t, size: terminal.Size) Error!void {
    if (comptime !supported) return error.DriverFailed;
    var dimensions: posix.winsize = .{ .row = size.rows, .col = size.cols, .xpixel = 0, .ypixel = 0 };
    const request = if (comptime builtin.os.tag == .linux) linux.T.IOCSWINSZ else darwin.set_size;
    if (control(fd, request, @intFromPtr(&dimensions)) != .SUCCESS) return error.DriverFailed;
}

pub fn control(fd: posix.fd_t, request: u32, argument: usize) posix.E {
    return switch (comptime builtin.os.tag) {
        .linux => linux.errno(linux.ioctl(fd, request, argument)),
        .macos => posix.errno(darwin.ioctl(fd, request, argument)),
        else => .NOSYS,
    };
}
