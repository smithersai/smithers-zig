//! Acquire a clone master and its exact slave using native POSIX PTY APIs.
const std = @import("std");
const builtin = @import("builtin");
const metadata = @import("metadata.zig");
const pty = @import("terminal_pty_posix.zig");
const Error = @import("terminal.zig").Error;

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const posix = std.posix;
const linux = std.os.linux;
const c = std.c;

const Darwin = struct {
    // Darwin SDK <sys/ttycom.h>.
    const grant = 0x20007454;
    const unlock = 0x20007452;
};

pub const SlaveIdentity = struct {
    filesystem: metadata.Identity,
    device: u64,
};

pub const Acquired = struct {
    master: File,
    slave: File,
    identity: SlaveIdentity,
};

pub fn acquire(io: Io) Error!Acquired {
    if (comptime !pty.supported) return error.DriverFailed;
    try io.checkCancel();
    const dev = Dir.openDirAbsolute(io, "/dev", .{ .follow_symlinks = false }) catch |err| return map(err);
    defer dev.close(io);
    const filesystem = try deviceRoot(io, dev);
    return switch (comptime builtin.os.tag) {
        .linux => acquireLinux(io, dev, filesystem),
        .macos => acquireDarwin(io, dev, filesystem),
        else => error.DriverFailed,
    };
}

fn acquireLinux(io: Io, dev: Dir, dev_filesystem: u64) Error!Acquired {
    const pts = dev.openDir(io, "pts", .{ .follow_symlinks = false }) catch |err| return map(err);
    defer pts.close(io);
    const filesystem = try deviceRoot(io, pts);
    const path = try namedEntry(io, dev, "ptmx");
    const parent, const clone = switch (path.kind) {
        .character_device => .{ dev, path },
        .sym_link => blk: {
            var buffer: [32]u8 = undefined;
            const length = dev.readLink(io, "ptmx", &buffer) catch |err| return map(err);
            if (!linuxCloneAlias(buffer[0..length])) return error.DriverFailed;
            // Open the canonical clone through the held devpts directory.
            // The symlink itself is never traversed.
            break :blk .{ pts, try namedDevice(io, pts, "ptmx") };
        },
        else => return error.DriverFailed,
    };
    // Linux uses character device 5:2 for both the legacy clone and devpts.
    if (clone.rdev != 0x502 or (clone.identity.device != filesystem and clone.identity.device != dev_filesystem))
        return error.DriverFailed;
    const master = try openDevice(io, parent, "ptmx");
    errdefer master.close(io);
    if (!sameDevice(clone, try describe(io, master))) return error.DriverFailed;
    try pty.verifyMaster(master.handle);
    const unlocked: c_int = 0;
    try control(io, master.handle, linux.T.IOCSPTLCK, @intFromPtr(&unlocked));

    // The kernel opens the peer of this exact master with the supplied
    // flags, eliminating any need to open a pathname for the Linux slave.
    const flags: linux.O = .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOCTTY = true, .NONBLOCK = true };
    const slave = while (true) {
        try io.checkCancel();
        const fd = linux.ioctl(master.handle, linux.T.IOCGPTPEER, @as(u32, @bitCast(flags)));
        switch (linux.errno(fd)) {
            .SUCCESS => break try adopt(io, @intCast(fd)),
            .INTR => continue,
            else => |err| return classify(err),
        }
    };
    errdefer slave.close(io);
    const info = try ownerSlave(io, slave, filesystem);
    return .{ .master = master, .slave = try makeBlocking(io, slave), .identity = identity(info) };
}

fn acquireDarwin(io: Io, dev: Dir, filesystem: u64) Error!Acquired {
    const clone = try namedDevice(io, dev, "ptmx");
    if (clone.identity.device != filesystem) return error.DriverFailed;
    const master = try openDevice(io, dev, "ptmx");
    errdefer master.close(io);
    const cloned = try describe(io, master);
    // Darwin clones retain the device vnode identity and change its minor.
    if (!std.meta.eql(clone.identity, cloned.identity) or clone.rdev >> 24 != cloned.rdev >> 24)
        return error.DriverFailed;
    try pty.verifyMaster(master.handle);
    try control(io, master.handle, Darwin.grant, 0);
    try control(io, master.handle, Darwin.unlock, 0);

    var raw: [128]u8 = @splat(0);
    try control(io, master.handle, pty.darwin.master_name, @intFromPtr(&raw));
    const length = std.mem.findScalar(u8, &raw, 0) orelse return error.DriverFailed;
    const leaf = try darwinSlave(raw[0..length :0]);
    const minor = std.fmt.parseInt(u32, leaf[4..], 10) catch return error.DriverFailed;
    if (cloned.rdev & 0x00ff_ffff != minor) return error.DriverFailed;
    const named = try namedDevice(io, dev, leaf);
    if (named.identity.device != filesystem or named.rdev & 0x00ff_ffff != minor) return error.DriverFailed;
    const slave = try openDevice(io, dev, leaf);
    errdefer slave.close(io);
    const info = try ownerSlave(io, slave, filesystem);
    if (!sameDevice(named, info) or !sameDevice(info, try namedDevice(io, dev, leaf))) return error.DriverFailed;
    return .{ .master = master, .slave = try makeBlocking(io, slave), .identity = identity(info) };
}

fn linuxCloneAlias(path: []const u8) bool {
    return std.mem.eql(u8, path, "pts/ptmx") or std.mem.eql(u8, path, "/dev/pts/ptmx");
}

fn darwinSlave(path: [:0]const u8) Error![:0]const u8 {
    const prefix = "/dev/ttys";
    if (path.len != prefix.len + 3 or !std.mem.startsWith(u8, path, prefix)) return error.DriverFailed;
    for (path[prefix.len..]) |digit| if (!std.ascii.isDigit(digit)) return error.DriverFailed;
    return path["/dev/".len.. :0];
}

fn openDevice(io: Io, directory: Dir, name: [:0]const u8) Error!File {
    try io.checkCancel();
    const fd = posix.openat(directory.handle, name, .{
        .ACCMODE = .RDWR,
        .NOCTTY = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
        .NONBLOCK = true,
    }, 0) catch |err| return map(err);
    return adopt(io, fd);
}

fn adopt(io: Io, fd: posix.fd_t) Error!File {
    const file: File = .{ .handle = fd, .flags = .{ .nonblocking = true } };
    if (fd >= 3) return file;
    defer file.close(io);
    return pty.duplicate(fd);
}

fn makeBlocking(io: Io, slave: File) Error!File {
    // The slave is opened nonblocking so acquisition cannot wait on a tty.
    // A host process that later inherits it receives ordinary blocking I/O.
    const flags: posix.O = .{ .ACCMODE = .RDWR };
    while (true) {
        try io.checkCancel();
        const reason = switch (comptime builtin.os.tag) {
            .linux => linux.errno(linux.fcntl(slave.handle, linux.F.SETFL, @as(u32, @bitCast(flags)))),
            .macos => posix.errno(c.fcntl(slave.handle, c.F.SETFL, @as(c_int, @bitCast(flags)))),
            else => unreachable,
        };
        switch (reason) {
            .SUCCESS => return .{ .handle = slave.handle, .flags = .{ .nonblocking = false } },
            .INTR => continue,
            else => return classify(reason),
        }
    }
}

fn deviceRoot(io: Io, dir: Dir) Error!u64 {
    const file: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    const info = metadata.describeFile(io, file) catch |err| return map(err);
    if (info.kind != .directory or info.uid != 0 or info.mode & 0o022 != 0) return error.DriverFailed;
    return info.identity.device;
}

fn namedDevice(io: Io, dir: Dir, name: [:0]const u8) Error!metadata.Info {
    const info = try namedEntry(io, dir, name);
    if (info.kind != .character_device) return error.DriverFailed;
    return info;
}

fn namedEntry(io: Io, dir: Dir, name: [:0]const u8) Error!metadata.Info {
    const probe = metadata.Probe.native;
    return (probe.stat(probe.context, io, dir, name) catch |err| return map(err)) orelse error.DriverFailed;
}

fn describe(io: Io, file: File) Error!metadata.Info {
    const info = metadata.describeFile(io, file) catch |err| return map(err);
    if (info.kind != .character_device) return error.DriverFailed;
    return info;
}

fn ownerSlave(io: Io, file: File, filesystem: u64) Error!metadata.Info {
    const info = try describe(io, file);
    const uid = switch (comptime builtin.os.tag) {
        .linux => linux.geteuid(),
        .macos => c.geteuid(),
        else => unreachable,
    };
    if (info.identity.device != filesystem or info.uid != uid or info.mode & 0o607 != 0o600 or info.nlink != 1)
        return error.DriverFailed;
    return info;
}

fn sameDevice(expected: metadata.Info, current: metadata.Info) bool {
    return expected.kind == current.kind and std.meta.eql(expected.identity, current.identity) and expected.rdev == current.rdev;
}

fn identity(info: metadata.Info) SlaveIdentity {
    return .{ .filesystem = info.identity, .device = info.rdev };
}

fn control(io: Io, fd: posix.fd_t, request: u32, argument: usize) Error!void {
    while (true) {
        try io.checkCancel();
        switch (pty.control(fd, request, argument)) {
            .SUCCESS => return,
            .INTR => continue,
            else => |err| return classify(err),
        }
    }
}

fn classify(reason: posix.E) Error {
    return switch (reason) {
        .ACCES, .PERM => error.PermissionDenied,
        .MFILE, .NFILE, .AGAIN, .NOMEM, .NOSPC => error.ResourceLimit,
        else => error.DriverFailed,
    };
}

fn map(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.AccessDenied, error.PermissionDenied => error.PermissionDenied,
        error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources => error.ResourceLimit,
        else => error.DriverFailed,
    };
}

test "Darwin PTY creation admits only an exact kernel slave name" {
    try std.testing.expectEqualStrings("ttys123", try darwinSlave("/dev/ttys123"));
    try std.testing.expectError(error.DriverFailed, darwinSlave("/dev/tty"));
    try std.testing.expectError(error.DriverFailed, darwinSlave("/dev/ttysx23"));
    try std.testing.expectError(error.DriverFailed, darwinSlave("/tmp/ttys123"));
    try std.testing.expectError(error.DriverFailed, darwinSlave("/dev/ttys/12"));
}

test "Linux PTY creation accepts only canonical devpts clone aliases" {
    try std.testing.expect(linuxCloneAlias("pts/ptmx"));
    try std.testing.expect(linuxCloneAlias("/dev/pts/ptmx"));
    try std.testing.expect(!linuxCloneAlias("../pts/ptmx"));
    try std.testing.expect(!linuxCloneAlias("/tmp/ptmx"));
}
