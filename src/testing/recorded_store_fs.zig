//! Scoped filesystem primitives for the recorded fixture writer.
const std = @import("std");
const builtin = @import("builtin");
const file = @import("recorded_file.zig");
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = file.Error || Io.RandomSecureError || error{
    FixtureLocked,
    FixtureLockUncertain,
    FixtureWriteFailed,
    FixtureCommitUncertain,
    FixtureAtomicRenameUnsupported,
    FixtureClosed,
};

pub const Move = enum { no_replace, exchange };
pub const Operations = struct {
    context: ?*anyopaque = null,
    sync: *const fn (?*anyopaque, Io, Dir) Error!void = nativeSync,
    /// A failure leaves both names in place. Both paths are single components.
    move: *const fn (?*anyopaque, Io, Dir, []const u8, Dir, []const u8, Move) Error!void = nativeMove,
    write: *const fn (?*anyopaque, Io, File, []const u8, u64) Error!void = nativeWrite,
};

pub const ScopeDir = struct { dir: Dir, stat: File.Stat };

pub fn optionalStat(io: Io, dir: Dir, name: []const u8) Error!?File.Stat {
    return dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        error.Canceled => error.Canceled,
        else => error.FixtureReadFailed,
    };
}

pub fn checkFile(io: Io, dir: Dir, name: []const u8, expected: ?File.Stat) Error!void {
    const found = try optionalStat(io, dir, name);
    if (expected) |stat| {
        if (!file.sameFile(stat, found orelse return error.FixtureChanged)) return error.FixtureChanged;
    } else if (found != null) return error.FixtureChanged;
}

fn sameDirectory(a: File.Stat, b: File.Stat) bool {
    return b.kind == .directory and a.inode == b.inode and b.permissions.toMode() & 0o077 == 0;
}

pub fn checkDirectory(io: Io, parent: Dir, name: []const u8, expected: ScopeDir) Error!void {
    const found = try optionalStat(io, parent, name) orelse return error.FixtureChanged;
    if (!sameDirectory(expected.stat, found)) return error.FixtureChanged;
}

pub fn createPrivate(io: Io, parent: Dir, name: []const u8) Error!ScopeDir {
    parent.createDir(io, name, Dir.Permissions.fromMode(0o700)) catch |err| switch (err) {
        error.PathAlreadyExists => return error.FixtureLocked,
        error.Canceled => return error.Canceled,
        else => return error.FixtureWriteFailed,
    };
    const entry = try optionalStat(io, parent, name) orelse return error.FixtureChanged;
    if (entry.kind != .directory or entry.permissions.toMode() & 0o077 != 0) return error.UnsafeFixturePath;
    errdefer {
        removeDirectory(io, parent, name, entry) catch |err| {
            std.log.warn("recorded fixture private directory cleanup failed with {s}", .{@errorName(err)});
        };
    }
    const dir = parent.openDir(io, name, .{ .follow_symlinks = false }) catch return error.FixtureWriteFailed;
    errdefer dir.close(io);
    const actual = dir.stat(io) catch return error.FixtureWriteFailed;
    if (!sameDirectory(entry, actual)) return error.FixtureChanged;
    const pinned: ScopeDir = .{ .dir = dir, .stat = entry };
    try checkDirectory(io, parent, name, pinned);
    return pinned;
}

pub fn removeDirectory(io: Io, parent: Dir, name: []const u8, stat: File.Stat) Error!void {
    const actual = try optionalStat(io, parent, name) orelse return error.FixtureChanged;
    if (!sameDirectory(stat, actual)) return error.FixtureChanged;
    parent.deleteDir(io, name) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        else => error.FixtureWriteFailed,
    };
}

pub fn removeFile(io: Io, dir: Dir, name: []const u8, stat: File.Stat) Error!void {
    try checkFile(io, dir, name, stat);
    dir.deleteFile(io, name) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        else => error.FixtureWriteFailed,
    };
}

pub fn statFile(io: Io, fd: File) Error!File.Stat {
    const stat = fd.stat(io) catch |err| return if (err == error.Canceled) error.Canceled else error.FixtureReadFailed;
    if (stat.kind != .file or stat.nlink != 1) return error.UnsafeFixturePath;
    return stat;
}

pub fn openWriter(io: Io, dir: Dir, name: []const u8, existing: ?File.Stat) Error!File {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedFixtureFilesystem;
    try io.checkCancel();
    try checkFile(io, dir, name, existing);
    const handle = std.posix.openat(dir.handle, name, .{
        .ACCMODE = .RDWR,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .NOCTTY = true,
        .CLOEXEC = true,
        .CREAT = existing == null,
        .EXCL = existing == null,
    }, 0o600) catch |err| switch (err) {
        error.FileNotFound, error.PathAlreadyExists => return error.FixtureChanged,
        error.SymLinkLoop => return error.UnsafeFixturePath,
        else => return error.FixtureWriteFailed,
    };
    const opened: File = .{ .handle = handle, .flags = .{ .nonblocking = true } };
    errdefer opened.close(io);
    const current = try statFile(io, opened);
    if (existing) |expected| {
        if (!file.sameFile(expected, current)) return error.FixtureChanged;
    } else if (current.size != 0) return error.FixtureChanged;
    try checkFile(io, dir, name, current);
    return opened;
}

pub fn sameMoved(expected: File.Stat, actual: File.Stat) bool {
    return expected.inode == actual.inode and actual.kind == .file and actual.nlink == 1 and
        expected.size == actual.size and expected.permissions.toMode() == actual.permissions.toMode() and
        expected.mtime.nanoseconds == actual.mtime.nanoseconds;
}

fn nativeWrite(_: ?*anyopaque, io: Io, fd: File, bytes: []const u8, offset: u64) Error!void {
    var written: usize = 0;
    while (written < bytes.len) {
        const n = fd.writePositional(io, &.{bytes[written..]}, offset + written) catch |err|
            return if (err == error.Canceled) error.Canceled else error.FixtureWriteFailed;
        if (n == 0) return error.FixtureWriteFailed;
        written += n;
    }
}

fn nativeSync(_: ?*anyopaque, io: Io, dir: Dir) Error!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedFixtureFilesystem;
    const descriptor = dir.openDir(io, ".", .{ .iterate = true, .access_sub_paths = false, .follow_symlinks = false }) catch return error.FixtureWriteFailed;
    defer descriptor.close(io);
    while (true) {
        try io.checkCancel();
        switch (std.posix.errno(std.posix.system.fsync(descriptor.handle))) {
            .SUCCESS => return,
            .INTR => continue,
            .INVAL, .OPNOTSUPP, .NOSYS => return error.UnsupportedFixtureFilesystem,
            else => return error.FixtureWriteFailed,
        }
    }
}

fn nativeMove(_: ?*anyopaque, io: Io, from: Dir, source: []const u8, to: Dir, target: []const u8, move: Move) Error!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedFixtureFilesystem;
    const source_z = std.posix.toPosixPath(source) catch return error.InvalidFixturePath;
    const target_z = std.posix.toPosixPath(target) catch return error.InvalidFixturePath;
    while (true) {
        try io.checkCancel();
        const errno = switch (comptime builtin.os.tag) {
            .linux => std.os.linux.errno(std.os.linux.renameat2(from.handle, &source_z, to.handle, &target_z, .{
                .NOREPLACE = move == .no_replace,
                .EXCHANGE = move == .exchange,
            })),
            .macos => std.posix.errno(std.c.renameatx_np(from.handle, &source_z, to.handle, &target_z, .{
                .EXCL = move == .no_replace,
                .SWAP = move == .exchange,
            })),
            else => unreachable,
        };
        switch (errno) {
            .SUCCESS => return,
            .INTR => continue,
            .EXIST, .NOTEMPTY, .NOENT, .ISDIR, .NOTDIR => return error.FixtureChanged,
            .INVAL, .NOSYS, .OPNOTSUPP, .XDEV => return error.FixtureAtomicRenameUnsupported,
            else => return error.FixtureWriteFailed,
        }
    }
}
