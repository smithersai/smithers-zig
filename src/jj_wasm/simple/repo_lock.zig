// SPDX-License-Identifier: Apache-2.0
//! Nonblocking native Jujutsu advisory locks on pinned metadata directories.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = Io.Cancelable || error{ RepositoryBusy, UnsafeLock, FileLockUnavailable, FileLockFailed };
pub const Kind = enum {
    working_copy,
    operation_heads,

    fn name(kind: Kind) []const u8 {
        return switch (kind) {
            .working_copy => "working_copy.lock",
            .operation_heads => "lock",
        };
    }
};

pub const Open = struct {
    context: ?*anyopaque = null,
    /// Open the fixed basename for writing without truncating or following links.
    file: *const fn (?*anyopaque, Io, Dir, Kind) Error!File = openLock,
};

pub const Lock = struct {
    io: Io,
    file: File,
    directory: Dir,
    kind: Kind,

    /// The caller pins the working-copy state directory or the heads directory.
    pub fn acquire(io: Io, dir: Dir, kind: Kind, opener: Open) Error!Lock {
        const name = kind.name();
        for (0..16) |_| {
            try io.checkCancel();
            const named = if (dir.statFile(io, name, .{ .follow_symlinks = false })) |stat| optional: {
                try regular(stat);
                break :optional @as(?File.Stat, stat);
            } else |err| switch (err) {
                error.FileNotFound => null,
                else => return mapError(err),
            };

            const file = try opener.file(opener.context, io, dir, kind);
            var keep = false;
            defer if (!keep) file.close(io);
            if (!try lockNamed(io, dir, name, file, named)) continue;
            keep = true;
            return .{ .io = io, .file = file, .directory = dir, .kind = kind };
        }
        return error.RepositoryBusy;
    }

    pub fn release(lock: *Lock) void {
        const io = lock.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        defer {
            lock.file.close(io);
            lock.* = undefined;
        }
        lock.unlink() catch |err| std.log.warn("Jujutsu {s} lock release failed: {t}", .{ lock.kind.name(), err });
    }

    fn unlink(lock: Lock) Error!void {
        const name = lock.kind.name();
        const pinned = lock.file.stat(lock.io) catch |err| return mapError(err);
        if (pinned.nlink == 0) return;
        try regular(pinned);
        const named = lock.directory.statFile(lock.io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return mapError(err),
        };
        try regular(named);
        if (pinned.inode != named.inode) return error.UnsafeLock;
        // Remove the lock name while still holding flock, as native Jujutsu
        // does. The WASI backend acquires by exclusive file creation.
        lock.directory.deleteFile(lock.io, name) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return mapError(err),
        };
    }
};

fn regular(stat: File.Stat) Error!void {
    if (stat.kind != .file or stat.nlink != 1) return error.UnsafeLock;
}

fn lockNamed(io: Io, dir: Dir, name: []const u8, file: File, initial: ?File.Stat) Error!bool {
    const opened = file.stat(io) catch |err| return mapError(err);
    if (opened.nlink == 0) return false;
    try regular(opened);
    if (initial) |prior| if (prior.inode != opened.inode) return false;
    if (!(file.tryLock(io, .exclusive) catch |err| return mapError(err))) return error.RepositoryBusy;
    const pinned = file.stat(io) catch |err| return mapError(err);
    if (pinned.nlink == 0) return false;
    try regular(pinned);
    const named = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return mapError(err),
    };
    try regular(named);
    if (pinned.inode != named.inode) return false;
    try io.checkCancel();
    return true;
}

fn openLock(_: ?*anyopaque, io: Io, dir: Dir, kind: Kind) Error!File {
    try io.checkCancel();
    switch (comptime builtin.os.tag) {
        .linux, .macos => {},
        else => return error.FileLockUnavailable,
    }
    const fd = std.posix.openat(dir.handle, kind.name(), .{
        .ACCMODE = .RDWR,
        .CREAT = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .NOCTTY = true,
    }, 0o600) catch |err| return mapError(err);
    return .{ .handle = fd, .flags = .{ .nonblocking = true } };
}

fn mapError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.FileLocksUnsupported => error.FileLockUnavailable,
        error.SymLinkLoop, error.IsDir, error.NotDir, error.WouldBlock => error.UnsafeLock,
        else => error.FileLockFailed,
    };
}

test "native Jujutsu lock shares the pinned filename and refuses another owner" {
    const io = std.testing.io;
    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    const dir = fixture.dir;
    {
        var lease = try Lock.acquire(io, dir, .working_copy, .{});
        defer lease.release();
        try std.testing.expectError(error.RepositoryBusy, Lock.acquire(io, dir, .working_copy, .{}));
        var head_lease = try Lock.acquire(io, dir, .operation_heads, .{});
        defer head_lease.release();
    }
    try std.testing.expectError(error.FileNotFound, dir.statFile(io, "working_copy.lock", .{ .follow_symlinks = false }));
    try std.testing.expectError(error.FileNotFound, dir.statFile(io, "lock", .{ .follow_symlinks = false }));
    var again = try Lock.acquire(io, dir, .working_copy, .{});
    defer again.release();
    const stat = try dir.statFile(io, "working_copy.lock", .{ .follow_symlinks = false });
    try std.testing.expectEqual(.file, stat.kind);
}

test "Jujutsu metadata lock does not follow or truncate a foreign file" {
    const io = std.testing.io;
    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    const dir = fixture.dir;
    try dir.writeFile(io, .{ .sub_path = "protected", .data = "sentinel" });
    try dir.symLink(io, "protected", "lock", .{});
    try std.testing.expectError(error.UnsafeLock, Lock.acquire(io, dir, .operation_heads, .{}));
    try dir.deleteFile(io, "lock");
    try dir.hardLink("protected", dir, "lock", io, .{});
    try std.testing.expectError(error.UnsafeLock, Lock.acquire(io, dir, .operation_heads, .{}));
    try std.testing.expectEqual(@as(u64, 8), (try dir.statFile(io, "protected", .{})).size);
}
