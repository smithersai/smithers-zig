// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const Error = Io.Cancelable || error{ UnsupportedPlatform, Missing, UnsafePath, StatFailed };

pub const Stat = struct {
    device: u64,
    mount: u64,
    inode: u64,
    links: u64,
    size: u64,
    mode: u32,
    kind: Io.File.Kind,
    mtime_ns: i128,
    ctime_ns: i128,
};

pub const Reader = struct {
    context: ?*anyopaque = null,
    /// `name` is one directory component, or null to stat the descriptor.
    /// Implementations must stat links themselves and never follow them.
    stat: *const fn (?*anyopaque, Io, Io.File.Handle, ?[]const u8) Error!Stat = nativeStat,
};

fn nativeStat(_: ?*anyopaque, io: Io, fd: Io.File.Handle, name: ?[]const u8) Error!Stat {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    const path = if (name) |value| std.posix.toPosixPath(value) catch return error.UnsafePath else null;
    while (true) {
        try io.checkCancel();
        switch (comptime builtin.os.tag) {
            .linux => {
                const linux = std.os.linux;
                const fields: linux.STATX = .{
                    .TYPE = true,
                    .MODE = true,
                    .NLINK = true,
                    .MTIME = true,
                    .CTIME = true,
                    .INO = true,
                    .SIZE = true,
                    .MNT_ID = true,
                };
                const flags = linux.AT.SYMLINK_NOFOLLOW | linux.AT.NO_AUTOMOUNT |
                    (if (path == null) @as(u32, linux.AT.EMPTY_PATH) else 0);
                var stat: linux.Statx = undefined;
                const ptr: [*:0]const u8 = if (path) |*value| value else "";
                switch (linux.errno(linux.statx(fd, ptr, flags, fields, &stat))) {
                    .SUCCESS => {
                        const mask: u32 = @bitCast(fields);
                        const actual: u32 = @bitCast(stat.mask);
                        if (actual & mask != mask) return error.UnsupportedPlatform;
                        return .{
                            .device = (@as(u64, stat.dev_major) << 32) | stat.dev_minor,
                            .mount = stat.mnt_id,
                            .inode = stat.ino,
                            .links = stat.nlink,
                            .size = stat.size,
                            .mode = stat.mode,
                            .kind = classify(stat.mode),
                            .mtime_ns = nanos(stat.mtime.sec, stat.mtime.nsec),
                            .ctime_ns = nanos(stat.ctime.sec, stat.ctime.nsec),
                        };
                    },
                    .INTR => continue,
                    .NOENT => return error.Missing,
                    .NOSYS, .OPNOTSUPP => return error.UnsupportedPlatform,
                    .ACCES, .PERM, .NOTDIR, .LOOP, .NAMETOOLONG => return error.UnsafePath,
                    else => return error.StatFailed,
                }
            },
            .macos => {
                var stat: std.c.Stat = undefined;
                const result = if (path) |*value|
                    std.c.fstatat(fd, value, &stat, std.c.AT.SYMLINK_NOFOLLOW)
                else
                    std.c.fstat(fd, &stat);
                switch (std.posix.errno(result)) {
                    .SUCCESS => {
                        if (stat.size < 0) return error.StatFailed;
                        const mtime = stat.mtime();
                        const ctime = stat.ctime();
                        return .{
                            .device = @as(u32, @bitCast(stat.dev)),
                            .mount = 0,
                            .inode = stat.ino,
                            .links = stat.nlink,
                            .size = @intCast(stat.size),
                            .mode = stat.mode,
                            .kind = classify(stat.mode),
                            .mtime_ns = nanos(mtime.sec, mtime.nsec),
                            .ctime_ns = nanos(ctime.sec, ctime.nsec),
                        };
                    },
                    .INTR => continue,
                    .NOENT => return error.Missing,
                    .ACCES, .PERM, .NOTDIR, .LOOP, .NAMETOOLONG => return error.UnsafePath,
                    else => return error.StatFailed,
                }
            },
            else => unreachable,
        }
    }
}

fn nanos(sec: i128, nsec: i128) i128 {
    return sec * std.time.ns_per_s + nsec;
}

fn classify(mode: u32) Io.File.Kind {
    const permissions = std.posix.S;
    return switch (mode & permissions.IFMT) {
        permissions.IFDIR => .directory,
        permissions.IFREG => .file,
        permissions.IFLNK => .sym_link,
        else => .unknown,
    };
}
