//! Effective-user checks on open platform descriptors.
const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("../kernel.zig");

const Io = std.Io;
const HostError = kernel.HostError;

pub const Directory = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Io.Dir) HostError!void,

    pub const native: Directory = .{ .context = null, .check = checkDirectory };

    fn checkDirectory(_: ?*anyopaque, io: Io, dir: Io.Dir) HostError!void {
        return requireOwner(io, dir.handle);
    }
};

pub const File = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Io.File) HostError!void,

    pub const native: File = .{ .context = null, .check = checkFile };

    fn checkFile(_: ?*anyopaque, io: Io, file: Io.File) HostError!void {
        return requireOwner(io, file.handle);
    }
};

fn requireOwner(io: Io, handle: Io.File.Handle) HostError!void {
    while (true) {
        try io.checkCancel();
        const owned = switch (comptime builtin.os.tag) {
            .linux => blk: {
                const linux = std.os.linux;
                var stat: linux.Statx = undefined;
                switch (linux.errno(linux.statx(handle, "", linux.AT.EMPTY_PATH, .{ .UID = true }, &stat))) {
                    .SUCCESS => break :blk stat.mask.UID and stat.uid == linux.geteuid(),
                    .INTR => continue,
                    else => return error.HostUnavailable,
                }
            },
            .macos => blk: {
                var stat: std.c.Stat = undefined;
                switch (std.posix.errno(std.c.fstat(handle, &stat))) {
                    .SUCCESS => break :blk stat.uid == std.c.geteuid(),
                    .INTR => continue,
                    else => return error.HostUnavailable,
                }
            },
            else => return error.HostUnavailable,
        };
        if (!owned) return error.PermissionDenied;
        return;
    }
}
