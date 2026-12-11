//! Mode and owner updates through metadata-only file descriptors.
const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const HostError = kernel.HostError;

pub const Change = union(enum) {
    mode: u12,
    owner: struct { uid: ?u32, gid: ?u32 },
};

pub const Port = struct {
    context: ?*anyopaque,
    open: *const fn (?*anyopaque, Io, Dir, [:0]const u8) HostError!File,
    stat: *const fn (?*anyopaque, Io, File) HostError!metadata.Info,
    apply: *const fn (?*anyopaque, Io, File, Change) HostError!void,
    sync: *const fn (?*anyopaque, Io, Dir, File) HostError!void,

    pub const native: Port = .{
        .context = null,
        .open = openNative,
        .stat = statNative,
        .apply = applyNative,
        .sync = syncNative,
    };
};

pub fn ownerId(value: i64) HostError!?u32 {
    if (value == -1) return null;
    if (value < 0 or value >= std.math.maxInt(u32)) return error.InvalidResource;
    return @intCast(value);
}

fn openNative(_: ?*anyopaque, io: Io, parent: Dir, leaf: [:0]const u8) HostError!File {
    const flags: std.posix.O = switch (comptime builtin.os.tag) {
        .linux => .{ .PATH = true, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true },
        .macos => .{ .EVTONLY = true, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true },
        else => return error.HostUnavailable,
    };
    try io.checkCancel();
    const fd = std.posix.openatZ(parent.handle, leaf, flags, 0) catch |err| retry: {
        if (comptime builtin.os.tag == .macos) {
            // Darwin still enforces an access mode with O_EVTONLY. A write-only
            // file can be pinned without acquiring read access to its contents.
            if (err == error.AccessDenied) {
                var writable = flags;
                writable.ACCMODE = .WRONLY;
                break :retry std.posix.openatZ(parent.handle, leaf, writable, 0) catch |reason| return openError(reason);
            }
        }
        return openError(err);
    };
    return .{ .handle = fd, .flags = .{ .nonblocking = true } };
}

fn openError(err: std.posix.OpenError) HostError {
    return switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir, error.NotDir => error.PermissionDenied,
        else => publication.ioError(err),
    };
}

fn statNative(_: ?*anyopaque, io: Io, file: File) HostError!metadata.Info {
    return metadata.describeFile(io, file);
}

fn applyNative(_: ?*anyopaque, io: Io, file: File, change: Change) HostError!void {
    if (change == .owner) {
        // The raw ABI reserves all-ones as the unchanged sentinel.
        if (change.owner.uid == std.math.maxInt(u32) or change.owner.gid == std.math.maxInt(u32))
            return error.InvalidResource;
    }
    while (true) {
        try io.checkCancel();
        const result = switch (comptime builtin.os.tag) {
            .linux => blk: {
                const linux = std.os.linux;
                const rc = switch (change) {
                    .mode => |mode| linux.fchmodat2(file.handle, "", mode, linux.AT.EMPTY_PATH),
                    .owner => |owner| linux.fchownat(file.handle, "", owner.uid orelse std.math.maxInt(u32), owner.gid orelse std.math.maxInt(u32), linux.AT.EMPTY_PATH),
                };
                break :blk linux.errno(rc);
            },
            .macos => blk: {
                const rc = switch (change) {
                    .mode => |mode| std.c.fchmod(file.handle, mode),
                    .owner => |owner| std.c.fchown(file.handle, owner.uid orelse std.math.maxInt(u32), owner.gid orelse std.math.maxInt(u32)),
                };
                break :blk std.posix.errno(rc);
            },
            else => return error.HostUnavailable,
        };
        switch (result) {
            .SUCCESS => return,
            .INTR => continue,
            .ACCES, .PERM, .ROFS => return error.PermissionDenied,
            else => return error.HostUnavailable,
        }
    }
}

fn syncNative(_: ?*anyopaque, io: Io, parent: Dir, file: File) HostError!void {
    while (true) {
        try io.checkCancel();
        const result = switch (comptime builtin.os.tag) {
            // O_PATH cannot fsync. The caller checked that parent and file are
            // on the same filesystem before allowing the metadata mutation.
            .linux => std.os.linux.errno(std.os.linux.syncfs(parent.handle)),
            .macos => std.posix.errno(std.c.fsync(file.handle)),
            else => return error.HostUnavailable,
        };
        switch (result) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.HostUnavailable,
        }
    }
}
