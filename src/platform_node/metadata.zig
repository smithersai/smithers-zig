//! Descriptor-relative metadata with the native fields used by Effect FileSystem.
const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("../kernel.zig");

const Io = std.Io;
const Dir = Io.Dir;
const HostError = kernel.HostError;

pub const Identity = struct { device: u64, inode: u64 };
pub const Info = struct {
    identity: Identity,
    kind: Io.File.Kind,
    mode: u16,
    nlink: u64,
    uid: u32,
    gid: u32,
    rdev: u64,
    size: u64,
    block_size: u32,
    blocks: u64,
    atime_ns: i96,
    mtime_ns: i96,
    ctime_ns: i96,
    birthtime_ns: ?i96,
};

pub const Probe = struct {
    context: ?*anyopaque,
    /// Measures a single directory-relative entry without following its leaf.
    stat: *const fn (?*anyopaque, Io, Dir, [:0]const u8) HostError!?Info,
    spelling: *const fn (?*anyopaque, Io, Dir, [:0]const u8, Identity, Identity, []u8) HostError![]const u8,

    pub const native: Probe = .{ .context = null, .stat = measure, .spelling = onDiskName };
};

fn measure(_: ?*anyopaque, io: Io, dir: Dir, leaf: [:0]const u8) HostError!?Info {
    return collect(io, dir.handle, leaf);
}

pub fn describeFile(io: Io, file: Io.File) HostError!Info {
    return (try collect(io, file.handle, null)) orelse error.HostUnavailable;
}

fn collect(io: Io, handle: Io.File.Handle, leaf: ?[:0]const u8) HostError!?Info {
    while (true) {
        try io.checkCancel();
        switch (comptime builtin.os.tag) {
            .linux => {
                const linux = std.os.linux;
                var stat: linux.Statx = undefined;
                const needed = @as(u32, @bitCast(linux.STATX.BASIC_STATS));
                const wanted: linux.STATX = @bitCast(needed | @as(u32, @bitCast(linux.STATX{ .BTIME = true })));
                const flags = linux.AT.SYMLINK_NOFOLLOW | linux.AT.NO_AUTOMOUNT |
                    @as(u32, if (leaf == null) linux.AT.EMPTY_PATH else 0);
                switch (linux.errno(linux.statx(handle, leaf orelse "", flags, wanted, &stat))) {
                    .SUCCESS => {},
                    .NOENT => return null,
                    .INTR => continue,
                    else => |err| return classify(err),
                }
                if (@as(u32, @bitCast(stat.mask)) & needed != needed) return error.HostUnavailable;
                return .{
                    .identity = .{ .device = linuxDevice(stat.dev_major, stat.dev_minor), .inode = stat.ino },
                    .kind = kind(stat.mode),
                    .mode = stat.mode,
                    .nlink = stat.nlink,
                    .uid = stat.uid,
                    .gid = stat.gid,
                    .rdev = linuxDevice(stat.rdev_major, stat.rdev_minor),
                    .size = stat.size,
                    .block_size = stat.blksize,
                    .blocks = stat.blocks,
                    .atime_ns = nanos(stat.atime.sec, stat.atime.nsec),
                    .mtime_ns = nanos(stat.mtime.sec, stat.mtime.nsec),
                    .ctime_ns = nanos(stat.ctime.sec, stat.ctime.nsec),
                    .birthtime_ns = if (stat.mask.BTIME) nanos(stat.btime.sec, stat.btime.nsec) else null,
                };
            },
            .macos => {
                var stat: std.c.Stat = undefined;
                const result = if (leaf) |name|
                    std.c.fstatat(handle, name, &stat, std.c.AT.SYMLINK_NOFOLLOW)
                else
                    std.c.fstat(handle, &stat);
                switch (std.posix.errno(result)) {
                    .SUCCESS => {},
                    .NOENT => return null,
                    .INTR => continue,
                    else => |err| return classify(err),
                }
                return .{
                    .identity = .{ .device = @as(u32, @bitCast(stat.dev)), .inode = stat.ino },
                    .kind = kind(stat.mode),
                    .mode = stat.mode,
                    .nlink = stat.nlink,
                    .uid = stat.uid,
                    .gid = stat.gid,
                    .rdev = @as(u32, @bitCast(stat.rdev)),
                    .size = std.math.cast(u64, stat.size) orelse return error.HostUnavailable,
                    .block_size = std.math.cast(u32, stat.blksize) orelse return error.HostUnavailable,
                    .blocks = std.math.cast(u64, stat.blocks) orelse return error.HostUnavailable,
                    .atime_ns = nanos(stat.atimespec.sec, stat.atimespec.nsec),
                    .mtime_ns = nanos(stat.mtimespec.sec, stat.mtimespec.nsec),
                    .ctime_ns = nanos(stat.ctimespec.sec, stat.ctimespec.nsec),
                    .birthtime_ns = nanos(stat.birthtimespec.sec, stat.birthtimespec.nsec),
                };
            },
            else => return error.HostUnavailable,
        }
    }
}

fn nanos(seconds: i96, fraction: i96) i96 {
    return seconds * std.time.ns_per_s + fraction;
}

fn kind(mode: u16) Io.File.Kind {
    const flags = std.posix.S;
    return switch (mode & flags.IFMT) {
        flags.IFREG => .file,
        flags.IFDIR => .directory,
        flags.IFLNK => .sym_link,
        flags.IFIFO => .named_pipe,
        flags.IFSOCK => .unix_domain_socket,
        flags.IFBLK => .block_device,
        flags.IFCHR => .character_device,
        else => .unknown,
    };
}

fn linuxDevice(major_value: u32, minor_value: u32) u64 {
    const major: u64 = major_value;
    const minor: u64 = minor_value;
    return (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & ~@as(u64, 0xff)) << 12) | ((major & ~@as(u64, 0xfff)) << 32);
}

const AttrList = extern struct {
    count: u16 = 5,
    reserved: u16 = 0,
    common: u32 = 1, // ATTR_CMN_NAME
    volume: u32 = 0,
    dir: u32 = 0,
    file: u32 = 0,
    fork: u32 = 0,
};

extern "c" fn getattrlistat(c_int, [*:0]const u8, *AttrList, [*]u8, usize, c_ulong) c_int;

fn onDiskName(_: ?*anyopaque, io: Io, dir: Dir, leaf: [:0]const u8, parent: Identity, entry: Identity, output: []u8) HostError![]const u8 {
    if (comptime builtin.os.tag != .macos) return leaf;
    // Attribute lookup on a mount point reports the volume name instead.
    if (parent.device != entry.device) return leaf;
    var attrs: AttrList = .{};
    var storage: [1024]u8 align(4) = @splat(0);
    while (true) {
        try io.checkCancel();
        switch (std.posix.errno(getattrlistat(dir.handle, leaf, &attrs, &storage, storage.len, 1))) {
            .SUCCESS => break,
            .INTR => continue,
            .NOENT => return error.PermissionDenied,
            else => |err| return classify(err),
        }
    }
    const endian = builtin.target.cpu.arch.endian();
    const total = std.mem.readInt(u32, storage[0..4], endian);
    const offset = std.mem.readInt(i32, storage[4..8], endian);
    const length = std.mem.readInt(u32, storage[8..12], endian);
    if (total > storage.len or offset < 8 or length == 0) return error.HostUnavailable;
    const start = @as(usize, @intCast(offset)) + 4;
    if (start > total or length > total - start or storage[start + length - 1] != 0) return error.HostUnavailable;
    const name = storage[start..][0 .. length - 1];
    if (name.len > output.len) return error.ResourceLimit;
    @memcpy(output[0..name.len], name);
    return output[0..name.len];
}

fn classify(err: std.posix.E) HostError {
    return switch (err) {
        .ACCES, .PERM, .LOOP, .NOTDIR => error.PermissionDenied,
        .NAMETOOLONG, .OVERFLOW => error.ResourceLimit,
        .NOMEM => error.OutOfMemory,
        else => error.HostUnavailable,
    };
}
