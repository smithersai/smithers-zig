//! Shared staging and durability for descriptor-relative host publication.
const std = @import("std");
const kernel = @import("../kernel.zig");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = kernel.HostError || error{ FileChanged, RandomFailed, CleanupFailed, PublicationUncertain };

pub const Entropy = struct {
    context: ?*anyopaque,
    fill: *const fn (?*anyopaque, Io, *[16]u8) (Io.Cancelable || error{RandomFailed})!void,

    pub const system: Entropy = .{ .context = null, .fill = secure };

    fn secure(_: ?*anyopaque, io: Io, buffer: *[16]u8) (Io.Cancelable || error{RandomFailed})!void {
        io.randomSecure(buffer) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.RandomFailed,
        };
    }
};

pub const Observer = struct {
    context: ?*anyopaque,
    failed: *const fn (?*anyopaque, Stage, Error) void,

    pub const Stage = enum { authority, stage, validate, publish, flush, cleanup };
};

pub const DirectorySync = struct {
    context: ?*anyopaque,
    sync: *const fn (?*anyopaque, Io, Dir) kernel.HostError!void,

    pub const native: DirectorySync = .{ .context = null, .sync = syncDir };

    pub fn run(service: DirectorySync, io: Io, dir: Dir) kernel.HostError!void {
        return service.sync(service.context, io, dir);
    }

    fn syncDir(_: ?*anyopaque, io: Io, dir: Dir) kernel.HostError!void {
        const file: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
        file.sync(io) catch |err| return ioError(err);
    }
};

pub const Staged = struct {
    name: [".smithers-".len + 32 + ".tmp".len]u8,
    file: File,
    published: bool = false,

    pub const Validation = struct {
        context: *const anyopaque,
        check: *const fn (*const anyopaque, Io) Error!void,
    };

    pub fn create(dir: Dir, io: Io, leaf: []const u8, entropy: Entropy) Error!Staged {
        return createChecked(dir, io, leaf, entropy, null);
    }

    pub fn createChecked(dir: Dir, io: Io, leaf: []const u8, entropy: Entropy, validation: ?Validation) Error!Staged {
        for (0..16) |_| {
            var random: [16]u8 = undefined;
            try entropy.fill(entropy.context, io, &random);
            const name = ".smithers-".* ++ std.fmt.bytesToHex(random, .lower) ++ ".tmp".*;
            if (std.ascii.eqlIgnoreCase(leaf, &name)) continue;
            if (validation) |guard| try guard.check(guard.context, io);
            const file = dir.createFile(io, &name, .{ .exclusive = true, .read = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return ioError(err),
            };
            return .{ .name = name, .file = file };
        }
        return error.HostUnavailable;
    }

    pub fn prepare(staged: Staged, dir: Dir, io: Io, leaf: []const u8, bytes: []const u8, permissions: File.Permissions, observer: ?Observer) Error!void {
        const initial = staged.file.stat(io) catch |err| return report(observer, .stage, ioError(err));
        if (!regular(initial)) return report(observer, .stage, error.PermissionDenied);
        // Also use the host's name lookup to guard filesystem-specific aliases.
        if (dir.statFile(io, leaf, .{ .follow_symlinks = false })) |destination| {
            if (destination.inode == initial.inode) return report(observer, .stage, error.FileChanged);
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return report(observer, .stage, ioError(err)),
        }
        var written: usize = 0;
        while (written < bytes.len) {
            const count = staged.file.writePositional(io, &.{bytes[written..]}, written) catch |err| return report(observer, .stage, ioError(err));
            if (count == 0) return report(observer, .stage, error.HostUnavailable);
            written += count;
        }
        staged.file.setPermissions(io, permissions) catch |err| return report(observer, .stage, ioError(err));
        staged.file.sync(io) catch |err| return report(observer, .flush, ioError(err));
    }

    pub fn validate(staged: Staged, dir: Dir, io: Io, bytes: []const u8, permissions: File.Permissions) Error!void {
        const held = staged.file.stat(io) catch |err| return ioError(err);
        if (!regular(held) or held.permissions.toMode() & 0o7777 != permissions.toMode() or !try matches(staged.file, io, bytes))
            return error.FileChanged;
        const named = dir.statFile(io, &staged.name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return error.FileChanged,
            else => return ioError(err),
        };
        if (!regular(named) or held.inode != named.inode or held.ctime.nanoseconds != named.ctime.nanoseconds)
            return error.FileChanged;
    }

    /// Caller shields the validation, rename, and flush from interruption.
    pub fn commit(staged: *Staged, dir: Dir, io: Io, leaf: []const u8, sync: DirectorySync, observer: ?Observer) Error!void {
        dir.rename(&staged.name, dir, leaf, io) catch |err| return report(observer, .publish, ioError(err));
        staged.published = true;
        sync.run(io, dir) catch return report(observer, .flush, error.PublicationUncertain);
    }

    pub fn abort(staged: Staged, dir: Dir, io: Io, observer: ?Observer, cause: Error) Error {
        staged.discard(dir, io) catch |err| return report(observer, .cleanup, err);
        return cause;
    }

    pub fn discard(staged: Staged, dir: Dir, io: Io) error{CleanupFailed}!void {
        if (staged.published) return;
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        try staged.cleanup(dir, io);
    }

    fn cleanup(staged: Staged, dir: Dir, io: Io) error{CleanupFailed}!void {
        const held = staged.file.stat(io) catch return error.CleanupFailed;
        const current = dir.statFile(io, &staged.name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return error.CleanupFailed,
        };
        if (!regular(current) or current.inode != held.inode) return error.CleanupFailed;
        dir.deleteFile(io, &staged.name) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return error.CleanupFailed,
        };
    }
};

pub fn report(observer: ?Observer, stage: Observer.Stage, err: Error) Error {
    if (observer) |sink| sink.failed(sink.context, stage, err);
    return err;
}

/// On Linux, reopen an O_PATH directory to obtain a syncable handle to the same inode.
pub fn syncable(dir: Dir, io: Io) Error!Dir {
    return dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false }) catch |err| return ioError(err);
}

pub fn verifyDirectory(dir: Dir, io: Io, expected: []const u8) Error!void {
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = dir.realPath(io, &path) catch |err| return ioError(err);
    if (!std.mem.eql(u8, expected, path[0..length])) return error.PermissionDenied;
}

pub fn regular(stat: File.Stat) bool {
    return stat.kind == .file and stat.nlink == 1;
}

pub fn matches(file: File, io: Io, bytes: []const u8) Error!bool {
    const stat = file.stat(io) catch |err| return ioError(err);
    if (!regular(stat) or stat.size != bytes.len) return false;
    var buffer: [8192]u8 = undefined;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const space = buffer[0..@min(bytes.len - offset, buffer.len)];
        const count = file.readPositional(io, &.{space}, offset) catch |err| return ioError(err);
        if (count == 0 or !std.mem.eql(u8, buffer[0..count], bytes[offset..][0..count])) return false;
        offset += count;
    }
    const extra = file.readPositional(io, &.{buffer[0..1]}, offset) catch |err| return ioError(err);
    return extra == 0;
}

pub fn ioError(err: anyerror) kernel.HostError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.AccessDenied, error.PermissionDenied, error.SymLinkLoop, error.ReadOnlyFileSystem => error.PermissionDenied,
        error.FileTooBig, error.NameTooLong => error.ResourceLimit,
        else => error.HostUnavailable,
    };
}
