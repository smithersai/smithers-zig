//! Durable owner-private streaming append on an existing pinned parent.
const std = @import("std");
const builtin = @import("builtin");
const filesystem = @import("filesystem.zig");
const ownership = @import("ownership.zig");
const publication = @import("publication.zig");
const kernel = @import("../kernel.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const HostError = kernel.HostError;

pub const Error = publication.Error || error{AppendBusy};
pub const FileOwnership = ownership.File;

pub const Opener = struct {
    context: ?*anyopaque,
    /// Open a single component with no-follow, nonblocking, append semantics.
    open: *const fn (?*anyopaque, Io, Dir, []const u8) HostError!File,

    pub const native: Opener = .{ .context = null, .open = openAppend };

    fn openAppend(_: ?*anyopaque, io: Io, parent: Dir, leaf: []const u8) HostError!File {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        try io.checkCancel();
        const fd = std.posix.openat(parent.handle, leaf, .{
            .ACCMODE = .WRONLY,
            .APPEND = true,
            .CREAT = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .NOCTTY = true,
        }, 0o600) catch |err| return publication.ioError(err);
        return .{ .handle = fd, .flags = .{ .nonblocking = true } };
    }
};

pub const Write = struct {
    context: ?*anyopaque,
    /// One kernel write. An error transfers no bytes in this call.
    chunk: *const fn (?*anyopaque, Io, File, []const u8) HostError!usize,

    pub const native: Write = .{ .context = null, .chunk = writeChunk };

    fn writeChunk(_: ?*anyopaque, io: Io, file: File, bytes: []const u8) HostError!usize {
        return file.writeStreaming(io, &.{}, &.{bytes}, 1) catch |err| return publication.ioError(err);
    }
};

pub const Options = struct {
    opener: Opener = .native,
    ownership: FileOwnership = .native,
    write: Write = .native,
};

pub const Context = struct {
    root: *const filesystem.LocalFileSystem,
    parent: kernel.Target,
    leaf: []const u8,
    options: Options,
    directory_sync: publication.DirectorySync,
    observer: ?publication.Observer,

    pub fn run(context: Context, allocator: Allocator, io: Io, bytes: []const u8, lock: bool) Error!void {
        if (context.leaf.len == 0 or std.mem.findAny(u8, context.leaf, "/\x00") != null or
            std.mem.eql(u8, context.leaf, ".") or std.mem.eql(u8, context.leaf, "..")) return error.InvalidResource;
        const pinned = context.root.directoryForSync(allocator, io, context.parent) catch |err| return context.failure(.authority, err);
        const dir = publication.syncable(pinned, io) catch |err| return context.failure(.authority, err);
        defer dir.close(io);
        publication.verifyDirectory(dir, io, context.parent.resource) catch |err| return context.failure(.authority, err);
        const original = context.preflight(dir, io) catch |err| return context.failure(.validate, err);

        const opener = context.options.opener;
        const file = opener.open(opener.context, io, dir, context.leaf) catch |err| return context.failure(.stage, err);
        defer file.close(io);
        if (original) |inode| {
            const held = file.stat(io) catch |err| return context.failure(.validate, publication.ioError(err));
            if (inode != held.inode) return context.failure(.validate, error.PermissionDenied);
        }
        if (lock) {
            context.verifyFile(dir, io, file) catch |err| return context.failure(.validate, err);
            const acquired = file.tryLock(io, .exclusive) catch |err| return context.failure(.stage, publication.ioError(err));
            if (!acquired) return error.AppendBusy;
        }
        defer if (lock) file.unlock(io);

        const owner = context.options.ownership;
        owner.check(owner.context, io, file) catch |err| return context.failure(.validate, err);
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        context.verifyTarget(allocator, io, dir, file) catch |err| return context.failure(.validate, err);

        const writer = context.options.write;
        var total: usize = 0;
        while (total < bytes.len) {
            const count = writer.chunk(writer.context, io, file, bytes[total..]) catch |err|
                return context.failure(.stage, if (total == 0) err else error.PublicationUncertain);
            if (count > bytes.len - total) return context.failure(.stage, error.PublicationUncertain);
            if (count == 0) return context.failure(.stage, if (total == 0) error.HostUnavailable else error.PublicationUncertain);
            total += count;
        }
        file.sync(io) catch return context.failure(.flush, error.PublicationUncertain);
        context.directory_sync.run(io, dir) catch return context.failure(.flush, error.PublicationUncertain);
        context.verifyTarget(allocator, io, dir, file) catch return context.failure(.validate, error.PublicationUncertain);
    }

    fn preflight(context: Context, dir: Dir, io: Io) HostError!?File.INode {
        const stat = dir.statFile(io, context.leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return publication.ioError(err),
        };
        if (!privateFile(stat)) return error.PermissionDenied;
        return stat.inode;
    }

    fn verifyTarget(context: Context, allocator: Allocator, io: Io, dir: Dir, file: File) publication.Error!void {
        _ = try context.root.directoryForSync(allocator, io, context.parent);
        try publication.verifyDirectory(dir, io, context.parent.resource);
        return context.verifyFile(dir, io, file);
    }

    fn verifyFile(context: Context, dir: Dir, io: Io, file: File) HostError!void {
        const held = file.stat(io) catch |err| return publication.ioError(err);
        if (!privateFile(held)) return error.PermissionDenied;
        const named = dir.statFile(io, context.leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return error.PermissionDenied,
            else => return publication.ioError(err),
        };
        if (!privateFile(named) or held.inode != named.inode) return error.PermissionDenied;
    }

    fn failure(context: Context, stage: publication.Observer.Stage, err: publication.Error) Error {
        return publication.report(context.observer, stage, err);
    }
};

fn privateFile(stat: File.Stat) bool {
    return publication.regular(stat) and stat.permissions.toMode() & 0o777 == 0o600;
}
