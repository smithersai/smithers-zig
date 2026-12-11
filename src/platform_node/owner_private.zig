//! Host-owned private directory preparation and atomic file publication.
const std = @import("std");
const builtin = @import("builtin");
const filesystem = @import("filesystem.zig");
const publication = @import("publication.zig");
const kernel = @import("../kernel.zig");
const ownership = @import("ownership.zig");
const private_append = @import("private_append.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Error = publication.Error;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

pub const Ownership = ownership.Directory;

pub const OwnerPrivate = struct {
    /// Host-authorized storage root. Model-facing filesystem access still uses
    /// the separate guarded kernel.FileSystem operations.
    root: *const filesystem.LocalFileSystem,
    entropy: publication.Entropy,
    ownership: Ownership = .native,
    append_options: private_append.Options = .{},
    directory_sync: publication.DirectorySync = .native,
    observer: ?publication.Observer = null,

    /// Prepare owner-only intermediates and return the canonical directory.
    pub fn directory(service: OwnerPrivate, allocator: Allocator, io: Io, name: []const u8) Error![]u8 {
        const path = try service.resolve(allocator, name);
        defer allocator.free(path);
        const relative = filesystem.relative(service.root.rootPath(), path) orelse return error.PermissionDenied;
        const prepared = try service.prepareDirectory(allocator, io, relative);
        defer prepared.dir.close(io);
        return prepared.path;
    }

    /// Publish a complete 0600 file through a private sibling in its pinned parent.
    pub fn write(service: OwnerPrivate, allocator: Allocator, io: Io, name: []const u8, bytes: []const u8) Error!void {
        if (bytes.len > service.root.options.max_file_bytes) return error.ResourceLimit;
        const path = try service.resolve(allocator, name);
        defer allocator.free(path);
        const parent = std.fs.path.dirname(path) orelse return error.InvalidResource;
        const relative = filesystem.relative(service.root.rootPath(), parent) orelse return error.PermissionDenied;
        const prepared = try service.prepareDirectory(allocator, io, relative);
        defer prepared.dir.close(io);
        defer allocator.free(prepared.path);
        const leaf = std.fs.path.basename(path);
        checkDestination(prepared.dir, io, leaf) catch |err| return service.failure(.validate, err);
        var staged = publication.Staged.create(prepared.dir, io, leaf, service.entropy) catch |err| return service.failure(.stage, err);
        defer staged.file.close(io);
        service.publish(allocator, io, prepared, leaf, bytes, &staged) catch |err|
            return staged.abort(prepared.dir, io, service.observer, err);
    }

    /// Append UTF-8 text using the host's native append flag and flush both inodes.
    pub fn append(service: OwnerPrivate, allocator: Allocator, io: Io, name: []const u8, text: []const u8) private_append.Error!void {
        return service.appendText(allocator, io, name, text, false);
    }

    /// Serialize cooperating writers on the destination inode through both
    /// flushes. A contended lock returns AppendBusy before transferring bytes.
    pub fn appendLocked(service: OwnerPrivate, allocator: Allocator, io: Io, name: []const u8, text: []const u8) private_append.Error!void {
        return service.appendText(allocator, io, name, text, true);
    }

    fn appendText(service: OwnerPrivate, allocator: Allocator, io: Io, name: []const u8, text: []const u8, lock: bool) private_append.Error!void {
        if (text.len > service.root.options.max_file_bytes) return error.ResourceLimit;
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidResource;
        const path = try service.resolve(allocator, name);
        defer allocator.free(path);
        const parent = std.fs.path.dirname(path) orelse return error.InvalidResource;
        const target = service.root.resolveForRead(allocator, io, parent) catch |err| return service.failure(.authority, err);
        defer target.release(target.context, io);
        const context: private_append.Context = .{
            .root = service.root,
            .parent = target,
            .leaf = std.fs.path.basename(path),
            .options = service.append_options,
            .directory_sync = service.directory_sync,
            .observer = service.observer,
        };
        return context.run(allocator, io, text, lock);
    }

    /// Sync an opened directory of this root. Refuse an unrelated or substituted descriptor.
    pub fn syncDirectory(service: OwnerPrivate, allocator: Allocator, io: Io, target: kernel.Target) Error!void {
        const pinned = service.root.directoryForSync(allocator, io, target) catch |err| return service.failure(.authority, err);
        const dir = publication.syncable(pinned, io) catch |err| return service.failure(.authority, err);
        defer dir.close(io);
        publication.verifyDirectory(dir, io, target.resource) catch |err| return service.failure(.validate, err);
        service.directory_sync.run(io, dir) catch |err| return service.failure(.flush, err);
    }

    const Prepared = struct { dir: Dir, path: []u8 };

    fn resolve(service: OwnerPrivate, allocator: Allocator, name: []const u8) Error![]u8 {
        if (comptime !supported) return error.HostUnavailable;
        if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return error.InvalidResource;
        const path = try std.fs.path.resolve(allocator, &.{ service.root.rootPath(), name });
        errdefer allocator.free(path);
        try filesystem.validateAbsolute(path);
        const relative = filesystem.relative(service.root.rootPath(), path) orelse return error.PermissionDenied;
        if (relative.len == 0) return error.PermissionDenied;
        return path;
    }

    fn prepareDirectory(service: OwnerPrivate, allocator: Allocator, io: Io, relative: []const u8) Error!Prepared {
        try service.root.checkRoot(allocator, io);
        var dir = try publication.syncable(service.root.root, io);
        errdefer dir.close(io);
        var path = try allocator.dupe(u8, service.root.rootPath());
        errdefer allocator.free(path);
        var parts = std.mem.tokenizeScalar(u8, relative, '/');
        while (parts.next()) |name| {
            try publication.verifyDirectory(dir, io, path);
            const child = try openPrivateChild(dir, io, name);
            errdefer child.close(io);
            const spelling = try filesystem.realDirectory(allocator, io, child);
            errdefer allocator.free(spelling);
            try filesystem.validateChild(path, spelling);
            try service.ownership.check(service.ownership.context, io, child);
            try publication.verifyDirectory(child, io, spelling);
            child.setPermissions(io, .fromMode(0o700)) catch |err| return publication.ioError(err);
            service.directory_sync.run(io, child) catch |err| return service.failure(.flush, err);
            service.directory_sync.run(io, dir) catch |err| return service.failure(.flush, err);
            dir.close(io);
            allocator.free(path);
            dir = child;
            path = spelling;
        }
        return .{ .dir = dir, .path = path };
    }

    fn publish(service: OwnerPrivate, allocator: Allocator, io: Io, parent: Prepared, leaf: []const u8, bytes: []const u8, staged: *publication.Staged) Error!void {
        const permissions: File.Permissions = .fromMode(0o600);
        try staged.prepare(parent.dir, io, leaf, bytes, permissions, service.observer);
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        service.root.checkRoot(allocator, io) catch |err| return service.failure(.validate, err);
        publication.verifyDirectory(parent.dir, io, parent.path) catch |err| return service.failure(.validate, err);
        staged.validate(parent.dir, io, bytes, permissions) catch |err| return service.failure(.validate, err);
        checkDestination(parent.dir, io, leaf) catch |err| return service.failure(.validate, err);
        try staged.commit(parent.dir, io, leaf, service.directory_sync, service.observer);
    }

    fn failure(service: OwnerPrivate, stage: publication.Observer.Stage, err: Error) Error {
        return publication.report(service.observer, stage, err);
    }
};

fn openPrivateChild(dir: Dir, io: Io, name: []const u8) Error!Dir {
    const options: Dir.OpenOptions = .{ .follow_symlinks = false, .iterate = true };
    return dir.openDir(io, name, options) catch |err| switch (err) {
        error.FileNotFound => blk: {
            dir.createDir(io, name, .fromMode(0o700)) catch |reason| switch (reason) {
                error.PathAlreadyExists => {},
                else => return publication.ioError(reason),
            };
            break :blk dir.openDir(io, name, options) catch |reason| return publication.ioError(reason);
        },
        error.NotDir => error.PermissionDenied,
        else => publication.ioError(err),
    };
}

fn checkDestination(dir: Dir, io: Io, leaf: []const u8) Error!void {
    const stat = dir.statFile(io, leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return publication.ioError(err),
    };
    if (!publication.regular(stat)) return error.PermissionDenied;
}
