//! Capability-checked optimistic replacement with durable atomic publication.
const std = @import("std");
const builtin = @import("builtin");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const native = @import("../platform_node.zig");

const Allocator = std.mem.Allocator;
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

pub const Replacement = struct {
    root: *native.LocalFileSystem,
    ceiling: *const cap.CapabilitySet,
    grants: kernel.GrantStore,
    entropy: Entropy,
    observer: ?Observer = null,

    /// Checks both authorities on the canonical pinned target before staging a
    /// write. Sibling creation and rename use the same authorized directory fd.
    pub fn replaceFileString(service: Replacement, allocator: Allocator, io: Io, name: []const u8, before: []const u8, after: []const u8) Error!void {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return error.InvalidResource;
        if (before.len > service.root.options.max_file_bytes or after.len > service.root.options.max_file_bytes) return error.ResourceLimit;
        const root_path = service.root.rootPath();
        const path = try std.fs.path.resolve(allocator, &.{ root_path, name });
        defer allocator.free(path);
        const fs = service.root.service();
        const target = fs.resolve(fs.context, allocator, io, root_path, path, .read) catch |err| return service.failure(.authority, err);
        defer target.release(target.context, io);
        service.authorize(allocator, io, target.resource) catch |err| return service.failure(.authority, err);
        const source = native.pinnedFile(target) catch |err| return service.failure(.authority, err);
        const directory = std.fs.path.dirname(target.resource) orelse return error.InvalidResource;
        const parent = fs.resolve(fs.context, allocator, io, root_path, directory, .read) catch |err| return service.failure(.authority, err);
        defer parent.release(parent.context, io);
        if (!std.mem.eql(u8, directory, parent.resource)) return service.failure(.authority, error.PermissionDenied);
        const pinned = native.pinnedDirectory(parent) catch |err| return service.failure(.authority, err);
        // Linux opens non-iterable directory handles with O_PATH. Reopen the
        // same inode through the held handle to obtain a syncable directory.
        const dir = pinned.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false }) catch |err|
            return service.failure(.authority, ioError(err));
        defer dir.close(io);
        const leaf = std.fs.path.basename(target.resource);
        const stat = source.stat(io) catch |err| return service.failure(.validate, ioError(err));
        if (!regular(stat)) return service.failure(.validate, error.PermissionDenied);

        if (matches(source, io, after) catch |err| return service.failure(.validate, err)) {
            service.validateRoot(allocator, io) catch |err| return service.failure(.validate, err);
            service.validate(dir, io, directory, leaf, stat, after) catch |err| return service.failure(.validate, err);
            source.sync(io) catch |err| return service.failure(.flush, ioError(err));
            syncDir(dir, io) catch |err| return service.failure(.flush, err);
            return;
        }
        const unchanged = matches(source, io, before) catch |err| return service.failure(.validate, err);
        if (!unchanged) return service.failure(.validate, error.FileChanged);

        const temp = service.createStage(dir, io) catch |err| return service.failure(.stage, err);
        defer temp.file.close(io);
        var published = false;
        const target_file: Original = .{ .dir = dir, .path = directory, .leaf = leaf, .stat = stat, .before = before };
        service.publish(allocator, io, target_file, temp, after, &published) catch |err| {
            if (!published) {
                const shield = io.swapCancelProtection(.blocked);
                defer _ = io.swapCancelProtection(shield);
                temp.cleanup(dir, io) catch |cleanup| return service.failure(.cleanup, cleanup);
            }
            return err;
        };
    }

    fn authorize(service: Replacement, allocator: Allocator, io: Io, resource: []const u8) Error!void {
        const read = cap.Capability.init(.@"fs:read", resource) catch return error.InvalidResource;
        const write = cap.Capability.init(.@"fs:write", resource) catch return error.InvalidResource;
        if (!service.ceiling.allows(read) or !service.ceiling.allows(write)) return error.PermissionDenied;
        try service.grants.check(service.grants.context, allocator, io, read, .null);
        try service.grants.check(service.grants.context, allocator, io, write, .null);
    }

    const Original = struct {
        dir: Dir,
        path: []const u8,
        leaf: []const u8,
        stat: File.Stat,
        before: []const u8,
    };

    const Staged = struct {
        name: [".smithers-".len + 32 + ".tmp".len]u8,
        file: File,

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

    fn createStage(service: Replacement, dir: Dir, io: Io) Error!Staged {
        for (0..16) |_| {
            var random: [16]u8 = undefined;
            try service.entropy.fill(service.entropy.context, io, &random);
            const name = ".smithers-".* ++ std.fmt.bytesToHex(random, .lower) ++ ".tmp".*;
            const staged = dir.createFile(io, &name, .{ .exclusive = true, .read = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return ioError(err),
            };
            return .{ .name = name, .file = staged };
        }
        return error.HostUnavailable;
    }

    fn publish(service: Replacement, allocator: Allocator, io: Io, original: Original, staged: Staged, after: []const u8, published: *bool) Error!void {
        var written: usize = 0;
        while (written < after.len) {
            const count = staged.file.writePositional(io, &.{after[written..]}, written) catch |err| return service.failure(.stage, ioError(err));
            if (count == 0) return service.failure(.stage, error.HostUnavailable);
            written += count;
        }
        const permissions: File.Permissions = .fromMode(original.stat.permissions.toMode() & 0o777);
        staged.file.setPermissions(io, permissions) catch |err| return service.failure(.stage, ioError(err));
        staged.file.sync(io) catch |err| return service.failure(.flush, ioError(err));
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        service.validateRoot(allocator, io) catch |err| return service.failure(.validate, err);
        service.validate(original.dir, io, original.path, original.leaf, original.stat, original.before) catch |err| return service.failure(.validate, err);
        const staged_stat = staged.file.stat(io) catch |err| return service.failure(.validate, ioError(err));
        service.validate(original.dir, io, original.path, &staged.name, staged_stat, after) catch |err| return service.failure(.validate, err);
        original.dir.rename(&staged.name, original.dir, original.leaf, io) catch |err| return service.failure(.publish, ioError(err));
        published.* = true;
        syncDir(original.dir, io) catch return service.failure(.flush, error.PublicationUncertain);
    }

    fn validateRoot(service: Replacement, allocator: Allocator, io: Io) Error!void {
        const root = service.root.rootPath();
        const fs = service.root.service();
        const boundary = try fs.resolve(fs.context, allocator, io, root, root, .read);
        boundary.release(boundary.context, io);
    }

    fn validate(service: Replacement, dir: Dir, io: Io, expected_path: []const u8, leaf: []const u8, stat: File.Stat, value: []const u8) Error!void {
        var path: [Dir.max_path_bytes]u8 = undefined;
        const length = dir.realPath(io, &path) catch |err| return ioError(err);
        if (!std.mem.eql(u8, expected_path, path[0..length])) return error.PermissionDenied;
        const opener = service.root.options.leaf_opener;
        const current = opener.open(opener.context, io, dir, leaf, .read) catch |err| switch (err) {
            error.FileNotFound, error.IsDir => return error.FileChanged,
            else => return ioError(err),
        };
        defer current.close(io);
        const fresh = current.stat(io) catch |err| return ioError(err);
        if (!regular(fresh) or fresh.inode != stat.inode or !try matches(current, io, value)) return error.FileChanged;
    }

    fn failure(service: Replacement, stage: Observer.Stage, err: Error) Error {
        if (service.observer) |observer| observer.failed(observer.context, stage, err);
        return err;
    }
};

fn regular(stat: File.Stat) bool {
    return stat.kind == .file and stat.nlink == 1;
}

fn matches(file: File, io: Io, bytes: []const u8) Error!bool {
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

fn syncDir(dir: Dir, io: Io) Error!void {
    const descriptor: File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
    descriptor.sync(io) catch |err| return ioError(err);
}

fn ioError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.AccessDenied, error.PermissionDenied, error.SymLinkLoop, error.ReadOnlyFileSystem => error.PermissionDenied,
        error.FileTooBig, error.NameTooLong => error.ResourceLimit,
        else => error.HostUnavailable,
    };
}
