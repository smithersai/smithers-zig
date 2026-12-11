//! Capability-checked optimistic replacement with durable atomic publication.
const std = @import("std");
const builtin = @import("builtin");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const native = @import("../platform_node.zig");
const publication = @import("../platform_node/publication.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
pub const Error = publication.Error;
pub const Entropy = publication.Entropy;
pub const Observer = publication.Observer;

pub const Replacement = struct {
    root: *native.LocalFileSystem,
    ceiling: *const cap.CapabilitySet,
    grants: kernel.GrantStore,
    entropy: Entropy,
    observer: ?Observer = null,
    directory_sync: publication.DirectorySync = .native,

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
        const dir = publication.syncable(pinned, io) catch |err| return service.failure(.authority, err);
        defer dir.close(io);
        const leaf = std.fs.path.basename(target.resource);
        const stat = source.stat(io) catch |err| return service.failure(.validate, publication.ioError(err));
        if (!publication.regular(stat)) return service.failure(.validate, error.PermissionDenied);

        if (publication.matches(source, io, after) catch |err| return service.failure(.validate, err)) {
            service.validateRoot(allocator, io) catch |err| return service.failure(.validate, err);
            service.validate(dir, io, directory, leaf, stat, after) catch |err| return service.failure(.validate, err);
            source.sync(io) catch |err| return service.failure(.flush, publication.ioError(err));
            service.directory_sync.run(io, dir) catch |err| return service.failure(.flush, err);
            return;
        }
        const unchanged = publication.matches(source, io, before) catch |err| return service.failure(.validate, err);
        if (!unchanged) return service.failure(.validate, error.FileChanged);

        var staged = publication.Staged.create(dir, io, leaf, service.entropy) catch |err| return service.failure(.stage, err);
        defer staged.file.close(io);
        const original: Original = .{ .dir = dir, .path = directory, .leaf = leaf, .stat = stat, .before = before };
        service.publish(allocator, io, original, &staged, after) catch |err|
            return staged.abort(dir, io, service.observer, err);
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

    fn publish(service: Replacement, allocator: Allocator, io: Io, original: Original, staged: *publication.Staged, after: []const u8) Error!void {
        const permissions: File.Permissions = .fromMode(original.stat.permissions.toMode() & 0o777);
        try staged.prepare(original.dir, io, original.leaf, after, permissions, service.observer);
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        service.validateRoot(allocator, io) catch |err| return service.failure(.validate, err);
        service.validate(original.dir, io, original.path, original.leaf, original.stat, original.before) catch |err| return service.failure(.validate, err);
        staged.validate(original.dir, io, after, permissions) catch |err| return service.failure(.validate, err);
        try staged.commit(original.dir, io, original.leaf, service.directory_sync, service.observer);
    }

    fn validateRoot(service: Replacement, allocator: Allocator, io: Io) Error!void {
        const root = service.root.rootPath();
        const fs = service.root.service();
        const boundary = try fs.resolve(fs.context, allocator, io, root, root, .read);
        boundary.release(boundary.context, io);
    }

    fn validate(service: Replacement, dir: Dir, io: Io, expected_path: []const u8, leaf: []const u8, stat: File.Stat, value: []const u8) Error!void {
        try publication.verifyDirectory(dir, io, expected_path);
        const opener = service.root.options.leaf_opener;
        const current = opener.open(opener.context, io, dir, leaf, .read) catch |err| switch (err) {
            error.FileNotFound, error.IsDir => return error.FileChanged,
            else => return publication.ioError(err),
        };
        defer current.close(io);
        const fresh = current.stat(io) catch |err| return publication.ioError(err);
        if (!publication.regular(fresh) or fresh.inode != stat.inode or !try publication.matches(current, io, value)) return error.FileChanged;
    }

    fn failure(service: Replacement, stage: Observer.Stage, err: Error) Error {
        return publication.report(service.observer, stage, err);
    }
};
