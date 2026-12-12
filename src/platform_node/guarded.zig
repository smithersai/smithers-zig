//! Capability-checked metadata, rename, and removal for the native Node/Bun host.
const std = @import("std");
const builtin = @import("builtin");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const metadata = @import("metadata.zig");
const directory_read = @import("directory_read.zig");
const mutation = @import("metadata_mutation.zig");
const publication = @import("publication.zig");
const removal = @import("removal.zig");
const recursive_removal = @import("recursive_removal.zig");
const directory_rename = @import("directory_rename.zig");
const directory_create = @import("directory_create.zig");
const file_copy = @import("file_copy.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const eql = std.mem.eql;

pub const Error = removal.Error || directory_read.Error || error{AlreadyExists};

pub const Rename = struct {
    context: ?*anyopaque,
    move: *const fn (?*anyopaque, Io, Dir, [:0]const u8, Dir, [:0]const u8, Mode) Error!void,

    pub const Mode = enum { replace, exclusive };
    pub const native: Rename = .{ .context = null, .move = moveNative };

    fn moveNative(_: ?*anyopaque, io: Io, from: Dir, source: [:0]const u8, to: Dir, target: [:0]const u8, mode: Mode) Error!void {
        if (mode == .replace) return from.rename(source, to, target, io) catch |err| switch (err) {
            error.FileNotFound => error.NotFound,
            error.IsDir, error.NotDir => error.PermissionDenied,
            else => publication.ioError(err),
        };
        // Dir.renamePreserve can fall back to two operations. These hosts use
        // only the atomic no-replace variant when the authorized name is absent.
        while (true) {
            try io.checkCancel();
            const result = switch (comptime builtin.os.tag) {
                .linux => std.os.linux.errno(std.os.linux.renameat2(from.handle, source, to.handle, target, .{ .NOREPLACE = true })),
                .macos => std.posix.errno(std.c.renameatx_np(from.handle, source, to.handle, target, .{ .EXCL = true })),
                else => return error.HostUnavailable,
            };
            switch (result) {
                .SUCCESS => return,
                .INTR => continue,
                .EXIST => return error.AlreadyExists,
                .NOENT => return error.NotFound,
                .ACCES, .PERM, .ROFS, .ISDIR, .NOTDIR => return error.PermissionDenied,
                .NAMETOOLONG => return error.ResourceLimit,
                else => return error.HostUnavailable,
            }
        }
    }
};

pub const GuardedFileSystem = struct {
    root: *const filesystem.LocalFileSystem,
    ceiling: *const capability.CapabilitySet,
    grants: kernel.GrantStore,
    probe: metadata.Probe = .native,
    mutator: mutation.Port = .native,
    renamer: Rename = .native,
    remover: removal.Remover = .native,
    directory_creator: DirectoryCreator = .native,
    directory_sync: publication.DirectorySync = .native,
    copy_entropy: publication.Entropy = .system,
    observer: ?publication.Observer = null,

    pub const DirectoryRenameAuthority = directory_rename.Authority;
    pub const DirectoryRenamePolicy = directory_rename.PolicySource;
    pub const MakeDirectoryOptions = directory_create.Options;
    pub const DirectoryCreator = directory_create.Creator;
    pub const DirectoryCreationIsolation = directory_create.Isolation;
    pub const DirectoryCreation = directory_create.Report;
    pub const DirectoryCreationError = directory_create.Error;
    pub const DirectoryRecovery = directory_create.Recovery;
    pub const CopyFileIsolation = file_copy.Isolation;
    pub const CopyFileOptions = file_copy.Options;
    pub const RecursiveRemoval = recursive_removal.Receipt;
    pub const RecursiveRemovalEvidence = recursive_removal.Evidence;
    pub const RecursiveRemovalError = recursive_removal.Error;
    pub const RecursiveRemovalOptions = recursive_removal.Options;

    pub fn makeDirectory(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8, options: MakeDirectoryOptions) DirectoryCreationError!DirectoryCreation {
        return service.creation().make(allocator, io, name, options);
    }

    pub fn recoverDirectory(service: GuardedFileSystem, allocator: Allocator, io: Io, evidence: *const DirectoryRecovery) DirectoryCreationError!void {
        return service.creation().recover(allocator, io, evidence);
    }

    pub fn removeRecursive(service: GuardedFileSystem, allocator: Allocator, io: Io, authority: DirectoryRenameAuthority, name: []const u8, options: RecursiveRemovalOptions) RecursiveRemovalError!RecursiveRemoval {
        return service.recursiveRemoval().remove(allocator, io, authority, name, options);
    }

    pub fn recoverRemoval(service: GuardedFileSystem, allocator: Allocator, io: Io, isolation: DirectoryRenameAuthority.Isolation, evidence: RecursiveRemovalEvidence) RecursiveRemovalError!void {
        return service.recursiveRemoval().recover(allocator, io, isolation, evidence);
    }

    fn recursiveRemoval(service: GuardedFileSystem) recursive_removal.Service {
        return .{
            .root = service.root,
            .ceiling = service.ceiling,
            .grants = service.grants,
            .probe = service.probe,
            .pins = service.mutator,
            .remover = service.remover,
            .directory_sync = service.directory_sync,
            .observer = service.observer,
        };
    }

    /// Copies a bounded regular-file snapshot within the isolated root.
    /// Replacement uses a fresh inode and ordinary source permission bits.
    pub fn copyFile(service: GuardedFileSystem, allocator: Allocator, io: Io, isolation: CopyFileIsolation, from: []const u8, to: []const u8, options: CopyFileOptions) Error!void {
        if (from.len > capability.max_resource_length or to.len > capability.max_resource_length) return error.ResourceLimit;
        const source_path = try service.absolute(allocator, from);
        defer allocator.free(source_path);
        const target_path = try service.absolute(allocator, to);
        defer allocator.free(target_path);
        const root_name = service.root.rootPath();
        if (eql(u8, source_path, root_name) or eql(u8, target_path, root_name)) return error.PermissionDenied;
        const resolver: file_copy.Resolver = .{ .root = service.root, .probe = service.probe, .pins = service.mutator };
        const root = try resolver.identity(io);
        const source = try resolver.open(allocator, io, root, source_path);
        defer source.deinit(allocator, io);
        const target = try resolver.open(allocator, io, root, target_path);
        defer target.deinit(allocator, io);
        try service.authorize(allocator, io, .@"fs:read", source.resource);
        try resolver.verify(io, root, source);
        try service.authorize(allocator, io, .@"fs:write", target.resource);
        try isolation.check(isolation.context, allocator, io, root_name, service.root.root, root);
        try resolver.verify(io, root, source);
        try resolver.verify(io, root, target);
        const initial = source.initial orelse return error.NotFound;

        if (options.no_clobber and target.initial != null) return error.AlreadyExists;
        const input = try resolver.access(io, source, .read);
        defer input.close(io);
        const prior = if (target.initial) |expected| blk: {
            if (sameIdentity(initial.identity, expected.identity)) return;
            break :blk try resolver.access(io, target, .write);
        } else null;
        defer if (prior) |file| file.close(io);
        const bytes = try resolver.contents(allocator, io, input, initial);
        defer allocator.free(bytes);
        const check: CopyStage = .{ .resolver = resolver, .root = root, .source = source, .target = target, .input = input, .bytes = bytes };
        var staged = try publication.Staged.createChecked(target.dir, io, target.leaf, service.copy_entropy, .{
            .context = &check,
            .check = CopyStage.beforeCreate,
        });
        defer staged.file.close(io);
        const mode: Io.File.Permissions = .fromMode(initial.mode & 0o777);
        service.publishCopy(io, check, prior, mode, &staged) catch |err| {
            staged.discard(target.dir, io) catch |cleanup| return publication.report(service.observer, .cleanup, cleanup);
            return err;
        };
    }

    const CopyStage = struct {
        resolver: file_copy.Resolver,
        root: metadata.Identity,
        source: file_copy.Operand,
        target: file_copy.Operand,
        input: Io.File,
        bytes: []const u8,

        fn beforeCreate(context: *const anyopaque, io: Io) publication.Error!void {
            const guard: *const CopyStage = @ptrCast(@alignCast(context));
            try guard.verify(io);
        }

        fn verify(check: CopyStage, io: Io) publication.Error!void {
            try check.resolver.verify(io, check.root, check.source);
            if (!try publication.matches(check.input, io, check.bytes)) return error.FileChanged;
            try check.resolver.verify(io, check.root, check.source);
            try check.resolver.verify(io, check.root, check.target);
        }
    };

    fn publishCopy(service: GuardedFileSystem, io: Io, check: CopyStage, prior: ?Io.File, mode: Io.File.Permissions, staged: *publication.Staged) Error!void {
        const target = check.target;
        const resolver = check.resolver;
        try staged.prepare(target.dir, io, target.leaf, check.bytes, mode, service.observer);
        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        try staged.validate(target.dir, io, check.bytes, mode);
        try check.verify(io);
        const prepared = try resolver.describe(io, staged.file);
        if (prepared.identity.device != check.root.device) return error.PermissionDenied;
        if (prior) |file| {
            const expected = target.initial orelse return error.FileChanged;
            if (!file_copy.sameVersion(expected, try resolver.describe(io, file))) return error.FileChanged;
            if (prepared.uid != expected.uid or prepared.gid != expected.gid) return error.PermissionDenied;
        }
        const basename = std.posix.toPosixPath(&staged.name) catch return error.ResourceLimit;
        const rename_mode: Rename.Mode = if (prior == null) .exclusive else .replace;
        try service.renamer.move(service.renamer.context, io, target.dir, std.mem.sliceTo(&basename, 0), target.dir, target.leaf, rename_mode);
        staged.published = true;
        service.directory_sync.run(io, target.dir) catch return service.uncertain(.flush);
        resolver.verify(io, check.root, check.source) catch return service.uncertain(.validate);
        resolver.verifyParent(io, check.root, target) catch return service.uncertain(.validate);
        const named = (resolver.measure(io, target.dir, target.leaf) catch return service.uncertain(.validate)) orelse
            return service.uncertain(.validate);
        const held = resolver.describe(io, staged.file) catch return service.uncertain(.validate);
        if (!file_copy.sameFile(prepared, named) or !file_copy.sameFile(prepared, held) or
            !(publication.matches(staged.file, io, check.bytes) catch return service.uncertain(.validate)))
            return service.uncertain(.validate);
    }

    fn creation(service: GuardedFileSystem) directory_create.Service {
        return .{
            .root = service.root,
            .ceiling = service.ceiling,
            .grants = service.grants,
            .probe = service.probe,
            .creator = service.directory_creator,
            .directory_sync = service.directory_sync,
            .observer = service.observer,
        };
    }

    pub fn stat(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8) Error!metadata.Info {
        const path = try service.absolute(allocator, name);
        defer allocator.free(path);
        try service.verifyBoundary(io);
        var entry = try service.locate(allocator, io, path);
        defer entry.deinit(allocator, io);
        try service.authorize(allocator, io, .@"fs:read", entry.resource);
        try service.verifyBoundary(io);
        const current = try service.verify(allocator, io, path, entry);
        return current orelse error.NotFound;
    }

    pub fn readDirectory(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8, options: directory_read.Options) Error!directory_read.Listing {
        try options.validate();
        const path = try service.absolute(allocator, name);
        defer allocator.free(path);
        try service.verifyBoundary(io);
        var entry = try service.locateWithMissingParents(allocator, io, path);
        defer entry.deinit(allocator, io);
        try service.authorize(allocator, io, .@"fs:read", entry.resource);
        try service.verifyBoundary(io);
        var current = try service.locateWithMissingParents(allocator, io, path);
        defer current.deinit(allocator, io);
        if (!entry.sameLocation(current) or !sameEntry(entry.info, current.info)) return error.PermissionDenied;
        const expected = current.info orelse return error.NotFound;
        if (expected.kind != .directory) return error.InvalidResource;

        const parent = try filesystem.pinnedDirectory(entry.parent);
        const leaf = if (eql(u8, entry.resource, service.root.rootPath())) "." else std.fs.path.basename(entry.resource);
        const dir = parent.openDir(io, leaf, .{ .follow_symlinks = false, .iterate = true }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.Busy,
            else => return publication.ioError(err),
        };
        defer dir.close(io);
        var listing = try directory_read.read(allocator, io, dir, expected, service.probe, options);
        errdefer listing.deinit();
        try service.verifyBoundary(io);
        const final = (try service.verify(allocator, io, path, entry)) orelse return error.Busy;
        if (!directory_read.sameDirectory(expected, final)) return error.Busy;
        return listing;
    }

    pub fn readDirectoryEntries(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8) Error!directory_read.Entries {
        var listing = try service.readDirectory(allocator, io, name, .{});
        errdefer listing.deinit();
        const entries = try listing.arena.allocator().alloc(directory_read.Entries.Entry, listing.paths.len);
        for (entries, listing.paths) |*entry, path| entry.* = .{ .name = path, .kind = .unknown };
        return .{ .arena = listing.arena, .items = entries };
    }

    pub fn chmod(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8, mode: i64) Error!void {
        const permission = std.math.cast(u12, mode) orelse return error.InvalidResource;
        return service.changeMetadata(allocator, io, name, .{ .mode = permission });
    }

    /// A UID or GID of -1 leaves that field unchanged.
    pub fn chown(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8, uid: i64, gid: i64) Error!void {
        return service.changeMetadata(allocator, io, name, .{ .owner = .{
            .uid = try mutation.ownerId(uid),
            .gid = try mutation.ownerId(gid),
        } });
    }

    fn changeMetadata(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8, change: mutation.Change) Error!void {
        const path = try service.absolute(allocator, name);
        defer allocator.free(path);
        if (eql(u8, path, service.root.rootPath())) return error.PermissionDenied;
        try service.verifyBoundary(io);
        var entry = try service.locate(allocator, io, path);
        defer entry.deinit(allocator, io);
        try service.authorize(allocator, io, .@"fs:write", entry.resource);

        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        try service.verifyBoundary(io);
        const current = (try service.verify(allocator, io, path, entry)) orelse return error.NotFound;
        if (current.kind != .file) return error.PermissionDenied;
        if (comptime builtin.os.tag == .linux) {
            if (current.identity.device != entry.parent_id.device) return error.HostUnavailable;
        }

        const parent = try publication.syncable(try filesystem.pinnedDirectory(entry.parent), io);
        defer parent.close(io);
        try publication.verifyDirectory(parent, io, entry.parent.resource);
        const leaf = std.posix.toPosixPath(std.fs.path.basename(entry.resource)) catch return error.ResourceLimit;
        const mutator = service.mutator;
        const file = try mutator.open(mutator.context, io, parent, std.mem.sliceTo(&leaf, 0));
        defer file.close(io);
        const held = try mutator.stat(mutator.context, io, file);
        if (held.nlink != 1 or !sameEntry(held, current)) return error.PermissionDenied;
        try service.verifyBoundary(io);
        _ = try service.verify(allocator, io, path, entry);
        try publication.verifyDirectory(parent, io, entry.parent.resource);
        try mutator.apply(mutator.context, io, file, change);

        mutator.sync(mutator.context, io, parent, file) catch return service.uncertain(.flush);
        service.verifyBoundary(io) catch return service.uncertain(.validate);
        _ = service.verify(allocator, io, path, entry) catch return service.uncertain(.validate);
    }

    /// A file needs only its write grant. An empty directory can be removed
    /// with a nonrecursive request. Force applies to verified absent paths.
    pub fn remove(service: GuardedFileSystem, allocator: Allocator, io: Io, name: []const u8, options: removal.Options) Error!void {
        const path = try service.absolute(allocator, name);
        defer allocator.free(path);
        if (eql(u8, path, service.root.rootPath())) return error.PermissionDenied;
        try service.verifyBoundary(io);
        var entry = try service.locateWithMissingParents(allocator, io, path);
        defer entry.deinit(allocator, io);
        try service.authorize(allocator, io, .@"fs:write", entry.resource);

        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        try service.verifyBoundary(io);
        var verified = service.locateWithMissingParents(allocator, io, path) catch |err| switch (err) {
            error.InvalidResource => return error.PermissionDenied,
            else => return err,
        };
        defer verified.deinit(allocator, io);
        if (!entry.sameLocation(verified) or !sameEntry(entry.info, verified.info)) return error.PermissionDenied;
        const info = verified.info orelse {
            if (options.force) return;
            return error.NotFound;
        };
        const kind: removal.Remover.Kind = switch (info.kind) {
            .file => .file,
            .directory => if (options.recursive) return error.PermissionDenied else .directory,
            else => return error.PermissionDenied,
        };
        const parent = try publication.syncable(try filesystem.pinnedDirectory(entry.parent), io);
        defer parent.close(io);
        try publication.verifyDirectory(parent, io, entry.parent.resource);
        const leaf = std.posix.toPosixPath(std.fs.path.basename(entry.resource)) catch return error.ResourceLimit;
        const basename = std.mem.sliceTo(&leaf, 0);
        if (!sameEntry(info, try service.measure(io, parent, basename))) return error.PermissionDenied;
        try service.remover.remove(service.remover.context, io, parent, basename, kind);

        service.directory_sync.run(io, parent) catch return service.uncertain(.flush);
        service.verifyBoundary(io) catch return service.uncertain(.validate);
        var result = service.locateWithMissingParents(allocator, io, entry.resource) catch return service.uncertain(.validate);
        defer result.deinit(allocator, io);
        if (!entry.sameLocation(result) or result.info != null) return service.uncertain(.validate);
    }

    pub fn rename(service: GuardedFileSystem, allocator: Allocator, io: Io, from: []const u8, to: []const u8) Error!void {
        const source_path = try service.absolute(allocator, from);
        defer allocator.free(source_path);
        const target_path = try service.absolute(allocator, to);
        defer allocator.free(target_path);
        const root = service.root.rootPath();
        if (eql(u8, source_path, root) or eql(u8, target_path, root)) return error.PermissionDenied;
        try service.verifyBoundary(io);

        var source = try service.locate(allocator, io, source_path);
        defer source.deinit(allocator, io);
        var target = try service.locate(allocator, io, target_path);
        defer target.deinit(allocator, io);
        try service.authorizeRename(allocator, io, source_path, source, target_path, target);
        const requested = std.fs.path.basename(target_path);

        const from_dir = try publication.syncable(try filesystem.pinnedDirectory(source.parent), io);
        defer from_dir.close(io);
        const to_dir = try publication.syncable(try filesystem.pinnedDirectory(target.parent), io);
        defer to_dir.close(io);
        const old_name = std.posix.toPosixPath(std.fs.path.basename(source.resource)) catch return error.ResourceLimit;
        const new_name = std.posix.toPosixPath(requested) catch return error.ResourceLimit;

        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        try service.verifyBoundary(io);
        const moved = (try service.verify(allocator, io, source_path, source)) orelse return error.NotFound;
        const replaced = try service.verify(allocator, io, target_path, target);
        // A directory move requires a policy decision for its descendants.
        if (moved.kind != .file or (replaced != null and replaced.?.kind != .file)) return error.PermissionDenied;
        try publication.verifyDirectory(from_dir, io, source.parent.resource);
        try publication.verifyDirectory(to_dir, io, target.parent.resource);
        const mode: Rename.Mode = if (replaced == null) .exclusive else .replace;
        try service.renamer.move(service.renamer.context, io, from_dir, std.mem.sliceTo(&old_name, 0), to_dir, std.mem.sliceTo(&new_name, 0), mode);

        service.directory_sync.run(io, from_dir) catch return service.uncertain(.flush);
        service.directory_sync.run(io, to_dir) catch return service.uncertain(.flush);
        service.verifyBoundary(io) catch return service.uncertain(.validate);
        publication.verifyDirectory(from_dir, io, source.parent.resource) catch return service.uncertain(.validate);
        publication.verifyDirectory(to_dir, io, target.parent.resource) catch return service.uncertain(.validate);
        const current = service.measure(io, to_dir, std.mem.sliceTo(&new_name, 0)) catch return service.uncertain(.validate);
        if (!sameEntry(current, moved)) return service.uncertain(.validate);
    }

    /// Move an isolated subtree to an absent destination, retaining its inode
    /// and contents. The authority covers effects on every descendant.
    pub fn renameDirectory(service: GuardedFileSystem, allocator: Allocator, io: Io, authority: DirectoryRenameAuthority, from: []const u8, to: []const u8) Error!void {
        const source_path = try service.absolute(allocator, from);
        defer allocator.free(source_path);
        const target_path = try service.absolute(allocator, to);
        defer allocator.free(target_path);
        const root = service.root.rootPath();
        if (eql(u8, source_path, root) or eql(u8, target_path, root)) return error.PermissionDenied;
        try service.verifyBoundary(io);
        const root_info = (try service.measure(io, service.root.root, ".")) orelse return error.PermissionDenied;

        var source = try service.locate(allocator, io, source_path);
        defer source.deinit(allocator, io);
        var target = try service.locate(allocator, io, target_path);
        defer target.deinit(allocator, io);
        if (filesystem.relative(source.resource, target.resource) != null or
            filesystem.relative(target.resource, source.resource) != null) return error.PermissionDenied;
        try service.authorizeRename(allocator, io, source_path, source, target_path, target);
        const moved = source.info orelse return error.NotFound;
        if (moved.kind != .directory) return error.PermissionDenied;
        if (target.info != null) return error.AlreadyExists;
        if (moved.identity.device != root_info.identity.device or source.parent_id.device != root_info.identity.device or
            target.parent_id.device != root_info.identity.device) return error.PermissionDenied;

        const from_dir = try publication.syncable(try filesystem.pinnedDirectory(source.parent), io);
        defer from_dir.close(io);
        const to_dir = try publication.syncable(try filesystem.pinnedDirectory(target.parent), io);
        defer to_dir.close(io);
        const old_buffer = std.posix.toPosixPath(std.fs.path.basename(source.resource)) catch return error.ResourceLimit;
        const new_buffer = std.posix.toPosixPath(std.fs.path.basename(target.resource)) catch return error.ResourceLimit;
        const old_name = std.mem.sliceTo(&old_buffer, 0);
        const new_name = std.mem.sliceTo(&new_buffer, 0);
        const subtree = from_dir.openDir(io, old_name, .{ .follow_symlinks = false }) catch |err| return publication.ioError(err);
        defer subtree.close(io);
        if (!sameEntry(moved, try service.measure(io, subtree, "."))) return error.PermissionDenied;
        const isolation = authority.isolation;
        try isolation.check(isolation.context, allocator, io, root, service.root.root, root_info.identity);
        try directory_rename.authorize(allocator, io, authority.policy, service.ceiling, source.resource, target.resource);

        try io.checkCancel();
        const shield = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(shield);
        try service.verifyBoundary(io);
        if (!sameEntry(root_info, try service.measure(io, service.root.root, "."))) return error.PermissionDenied;
        _ = try service.verify(allocator, io, source_path, source);
        _ = try service.verify(allocator, io, target_path, target);
        try service.verifyRenameParent(io, from_dir, source);
        try service.verifyRenameParent(io, to_dir, target);
        if (!sameEntry(moved, try service.measure(io, from_dir, old_name)) or
            !sameEntry(moved, try service.measure(io, subtree, ".")) or
            try service.measure(io, to_dir, new_name) != null) return error.PermissionDenied;
        try service.renamer.move(service.renamer.context, io, from_dir, old_name, to_dir, new_name, .exclusive);

        const source_sync = service.directory_sync.run(io, from_dir);
        const target_sync = service.directory_sync.run(io, to_dir);
        source_sync catch return service.uncertain(.flush);
        target_sync catch return service.uncertain(.flush);
        service.verifyBoundary(io) catch return service.uncertain(.validate);
        service.verifyRenameParent(io, from_dir, source) catch return service.uncertain(.validate);
        service.verifyRenameParent(io, to_dir, target) catch return service.uncertain(.validate);
        const old = service.measure(io, from_dir, old_name) catch return service.uncertain(.validate);
        const new = service.measure(io, to_dir, new_name) catch return service.uncertain(.validate);
        const held = service.measure(io, subtree, ".") catch return service.uncertain(.validate);
        if (old != null or !sameEntry(moved, new) or !sameEntry(moved, held)) return service.uncertain(.validate);
    }

    fn verifyRenameParent(service: GuardedFileSystem, io: Io, dir: Dir, entry: Entry) Error!void {
        try publication.verifyDirectory(dir, io, entry.parent.resource);
        const info = (try service.measure(io, dir, ".")) orelse return error.PermissionDenied;
        if (info.kind != .directory or !sameIdentity(entry.parent_id, info.identity)) return error.PermissionDenied;
        const relative = filesystem.relative(service.root.rootPath(), entry.parent.resource) orelse return error.PermissionDenied;
        var current = service.root.root.openDir(io, ".", .{ .follow_symlinks = false }) catch |err| return publication.ioError(err);
        defer current.close(io);
        var parts = std.mem.tokenizeScalar(u8, relative, '/');
        while (parts.next()) |part| {
            const child = current.openDir(io, part, .{ .follow_symlinks = false }) catch |err| return publication.ioError(err);
            current.close(io);
            current = child;
            const ancestor = (try service.measure(io, current, ".")) orelse return error.PermissionDenied;
            if (ancestor.kind != .directory or ancestor.identity.device != entry.parent_id.device) return error.PermissionDenied;
        }
        if (!sameEntry(info, try service.measure(io, current, "."))) return error.PermissionDenied;
    }

    fn authorizeRename(service: GuardedFileSystem, allocator: Allocator, io: Io, source_path: []const u8, source: Entry, target_path: []const u8, target: Entry) Error!void {
        try service.authorize(allocator, io, .@"fs:read", source.resource);
        _ = try service.verify(allocator, io, source_path, source);
        try service.authorize(allocator, io, .@"fs:write", source.resource);
        _ = try service.verify(allocator, io, source_path, source);
        try service.authorize(allocator, io, .@"fs:write", target.resource);
        _ = try service.verify(allocator, io, target_path, target);

        // A filesystem may resolve an existing destination spelling
        // differently from the explicitly requested name.
        const requested = std.fs.path.basename(target_path);
        const destination = try std.fs.path.join(allocator, &.{ target.parent.resource, requested });
        defer allocator.free(destination);
        if (!eql(u8, destination, target.resource)) try service.authorize(allocator, io, .@"fs:write", destination);
    }

    fn absolute(service: GuardedFileSystem, allocator: Allocator, name: []const u8) Error![]u8 {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.HostUnavailable;
        if (name.len == 0 or std.mem.findScalar(u8, name, 0) != null) return error.InvalidResource;
        const path = try std.fs.path.resolve(allocator, &.{ service.root.rootPath(), name });
        errdefer allocator.free(path);
        try filesystem.validateAbsolute(path);
        if (filesystem.relative(service.root.rootPath(), path) == null) return error.PermissionDenied;
        return path;
    }

    const Entry = struct {
        parent: kernel.Target,
        parent_id: metadata.Identity,
        resource: []const u8,
        info: ?metadata.Info,

        fn deinit(entry: *Entry, allocator: Allocator, io: Io) void {
            entry.parent.release(entry.parent.context, io);
            allocator.free(entry.resource);
            entry.* = undefined;
        }

        fn sameLocation(entry: Entry, other: Entry) bool {
            return eql(u8, entry.resource, other.resource) and sameIdentity(entry.parent_id, other.parent_id);
        }
    };

    fn locateWithMissingParents(service: GuardedFileSystem, allocator: Allocator, io: Io, path: []const u8) Error!Entry {
        return service.locate(allocator, io, path) catch |err| switch (err) {
            error.InvalidResource => service.locateMissingParent(allocator, io, path),
            else => err,
        };
    }

    // A missing parent is a normal force case. Prove the first absent
    // component relative to a held directory instead of treating a generic
    // path resolution failure as absence.
    fn locateMissingParent(service: GuardedFileSystem, allocator: Allocator, io: Io, path: []const u8) Error!Entry {
        const relative = filesystem.relative(service.root.rootPath(), path) orelse return error.PermissionDenied;
        var dir = service.root.root.openDir(io, ".", .{ .follow_symlinks = false }) catch |err| return publication.ioError(err);
        defer dir.close(io);
        var parts = std.mem.tokenizeScalar(u8, relative, '/');
        var part = parts.next() orelse return error.PermissionDenied;
        while (parts.next()) |next| {
            const child = dir.openDir(io, part, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return service.absentBelow(allocator, io, dir, path, part),
                error.NotDir => return error.PermissionDenied,
                else => return publication.ioError(err),
            };
            dir.close(io);
            dir = child;
            part = next;
        }
        // A parent is now present after the original resolution failed.
        return error.PermissionDenied;
    }

    fn absentBelow(service: GuardedFileSystem, allocator: Allocator, io: Io, held: Dir, path: []const u8, first: []const u8) Error!Entry {
        const start = @intFromPtr(first.ptr) - @intFromPtr(path.ptr);
        const ancestor = std.fs.path.dirname(path[0 .. start + first.len]) orelse return error.InvalidResource;
        const parent = try service.root.resolveForRead(allocator, io, ancestor);
        errdefer parent.release(parent.context, io);
        const named = filesystem.pinnedDirectory(parent) catch return error.PermissionDenied;
        const info = (try service.measure(io, held, ".")) orelse return error.PermissionDenied;
        if (info.kind != .directory or !sameEntry(info, try service.measure(io, named, "."))) return error.PermissionDenied;
        const part = std.posix.toPosixPath(first) catch return error.ResourceLimit;
        if (try service.measure(io, held, std.mem.sliceTo(&part, 0)) != null) return error.PermissionDenied;
        const resource = try std.fs.path.join(allocator, &.{ parent.resource, path[start..] });
        errdefer allocator.free(resource);
        try filesystem.validateAbsolute(resource);
        return .{ .parent = parent, .parent_id = info.identity, .resource = resource, .info = null };
    }

    fn locate(service: GuardedFileSystem, allocator: Allocator, io: Io, path: []const u8) Error!Entry {
        const root_entry = eql(u8, path, service.root.rootPath());
        const parent_path = if (root_entry) path else std.fs.path.dirname(path) orelse return error.InvalidResource;
        const parent = try service.root.resolveForRead(allocator, io, parent_path);
        errdefer parent.release(parent.context, io);
        const dir = filesystem.pinnedDirectory(parent) catch return error.PermissionDenied;
        const parent_info = (try service.measure(io, dir, ".")) orelse return error.PermissionDenied;
        if (parent_info.kind != .directory) return error.PermissionDenied;
        if (root_entry) return .{
            .parent = parent,
            .parent_id = parent_info.identity,
            .resource = try allocator.dupe(u8, parent.resource),
            .info = parent_info,
        };

        const leaf = std.posix.toPosixPath(std.fs.path.basename(path)) catch return error.ResourceLimit;
        const requested = std.mem.sliceTo(&leaf, 0);
        const info = try service.measure(io, dir, requested);
        var name_buffer: [Dir.max_path_bytes]u8 = undefined;
        const canonical = if (info) |entry|
            try service.probe.spelling(service.probe.context, io, dir, requested, parent_info.identity, entry.identity, &name_buffer)
        else
            requested;
        if (canonical.len == 0 or std.mem.findAny(u8, canonical, "/\x00") != null or
            eql(u8, canonical, ".") or eql(u8, canonical, "..")) return error.PermissionDenied;
        const resolved = try std.fs.path.join(allocator, &.{ parent.resource, canonical });
        errdefer allocator.free(resolved);
        try filesystem.validateAbsolute(resolved);
        const checked = std.posix.toPosixPath(canonical) catch return error.ResourceLimit;
        if (!sameEntry(info, try service.measure(io, dir, std.mem.sliceTo(&checked, 0)))) return error.PermissionDenied;
        return .{ .parent = parent, .parent_id = parent_info.identity, .resource = resolved, .info = info };
    }

    fn measure(service: GuardedFileSystem, io: Io, dir: Dir, leaf: [:0]const u8) kernel.HostError!?metadata.Info {
        const value = (try service.probe.stat(service.probe.context, io, dir, leaf)) orelse return null;
        if (value.kind == .sym_link or (value.kind == .file and value.nlink != 1)) return error.PermissionDenied;
        return value;
    }

    fn verify(service: GuardedFileSystem, allocator: Allocator, io: Io, path: []const u8, entry: Entry) Error!?metadata.Info {
        var current = service.locate(allocator, io, path) catch |err| switch (err) {
            error.InvalidResource => return error.PermissionDenied,
            else => return err,
        };
        defer current.deinit(allocator, io);
        if (!current.sameLocation(entry) or !sameEntry(current.info, entry.info)) return error.PermissionDenied;
        return current.info;
    }

    fn authorize(service: GuardedFileSystem, allocator: Allocator, io: Io, action: capability.Action, resource: []const u8) kernel.HostError!void {
        const claim = capability.Capability.init(action, resource) catch return error.InvalidResource;
        if (!service.ceiling.allows(claim)) return error.PermissionDenied;
        return service.grants.check(service.grants.context, allocator, io, claim, .null);
    }

    fn verifyBoundary(service: GuardedFileSystem, io: Io) Error!void {
        const named = service.root.reopenConfiguredRoot(io) catch |err| switch (err) {
            error.InvalidResource => return error.PermissionDenied,
            else => return err,
        };
        defer named.close(io);
        const held = try service.measure(io, service.root.root, ".");
        if (held == null or held.?.kind != .directory or !sameEntry(held, try service.measure(io, named, ".")))
            return error.PermissionDenied;
    }

    fn uncertain(service: GuardedFileSystem, stage: publication.Observer.Stage) Error {
        return publication.report(service.observer, stage, error.PublicationUncertain);
    }
};

fn sameIdentity(left: metadata.Identity, right: metadata.Identity) bool {
    return left.device == right.device and left.inode == right.inode;
}

fn sameEntry(left: ?metadata.Info, right: ?metadata.Info) bool {
    if (left) |value| {
        const expected = right orelse return false;
        return value.kind == expected.kind and sameIdentity(value.identity, expected.identity);
    }
    return right == null;
}
