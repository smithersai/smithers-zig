//! Copy operands resolved and held by physical parent and file identity.
const std = @import("std");
const filesystem = @import("filesystem.zig");
const metadata = @import("metadata.zig");
const mutation = @import("metadata_mutation.zig");
const publication = @import("publication.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
pub const Error = publication.Error;
pub const Isolation = @import("directory_rename.zig").Authority.Isolation;
pub const Options = struct { no_clobber: bool = false };

pub const Resolver = struct {
    root: *const filesystem.LocalFileSystem,
    probe: metadata.Probe,
    pins: mutation.Port,

    pub fn identity(resolver: Resolver, io: Io) Error!metadata.Identity {
        const root = try resolver.directoryIdentity(io, resolver.root.root);
        try resolver.verifyRoot(io, root);
        return root;
    }

    pub fn open(resolver: Resolver, allocator: Allocator, io: Io, root: metadata.Identity, path: []const u8) Error!Operand {
        const absolute_parent = std.fs.path.dirname(path) orelse return error.InvalidResource;
        const dir = try resolver.walk(io, root, absolute_parent);
        errdefer dir.close(io);
        const directory = try resolver.directoryIdentity(io, dir);
        const parent = try filesystem.realDirectory(allocator, io, dir);
        errdefer allocator.free(parent);
        const requested = std.posix.toPosixPath(std.fs.path.basename(path)) catch return error.ResourceLimit;
        const request = std.mem.sliceTo(&requested, 0);
        const initial = try resolver.measure(io, dir, request);
        if (initial) |info| {
            if (info.identity.device != root.device) return error.PermissionDenied;
        }
        var buffer: [Dir.max_path_bytes]u8 = undefined;
        const canonical = if (initial) |info|
            try resolver.probe.spelling(resolver.probe.context, io, dir, request, directory, info.identity, &buffer)
        else
            request;
        if (canonical.len == 0 or std.mem.findAny(u8, canonical, "/\x00") != null or
            std.mem.eql(u8, canonical, ".") or std.mem.eql(u8, canonical, "..")) return error.PermissionDenied;
        const resource = try std.fs.path.joinZ(allocator, &.{ parent, canonical });
        errdefer allocator.free(resource);
        try filesystem.validateAbsolute(resource);
        const leaf = resource[resource.len - canonical.len .. :0];
        const pin = if (initial != null) try resolver.pins.open(resolver.pins.context, io, dir, leaf) else null;
        errdefer if (pin) |file| file.close(io);
        const operand: Operand = .{
            .directory = directory,
            .dir = dir,
            .parent = parent,
            .resource = resource,
            .leaf = leaf,
            .initial = initial,
            .pin = pin,
        };
        try resolver.verify(io, root, operand);
        return operand;
    }

    pub fn verify(resolver: Resolver, io: Io, root: metadata.Identity, operand: Operand) Error!void {
        try resolver.verifyParent(io, root, operand);
        const named = try resolver.measure(io, operand.dir, operand.leaf);
        if (operand.initial) |expected| {
            const pin = operand.pin orelse return error.FileChanged;
            const held = try resolver.pins.stat(resolver.pins.context, io, pin);
            if (!sameVersion(expected, held) or !sameVersion(expected, named orelse return error.FileChanged)) return error.FileChanged;
        } else if (named != null) return error.FileChanged;
    }

    pub fn verifyParent(resolver: Resolver, io: Io, root: metadata.Identity, operand: Operand) Error!void {
        try publication.verifyDirectory(operand.dir, io, operand.parent);
        const named = try resolver.walk(io, root, operand.parent);
        defer named.close(io);
        if (!std.meta.eql(operand.directory, try resolver.directoryIdentity(io, named)) or
            !std.meta.eql(operand.directory, try resolver.directoryIdentity(io, operand.dir)))
            return error.FileChanged;
    }

    pub fn access(resolver: Resolver, io: Io, operand: Operand, access_mode: enum { read, write }) Error!File {
        const initial = operand.initial orelse return error.FileChanged;
        const opener = resolver.root.options.leaf_opener;
        const file = opener.open(opener.context, io, operand.dir, operand.leaf, if (access_mode == .read) .read else .write) catch |err| switch (err) {
            error.FileNotFound, error.NotDir, error.IsDir => return error.FileChanged,
            else => return publication.ioError(err),
        };
        errdefer file.close(io);
        if (!sameVersion(initial, try resolver.describe(io, file))) return error.FileChanged;
        return file;
    }

    pub fn contents(resolver: Resolver, allocator: Allocator, io: Io, file: File, initial: metadata.Info) Error![]u8 {
        if (initial.size > resolver.root.options.max_file_bytes) return error.ResourceLimit;
        const bytes = try allocator.alloc(u8, @intCast(initial.size));
        errdefer allocator.free(bytes);
        const count = file.readPositionalAll(io, bytes, 0) catch |err| return publication.ioError(err);
        var extra: [1]u8 = undefined;
        const trailing = file.readPositional(io, &.{&extra}, initial.size) catch |err| return publication.ioError(err);
        if (count != bytes.len or trailing != 0 or !sameVersion(initial, try resolver.describe(io, file)))
            return error.FileChanged;
        return bytes;
    }

    pub fn describe(resolver: Resolver, io: Io, file: File) Error!metadata.Info {
        return resolver.pins.stat(resolver.pins.context, io, file);
    }

    pub fn measure(resolver: Resolver, io: Io, dir: Dir, leaf: [:0]const u8) Error!?metadata.Info {
        const info = (try resolver.probe.stat(resolver.probe.context, io, dir, leaf)) orelse return null;
        if (info.kind != .file or info.nlink != 1) return error.PermissionDenied;
        return info;
    }

    fn walk(resolver: Resolver, io: Io, root: metadata.Identity, absolute: []const u8) Error!Dir {
        try resolver.verifyRoot(io, root);
        const relative = filesystem.relative(resolver.root.rootPath(), absolute) orelse return error.PermissionDenied;
        var dir = try publication.syncable(resolver.root.root, io);
        errdefer dir.close(io);
        var parts = std.mem.tokenizeScalar(u8, relative, '/');
        while (parts.next()) |part| {
            const child = dir.openDir(io, part, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                error.NotDir, error.SymLinkLoop => return error.PermissionDenied,
                else => return publication.ioError(err),
            };
            dir.close(io);
            dir = child;
            if ((try resolver.directoryIdentity(io, dir)).device != root.device) return error.PermissionDenied;
        }
        return dir;
    }

    fn verifyRoot(resolver: Resolver, io: Io, expected: metadata.Identity) Error!void {
        const named = resolver.root.reopenConfiguredRoot(io) catch |err| switch (err) {
            error.InvalidResource => return error.PermissionDenied,
            else => return err,
        };
        defer named.close(io);
        if (!std.meta.eql(expected, try resolver.directoryIdentity(io, named)) or
            !std.meta.eql(expected, try resolver.directoryIdentity(io, resolver.root.root))) return error.PermissionDenied;
    }

    fn directoryIdentity(resolver: Resolver, io: Io, dir: Dir) Error!metadata.Identity {
        const info = (try resolver.probe.stat(resolver.probe.context, io, dir, ".")) orelse return error.PermissionDenied;
        if (info.kind != .directory) return error.PermissionDenied;
        return info.identity;
    }
};

pub const Operand = struct {
    directory: metadata.Identity,
    dir: Dir,
    parent: []const u8,
    resource: [:0]const u8,
    leaf: [:0]const u8,
    initial: ?metadata.Info,
    pin: ?File,

    pub fn deinit(operand: Operand, allocator: Allocator, io: Io) void {
        if (operand.pin) |file| file.close(io);
        operand.dir.close(io);
        allocator.free(operand.resource);
        allocator.free(operand.parent);
    }
};

pub fn sameVersion(left: metadata.Info, right: metadata.Info) bool {
    return sameFile(left, right) and left.ctime_ns == right.ctime_ns;
}

/// Rename may update ctime. Other metadata and the exact inode remain bound.
pub fn sameFile(left: metadata.Info, right: metadata.Info) bool {
    return left.kind == .file and right.kind == .file and left.nlink == 1 and right.nlink == 1 and
        std.meta.eql(left.identity, right.identity) and left.size == right.size and left.mode == right.mode and
        left.uid == right.uid and left.gid == right.gid and left.mtime_ns == right.mtime_ns;
}
