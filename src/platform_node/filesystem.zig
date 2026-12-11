//! Descriptor-relative workspace reads and writes for kernel.FileSystem.
const std = @import("std");
const builtin = @import("builtin");
const kernel = @import("../kernel.zig");
const capability = @import("../capability.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Error = kernel.HostError;
const Access = kernel.FileSystem.Access;

const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

/// `std.Io` does not expose a standalone nonblocking leaf-open option.
pub const LeafOpener = struct {
    context: ?*anyopaque,
    open: *const fn (?*anyopaque, Io, Dir, []const u8, Access) OpenError!File,

    pub const OpenError = std.Io.Cancelable || std.posix.OpenError || error{Unsupported};
    pub const native: LeafOpener = .{ .context = null, .open = openPosix };

    fn openPosix(_: ?*anyopaque, io: Io, parent: Dir, name: []const u8, access: Access) OpenError!File {
        if (comptime !supported) return error.Unsupported;
        try io.checkCancel();
        const handle = try std.posix.openat(parent.handle, name, .{
            .ACCMODE = if (access == .read) .RDONLY else .WRONLY,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .NOCTTY = true,
        }, 0);
        return .{ .handle = handle, .flags = .{ .nonblocking = true } };
    }
};

pub const Options = struct {
    max_file_bytes: usize = 16 * 1024 * 1024,
    leaf_opener: LeafOpener = .native,
};

pub const LocalFileSystem = struct {
    allocator: Allocator,
    io: Io,
    root: Dir,
    root_path: []const u8,
    options: Options,

    /// The trusted configured root must be absolute and every component must be a directory.
    pub fn init(allocator: Allocator, io: Io, root_path: []const u8, options: Options) Error!LocalFileSystem {
        if (comptime !supported) return error.HostUnavailable;
        if (options.max_file_bytes == 0) return error.InvalidResource;
        try validateAbsolute(root_path);
        const root = try openRoot(io, root_path);
        errdefer root.close(io);
        const canonical = try realDirectory(allocator, io, root);
        return .{ .allocator = allocator, .io = io, .root = root, .root_path = canonical, .options = options };
    }

    fn openRoot(io: Io, root_path: []const u8) Error!Dir {
        var root = Dir.openDirAbsolute(io, "/", .{ .follow_symlinks = false }) catch |err| return classify(err);
        errdefer root.close(io);
        var parts = std.mem.tokenizeScalar(u8, root_path, '/');
        while (parts.next()) |part| {
            const child = root.openDir(io, part, .{ .follow_symlinks = false }) catch |err| return classify(err);
            root.close(io);
            root = child;
        }
        return root;
    }

    /// Open the configured name again for comparison with the held root.
    pub fn reopenConfiguredRoot(fs: *const LocalFileSystem, io: Io) Error!Dir {
        return openRoot(io, fs.root_path);
    }

    pub fn deinit(fs: *LocalFileSystem) void {
        fs.root.close(fs.io);
        fs.allocator.free(fs.root_path);
        fs.* = undefined;
    }

    /// Use this canonical path as kernel.Host.root for capability checks.
    pub fn rootPath(fs: *const LocalFileSystem) []const u8 {
        return fs.root_path;
    }

    pub fn service(fs: *LocalFileSystem) kernel.FileSystem {
        return .{ .context = fs, .resolve = resolve, .read = read, .write = write };
    }

    fn resolve(context: ?*anyopaque, allocator: Allocator, io: Io, boundary: []const u8, absolute: []const u8, access: Access) Error!kernel.Target {
        const fs: *const LocalFileSystem = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        if (!std.mem.eql(u8, boundary, fs.root_path)) return error.PermissionDenied;
        try validateAbsolute(absolute);
        const rel = relative(fs.root_path, absolute) orelse return error.PermissionDenied;
        try fs.checkRoot(allocator, io);

        var parent = fs.root.openDir(io, ".", .{ .follow_symlinks = false }) catch |err| return classify(err);
        var parent_owned = true;
        defer if (parent_owned) parent.close(io);
        var parts = std.mem.tokenizeScalar(u8, rel, '/');
        var name = parts.next() orelse {
            const path = try realDirectory(allocator, io, parent);
            errdefer allocator.free(path);
            if (!std.mem.eql(u8, path, fs.root_path)) return error.PermissionDenied;
            const target = try fs.pin(allocator, path, .{ .directory = parent }, access);
            parent_owned = false;
            return target;
        };
        while (parts.next()) |part| {
            const directory = parent.openDir(io, name, .{ .follow_symlinks = false }) catch |err| return classify(err);
            parent.close(io);
            parent = directory;
            name = part;
        }

        const parent_path = try realDirectory(allocator, io, parent);
        defer allocator.free(parent_path);
        if (relative(fs.root_path, parent_path) == null) return error.PermissionDenied;
        const opener = fs.options.leaf_opener;
        const file = opener.open(opener.context, io, parent, name, access) catch |err| switch (err) {
            error.FileNotFound => {
                if (access != .write) return classify(err);
                const separator = if (std.mem.eql(u8, parent_path, "/")) "" else "/";
                const path = try std.mem.concat(allocator, u8, &.{ parent_path, separator, name });
                errdefer allocator.free(path);
                try validateAbsolute(path);
                const target = try fs.pin(allocator, path, .{ .create = parent }, access);
                parent_owned = false;
                return target;
            },
            error.IsDir => {
                const directory = parent.openDir(io, name, .{ .follow_symlinks = false }) catch |reason| return classify(reason);
                errdefer directory.close(io);
                const path = try realDirectory(allocator, io, directory);
                errdefer allocator.free(path);
                try validateChild(parent_path, path);
                return fs.pin(allocator, path, .{ .directory = directory }, access);
            },
            else => return classify(err),
        };
        errdefer file.close(io);
        const stat = file.stat(io) catch |err| return classify(err);
        const node: Node = switch (stat.kind) {
            .file => blk: {
                if (stat.nlink > 1) return error.PermissionDenied;
                break :blk .{ .file = file };
            },
            .directory => .{ .directory = .{ .handle = file.handle } },
            else => return error.PermissionDenied,
        };
        const path = try realFile(allocator, io, file);
        errdefer allocator.free(path);
        try validateChild(parent_path, path);
        return fs.pin(allocator, path, node, access);
    }

    pub fn checkRoot(fs: *const LocalFileSystem, allocator: Allocator, io: Io) Error!void {
        const current = try realDirectory(allocator, io, fs.root);
        defer allocator.free(current);
        if (!std.mem.eql(u8, current, fs.root_path)) return error.PermissionDenied;
    }

    fn pin(fs: *const LocalFileSystem, allocator: Allocator, absolute: []const u8, node: Node, access: Access) Error!kernel.Target {
        const target = try allocator.create(Pinned);
        target.* = .{ .owner = fs, .allocator = allocator, .path = absolute, .node = node, .access = access };
        return .{ .resource = absolute, .context = target, .release = release };
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, raw: kernel.Target, maximum: usize) Error![]u8 {
        const fs: *const LocalFileSystem = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        const target = try fs.resolveHandle(raw, .read);
        if (target.node != .file) return error.InvalidResource;
        const file = target.node.file;
        const limit = @min(maximum, fs.options.max_file_bytes);
        const stat = file.stat(io) catch |err| return classify(err);
        if (stat.kind != .file or stat.nlink > 1) return error.PermissionDenied;
        if (stat.size > limit) return error.ResourceLimit;

        var result: std.ArrayList(u8) = .empty;
        defer result.deinit(allocator);
        var chunk: [16 * 1024]u8 = undefined;
        while (true) {
            const remaining = limit - result.items.len;
            const count = file.readPositional(io, &.{chunk[0..@min(remaining +| 1, chunk.len)]}, result.items.len) catch |err| return classify(err);
            if (count > remaining) return error.ResourceLimit;
            if (count == 0) break;
            try result.appendSlice(allocator, chunk[0..count]);
        }
        return result.toOwnedSlice(allocator);
    }

    fn write(context: ?*anyopaque, io: Io, raw: kernel.Target, bytes: []const u8) Error!void {
        const fs: *const LocalFileSystem = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        const target = try fs.resolveHandle(raw, .write);
        if (bytes.len > fs.options.max_file_bytes) return error.ResourceLimit;
        try io.checkCancel();
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        switch (target.node) {
            .file => |file| {
                try checkedRegular(file, io);
                file.setLength(io, 0) catch |err| return classify(err);
                try writeAndSync(file, io, bytes);
            },
            .directory => return error.InvalidResource,
            .create => |parent| {
                var buffer: [Dir.max_path_bytes]u8 = undefined;
                const length = parent.realPath(io, &buffer) catch |err| return classify(err);
                const expected = std.fs.path.dirname(target.path) orelse return error.InvalidResource;
                if (!std.mem.eql(u8, buffer[0..length], expected)) return error.PermissionDenied;
                const file = parent.createFile(io, std.fs.path.basename(target.path), .{
                    .exclusive = true,
                    .truncate = false,
                }) catch |err| return classify(err);
                defer file.close(io);
                try checkedRegular(file, io);
                try writeAndSync(file, io, bytes);
            },
        }
    }

    fn resolveHandle(fs: *const LocalFileSystem, raw: kernel.Target, access: Access) Error!*const Pinned {
        const target = try fromTarget(raw);
        if (target.owner != fs or target.access != access) return error.PermissionDenied;
        return target;
    }

    pub fn resolveForRead(fs: *const LocalFileSystem, allocator: Allocator, io: Io, path: []const u8) Error!kernel.Target {
        return resolve(@constCast(fs), allocator, io, fs.root_path, path, .read);
    }

    /// A sync uses the original inode, and refuses a moved directory even
    /// when the old name now refers to another directory.
    pub fn directoryForSync(fs: *const LocalFileSystem, allocator: Allocator, io: Io, raw: kernel.Target) Error!Dir {
        const target = try fs.resolveHandle(raw, .read);
        if (target.node != .directory) return error.InvalidResource;
        try fs.checkRoot(allocator, io);
        const dir = target.node.directory;
        const path = try realDirectory(allocator, io, dir);
        defer allocator.free(path);
        if (!std.mem.eql(u8, target.path, path)) return error.PermissionDenied;
        const current = fs.resolveForRead(allocator, io, path) catch |err| switch (err) {
            error.InvalidResource => return error.PermissionDenied,
            else => return err,
        };
        defer current.release(current.context, io);
        const named = pinnedDirectory(current) catch return error.PermissionDenied;
        const held_stat = dir.stat(io) catch |err| return classify(err);
        const named_stat = named.stat(io) catch |err| return classify(err);
        if (held_stat.inode != named_stat.inode) return error.PermissionDenied;
        return dir;
    }
};

const Node = union(enum) { file: File, directory: Dir, create: Dir };
const Pinned = struct { owner: *const LocalFileSystem, allocator: Allocator, path: []const u8, node: Node, access: Access };

fn release(context: ?*anyopaque, io: Io) void {
    const target: *Pinned = @ptrCast(@alignCast(context orelse return));
    switch (target.node) {
        .file => |file| file.close(io),
        .directory, .create => |directory| directory.close(io),
    }
    const allocator = target.allocator;
    allocator.free(target.path);
    allocator.destroy(target);
}

fn fromTarget(raw: kernel.Target) Error!*const Pinned {
    if (raw.release != release) return error.InvalidResource;
    const target: *const Pinned = @ptrCast(@alignCast(raw.context orelse return error.InvalidResource));
    if (!std.mem.eql(u8, raw.resource, target.path)) return error.InvalidResource;
    return target;
}

/// The returned descriptor borrows the kernel target's lifetime.
pub fn pinnedDirectory(raw: kernel.Target) Error!Dir {
    const target = try fromTarget(raw);
    return switch (target.node) {
        .directory => |directory| directory,
        else => error.InvalidResource,
    };
}

/// The returned regular file borrows the pinned target's lifetime.
pub fn pinnedFile(raw: kernel.Target) Error!File {
    const target = try fromTarget(raw);
    return switch (target.node) {
        .file => |file| file,
        else => error.InvalidResource,
    };
}

fn checkedRegular(file: File, io: Io) Error!void {
    const stat = file.stat(io) catch |err| return classify(err);
    if (stat.kind != .file or stat.nlink != 1) return error.PermissionDenied;
}

fn writeAndSync(file: File, io: Io, bytes: []const u8) Error!void {
    var written: usize = 0;
    while (written < bytes.len) {
        const count = file.writePositional(io, &.{bytes[written..]}, written) catch |err| return classify(err);
        if (count == 0) return error.HostUnavailable;
        written += count;
    }
    file.sync(io) catch |err| return classify(err);
}

pub fn relative(root: []const u8, candidate: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, root, candidate)) return "";
    if (std.mem.eql(u8, root, "/")) return if (std.mem.startsWith(u8, candidate, "/")) candidate[1..] else null;
    if (!std.mem.startsWith(u8, candidate, root) or candidate.len <= root.len or candidate[root.len] != '/') return null;
    return candidate[root.len + 1 ..];
}

pub fn validateAbsolute(path: []const u8) Error!void {
    if (path.len == 0 or path[0] != '/' or path.len > capability.max_resource_length or
        !std.unicode.utf8ValidateSlice(path) or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidResource;
    var parts = std.mem.tokenizeScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, "..") or std.mem.eql(u8, part, ".")) return error.PermissionDenied;
    }
}

pub fn validateChild(parent: []const u8, path: []const u8) Error!void {
    const suffix = relative(parent, path) orelse return error.PermissionDenied;
    if (suffix.len == 0 or std.mem.indexOfScalar(u8, suffix, '/') != null) return error.PermissionDenied;
}

pub fn realDirectory(allocator: Allocator, io: Io, directory: Dir) Error![]u8 {
    var buffer: [Dir.max_path_bytes]u8 = undefined;
    const length = directory.realPath(io, &buffer) catch |err| return classify(err);
    try validateAbsolute(buffer[0..length]);
    return allocator.dupe(u8, buffer[0..length]);
}

fn realFile(allocator: Allocator, io: Io, file: File) Error![]u8 {
    var buffer: [Dir.max_path_bytes]u8 = undefined;
    const length = file.realPath(io, &buffer) catch |err| return classify(err);
    try validateAbsolute(buffer[0..length]);
    return allocator.dupe(u8, buffer[0..length]);
}

fn classify(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.AccessDenied, error.PermissionDenied, error.SymLinkLoop, error.NotDir, error.ReadOnlyFileSystem => error.PermissionDenied,
        error.FileTooBig, error.NameTooLong => error.ResourceLimit,
        error.BadPathName, error.FileNotFound, error.PathAlreadyExists, error.IsDir => error.InvalidResource,
        else => error.HostUnavailable,
    };
}
