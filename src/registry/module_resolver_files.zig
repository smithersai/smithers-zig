//! Bounded, descriptor-relative reads for registry static module resolution.
const std = @import("std");
const filesystem = @import("../platform_node/filesystem.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = Allocator.Error || Io.Cancelable || error{
    PermissionDenied,
    InvalidModulePath,
    UnsafeModulePath,
    ModuleFileChanged,
    ModuleFileTooLarge,
    ModuleFileUnreadable,
    UnsupportedModuleFileSystem,
};

pub const Kind = enum { missing, directory, file };
pub const Files = struct {
    context: ?*anyopaque,
    /// Input names are normalized, authority-relative POSIX paths.
    kind: *const fn (?*anyopaque, Io, []const u8) Error!Kind,
    /// Return owned bytes, or null for a missing path or a directory.
    read: *const fn (?*anyopaque, Allocator, Io, []const u8, usize) Error!?[]u8,
};

pub const Pinned = struct {
    /// Borrowed directory already authorized by the host. No ambient paths
    /// are opened, including when the resolver has an absolute identity label.
    root: Dir,
    leaf_opener: filesystem.LeafOpener = .native,

    pub fn files(self: *Pinned) Files {
        return .{ .context = self, .kind = kind, .read = read };
    }

    fn kind(context: ?*anyopaque, io: Io, path: []const u8) Error!Kind {
        const self: *Pinned = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        const located = (try self.locate(io, path)) orelse return .missing;
        defer located.close(io);
        return switch (located.named.kind) {
            .directory => .directory,
            .file => .file,
            else => error.UnsafeModulePath,
        };
    }

    fn read(context: ?*anyopaque, allocator: Allocator, io: Io, path: []const u8, max: usize) Error!?[]u8 {
        const self: *Pinned = @ptrCast(@alignCast(context orelse return error.UnsupportedModuleFileSystem));
        const located = (try self.locate(io, path)) orelse return null;
        defer located.close(io);
        if (located.named.kind == .directory) return null;
        if (located.named.size > max) return error.ModuleFileTooLarge;
        const opener = self.leaf_opener;
        const file = opener.open(opener.context, io, located.parent, located.name, .read) catch |err| return moved(err);
        defer file.close(io);
        const pinned = file.stat(io) catch |err| return fileError(err);
        if (!sameFile(located.named, pinned)) return error.ModuleFileChanged;
        try verifyLeaf(io, self.root, located.parent, file, path);
        const bytes = try allocator.alloc(u8, @intCast(pinned.size));
        errdefer allocator.free(bytes);
        const length = file.readPositionalAll(io, bytes, 0) catch |err| return fileError(err);
        if (length != bytes.len) return error.ModuleFileChanged;
        const final = file.stat(io) catch |err| return fileError(err);
        const named = located.parent.statFile(io, located.name, .{ .follow_symlinks = false }) catch |err| return moved(err);
        if (!sameFile(pinned, final) or !sameFile(pinned, named)) return error.ModuleFileChanged;
        try verifyLeaf(io, self.root, located.parent, file, path);
        try io.checkCancel();
        return bytes;
    }

    fn locate(self: *const Pinned, io: Io, path: []const u8) Error!?Located {
        if (!validRelative(path)) return error.InvalidModulePath;
        try io.checkCancel();
        var parent = self.root;
        var parent_owned = false;
        defer if (parent_owned) parent.close(io);
        var parts = std.mem.splitScalar(u8, path, '/');
        var name = parts.next().?;
        while (parts.next()) |part| {
            const info = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return null,
                else => return fileError(err),
            };
            if (info.kind == .file) return null;
            if (info.kind != .directory) return error.UnsafeModulePath;
            const next = parent.openDir(io, name, .{ .follow_symlinks = false }) catch |err| return moved(err);
            if (parent_owned) parent.close(io);
            parent = next;
            parent_owned = true;
            const pinned = parent.stat(io) catch |err| return fileError(err);
            if (pinned.kind != .directory or pinned.inode != info.inode) return error.ModuleFileChanged;
            name = part;
        }
        try verifyParent(io, self.root, parent, directory(path));
        const named = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return fileError(err),
        };
        switch (named.kind) {
            .file => if (named.nlink != 1) return error.UnsafeModulePath,
            .directory => {},
            else => return error.UnsafeModulePath,
        }
        try verifyParent(io, self.root, parent, directory(path));
        const result: Located = .{ .parent = parent, .owns_parent = parent_owned, .name = name, .named = named };
        parent_owned = false;
        return result;
    }
};

const Located = struct {
    parent: Dir,
    owns_parent: bool,
    name: []const u8,
    named: File.Stat,

    fn close(located: Located, io: Io) void {
        if (located.owns_parent) located.parent.close(io);
    }
};

pub fn validRelative(path: []const u8) bool {
    if (path.len == 0 or !std.unicode.utf8ValidateSlice(path) or std.mem.indexOfAny(u8, path, "\x00\\") != null)
        return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

pub fn directory(path: []const u8) []const u8 {
    return if (std.mem.lastIndexOfScalar(u8, path, '/')) |slash| path[0..slash] else "";
}

fn verifyParent(io: Io, root: Dir, parent: Dir, relative: []const u8) Error!void {
    var parent_buffer: [Dir.max_path_bytes]u8 = undefined;
    const parent_size = parent.realPath(io, &parent_buffer) catch |err| return fileError(err);
    try verifyNamed(io, root, parent_buffer[0..parent_size], relative);
}

fn verifyLeaf(io: Io, root: Dir, parent: Dir, file: File, relative: []const u8) Error!void {
    try verifyParent(io, root, parent, directory(relative));
    var file_buffer: [Dir.max_path_bytes]u8 = undefined;
    const file_size = file.realPath(io, &file_buffer) catch |err| return fileError(err);
    try verifyNamed(io, root, file_buffer[0..file_size], relative);
}

fn verifyNamed(io: Io, root: Dir, actual: []const u8, relative: []const u8) Error!void {
    var root_buffer: [Dir.max_path_bytes]u8 = undefined;
    const root_size = root.realPath(io, &root_buffer) catch |err| return fileError(err);
    const root_path = root_buffer[0..root_size];
    const suffix = if (relative.len == 0) "" else blk: {
        const prefix_size = root_size + @as(usize, if (root_size == 1) 0 else 1);
        if (actual.len <= root_size or actual.len < prefix_size or actual[prefix_size - 1] != '/') return error.ModuleFileChanged;
        break :blk actual[prefix_size..];
    };
    if (!std.mem.startsWith(u8, actual, root_path) or
        (relative.len == 0 and actual.len != root_size) or
        !std.mem.eql(u8, suffix, relative)) return error.ModuleFileChanged;
}

fn sameFile(before: File.Stat, after: File.Stat) bool {
    return after.kind == .file and after.nlink == 1 and before.inode == after.inode and before.size == after.size and
        before.mtime.nanoseconds == after.mtime.nanoseconds and before.ctime.nanoseconds == after.ctime.nanoseconds;
}

fn fileError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.Unsupported => error.UnsupportedModuleFileSystem,
        error.SymLinkLoop => error.UnsafeModulePath,
        else => error.ModuleFileUnreadable,
    };
}

fn moved(err: anyerror) Error {
    return switch (err) {
        error.FileNotFound, error.NotDir, error.IsDir => error.ModuleFileChanged,
        else => fileError(err),
    };
}
