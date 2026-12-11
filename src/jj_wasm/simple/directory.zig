// SPDX-License-Identifier: Apache-2.0
//! Read-only access to the pinned Jujutsu SimpleBackend directory layout.
const std = @import("std");
const builtin = @import("builtin");
const object = @import("object.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Kind = object.Kind;
pub const Id = object.Id;
pub const Error = Allocator.Error || Io.Cancelable || error{
    UnsupportedPlatform,
    UnsupportedStore,
    ObjectNotFound,
    UnsafePath,
    NonRegularObject,
    ObjectTooLarge,
    ObjectChanged,
    ReadFailed,
};

pub const Openers = struct {
    context: ?*anyopaque = null,
    /// Open one directory component without following links.
    directory: *const fn (?*anyopaque, Io, Dir, []const u8) Error!Dir = openDirectory,
    /// Open one leaf read-only, nonblocking, and without following links.
    leaf: *const fn (?*anyopaque, Io, Dir, []const u8) Error!File = openLeaf,
};

pub const Options = struct {
    max_object_bytes: usize = object.max_object_bytes,
    openers: Openers = .{},
};

pub const Reader = struct {
    io: Io,
    options: Options,
    store: Dir,
    op_store: Dir,

    /// `repo` is an already pinned `.jj/repo` directory. Reader borrows it
    /// during admission and owns only the two verified child descriptors.
    pub fn open(io: Io, repo: Dir, options: Options) Error!Reader {
        try io.checkCancel();
        const store = try options.openers.directory(options.openers.context, io, repo, "store");
        errdefer store.close(io);
        try checkMarker(io, options.openers, store, "Simple");
        const op_store = try options.openers.directory(options.openers.context, io, repo, "op_store");
        errdefer op_store.close(io);
        try checkMarker(io, options.openers, op_store, "simple_op_store");
        return .{ .io = io, .options = options, .store = store, .op_store = op_store };
    }

    pub fn deinit(reader: *Reader) void {
        reader.op_store.close(reader.io);
        reader.store.close(reader.io);
        reader.* = undefined;
    }

    /// Caller owns the returned bytes. Virtual roots and content identity
    /// verification are handled by the typed object readers.
    pub fn read(reader: *const Reader, allocator: Allocator, kind: Kind, id: Id) Error![]u8 {
        try reader.io.checkCancel();
        const store = switch (kind) {
            .commit, .tree, .file, .symlink => reader.store,
            .operation, .view => reader.op_store,
        };
        const name = switch (kind) {
            .commit => "commits",
            .tree => "trees",
            .file => "files",
            .symlink => "symlinks",
            .operation => "operations",
            .view => "views",
        };
        const openers = reader.options.openers;
        const folder = try openers.directory(openers.context, reader.io, store, name);
        defer folder.close(reader.io);
        const hex = object.hex(id);
        const opened = try openRegular(reader.io, openers, folder, &hex, reader.options.max_object_bytes);
        defer opened.file.close(reader.io);
        const result = try allocator.alloc(u8, @intCast(opened.stat.size));
        errdefer allocator.free(result);
        try readExact(reader.io, opened, result);
        return result;
    }
};

const Opened = struct { file: File, stat: File.Stat };

fn checkMarker(io: Io, openers: Openers, directory: Dir, expected: []const u8) Error!void {
    var buffer: [32]u8 = undefined;
    const opened = openRegular(io, openers, directory, "type", buffer.len) catch |err| switch (err) {
        error.ObjectTooLarge => return error.UnsupportedStore,
        else => |other| return other,
    };
    defer opened.file.close(io);
    const bytes = buffer[0..@intCast(opened.stat.size)];
    try readExact(io, opened, bytes);
    if (!std.mem.eql(u8, bytes, expected)) return error.UnsupportedStore;
}

fn openRegular(io: Io, openers: Openers, folder: Dir, name: []const u8, limit: usize) Error!Opened {
    try io.checkCancel();
    const named = folder.statFile(io, name, .{ .follow_symlinks = false }) catch |err| return translate(err);
    try checkRegular(named);
    if (named.size > limit) return error.ObjectTooLarge;
    const file = try openers.leaf(openers.context, io, folder, name);
    errdefer file.close(io);
    const pinned = file.stat(io) catch |err| return translate(err);
    try checkRegular(pinned);
    if (pinned.size > limit) return error.ObjectTooLarge;
    if (!sameFile(named, pinned)) return error.ObjectChanged;
    return .{ .file = file, .stat = pinned };
}

fn readExact(io: Io, opened: Opened, bytes: []u8) Error!void {
    const actual = opened.file.readPositionalAll(io, bytes, 0) catch |err| return translate(err);
    if (actual != bytes.len) return error.ObjectChanged;
    const latest = opened.file.stat(io) catch |err| return translate(err);
    try checkRegular(latest);
    if (!sameFile(opened.stat, latest)) return error.ObjectChanged;
    try io.checkCancel();
}

fn checkRegular(stat: File.Stat) Error!void {
    if (stat.kind == .sym_link) return error.UnsafePath;
    if (stat.kind != .file) return error.NonRegularObject;
    if (stat.nlink != 1) return error.UnsafePath;
}

fn sameFile(before: File.Stat, after: File.Stat) bool {
    return before.inode == after.inode and before.size == after.size and
        before.mtime.nanoseconds == after.mtime.nanoseconds and before.ctime.nanoseconds == after.ctime.nanoseconds;
}

fn openDirectory(_: ?*anyopaque, io: Io, parent: Dir, name: []const u8) Error!Dir {
    try io.checkCancel();
    return switch (comptime builtin.os.tag) {
        .linux, .macos => parent.openDir(io, name, .{ .follow_symlinks = false }) catch |err| translate(err),
        .wasi => .{ .handle = try openWasi(io, parent, name, .directory) },
        else => error.UnsupportedPlatform,
    };
}

fn openLeaf(_: ?*anyopaque, io: Io, parent: Dir, name: []const u8) Error!File {
    try io.checkCancel();
    const handle = switch (comptime builtin.os.tag) {
        .linux, .macos => std.posix.openat(parent.handle, name, .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .NOCTTY = true,
        }, 0) catch |err| return translate(err),
        .wasi => try openWasi(io, parent, name, .leaf),
        else => return error.UnsupportedPlatform,
    };
    return .{ .handle = handle, .flags = .{ .nonblocking = true } };
}

fn openWasi(io: Io, parent: Dir, name: []const u8, kind: enum { directory, leaf }) Error!std.os.wasi.fd_t {
    const wasi = std.os.wasi;
    const directory = kind == .directory;
    const base: wasi.rights_t = if (directory)
        .{ .PATH_OPEN = true, .PATH_FILESTAT_GET = true, .FD_FILESTAT_GET = true }
    else
        .{ .FD_READ = true, .FD_SEEK = true, .FD_TELL = true, .FD_FILESTAT_GET = true };
    const inheriting: wasi.rights_t = if (directory)
        .{ .PATH_OPEN = true, .PATH_FILESTAT_GET = true, .FD_READ = true, .FD_SEEK = true, .FD_TELL = true, .FD_FILESTAT_GET = true }
    else
        .{};
    while (true) {
        try io.checkCancel();
        var fd: wasi.fd_t = undefined;
        switch (wasi.path_open(parent.handle, .{}, name.ptr, name.len, .{ .DIRECTORY = directory }, base, inheriting, .{ .NONBLOCK = !directory }, &fd)) {
            .SUCCESS => return fd,
            .INTR => continue,
            .NOENT => return error.ObjectNotFound,
            .LOOP, .NOTDIR, .NOTCAPABLE, .PERM, .ACCES, .INVAL, .NAMETOOLONG => return error.UnsafePath,
            .ISDIR => return error.NonRegularObject,
            .FBIG, .OVERFLOW => return error.ObjectTooLarge,
            .NOSYS, .OPNOTSUPP => return error.UnsupportedPlatform,
            else => return error.ReadFailed,
        }
    }
}

fn translate(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.FileNotFound => error.ObjectNotFound,
        error.IsDir, error.Streaming, error.WouldBlock => error.NonRegularObject,
        error.SymLinkLoop, error.NotDir, error.AccessDenied, error.PermissionDenied, error.BadPathName, error.NameTooLong, error.PathEscapesDirectory => error.UnsafePath,
        error.FileTooBig => error.ObjectTooLarge,
        else => error.ReadFailed,
    };
}

test {
    _ = @import("directory_conformance.zig");
}
