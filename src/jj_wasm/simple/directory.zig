// SPDX-License-Identifier: Apache-2.0
//! Read-only access to the pinned Jujutsu SimpleBackend directory layout.
const std = @import("std");
const builtin = @import("builtin");
const object = @import("object.zig");
const proto = @import("proto.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Kind = object.Kind;
pub const Id = object.Id;
pub const max_index_segment_bytes = 64 * 1024 * 1024;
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
pub const HeadsError = Error || error{
    NoOperationHeads,
    InvalidOperationHead,
    OperationHeadsLimit,
};

pub const OperationPrefixError = Error || error{ InvalidOperationPrefix, OperationLookupLimit };
pub const OperationResolution = union(enum) { found: Id, ambiguous, no_match };

pub const Openers = struct {
    context: ?*anyopaque = null,
    /// Open one directory component without following links.
    directory: *const fn (?*anyopaque, Io, Dir, []const u8) Error!Dir = openDirectory,
    /// Open one fresh directory cursor without following links.
    iterable_directory: *const fn (?*anyopaque, Io, Dir, []const u8) Error!Dir = openIterableDirectory,
    /// Open one leaf read-only, nonblocking, and without following links.
    leaf: *const fn (?*anyopaque, Io, Dir, []const u8) Error!File = openLeaf,
};

pub const Options = struct {
    max_object_bytes: usize = object.max_object_bytes,
    max_segment_bytes: usize = max_index_segment_bytes,
    max_head_entries: usize = 100_000,
    openers: Openers = .{},
};

pub const Reader = struct {
    io: Io,
    options: Options,
    repo: Dir,
    store: Dir,
    op_store: Dir,

    /// `repo` is an already pinned `.jj/repo` directory. Reader borrows it
    /// during admission and owns its duplicate plus the two verified children.
    pub fn open(io: Io, repo: Dir, options: Options) Error!Reader {
        try io.checkCancel();
        const store = try options.openers.directory(options.openers.context, io, repo, "store");
        errdefer store.close(io);
        try checkMarker(io, options.openers, store, "Simple");
        const op_store = try options.openers.directory(options.openers.context, io, repo, "op_store");
        errdefer op_store.close(io);
        try checkMarker(io, options.openers, op_store, "simple_op_store");
        const repo_copy = try options.openers.directory(options.openers.context, io, repo, ".");
        return .{ .io = io, .options = options, .repo = repo_copy, .store = store, .op_store = op_store };
    }

    pub fn deinit(reader: *Reader) void {
        reader.op_store.close(reader.io);
        reader.store.close(reader.io);
        reader.repo.close(reader.io);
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
        return reader.readObject(allocator, store, name, id, reader.options.max_object_bytes);
    }

    /// Head entries encode identity entirely in their names. The returned IDs
    /// are owned and sorted, and an explicitly listed zero ID remains the root.
    pub fn readOperationHeads(reader: *const Reader, allocator: Allocator) HeadsError![]Id {
        try reader.io.checkCancel();
        const openers = reader.options.openers;
        const store = try openers.directory(openers.context, reader.io, reader.repo, "op_heads");
        defer store.close(reader.io);
        try checkMarker(reader.io, openers, store, "simple_op_heads_store");
        const folder = try openers.iterable_directory(openers.context, reader.io, store, "heads");
        defer folder.close(reader.io);
        return readHeadNames(reader.io, allocator, folder, reader.options.max_head_entries);
    }

    /// Resolve a lower-case hex operation prefix, including the virtual root.
    /// A matched object still has to pass the authenticated object reader.
    pub fn resolveOperationPrefix(reader: *const Reader, prefix: []const u8, max_entries: usize) OperationPrefixError!OperationResolution {
        try reader.io.checkCancel();
        if (prefix.len == 0 or prefix.len > 128) return error.InvalidOperationPrefix;
        var root = true;
        for (prefix) |byte| {
            switch (byte) {
                '0'...'9', 'a'...'f' => {},
                else => return error.InvalidOperationPrefix,
            }
            if (byte != '0') root = false;
        }
        if (prefix.len == 128 and root) return .{ .found = @splat(0) };

        const openers = reader.options.openers;
        const io = reader.io;
        if (prefix.len == 128) {
            const folder = try openers.directory(openers.context, io, reader.op_store, "operations");
            defer folder.close(io);
            const stat = folder.statFile(io, prefix, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return .no_match,
                else => return translate(err),
            };
            try checkRegular(stat);
            return .{ .found = object.parseId(prefix) catch return error.InvalidOperationPrefix };
        }
        const folder = try openers.iterable_directory(openers.context, io, reader.op_store, "operations");
        defer folder.close(io);
        var iterator = folder.iterateAssumeFirstIteration();
        var selected: ?Id = if (root) @splat(0) else null;
        var checked: usize = 0;
        while (iterator.next(io) catch |err| return translate(err)) |entry| {
            try io.checkCancel();
            if (checked == max_entries) return error.OperationLookupLimit;
            checked += 1;
            if (entry.name.len != 128 or !std.mem.startsWith(u8, entry.name, prefix)) continue;
            const id = object.parseId(entry.name) catch continue;
            const canonical = object.hex(id);
            if (!std.mem.eql(u8, &canonical, entry.name)) continue;
            if (selected != null) return .ambiguous;
            selected = id;
        }
        return if (selected) |id| .{ .found = id } else .no_match;
    }

    /// Reads the DefaultIndexStore operation-to-commit-index association.
    pub fn readIndexLink(reader: *const Reader, allocator: Allocator, operation_id: Id) Error![]u8 {
        return reader.readIndex(allocator, "op_links", operation_id, @min(reader.options.max_object_bytes, proto.max_message_bytes));
    }

    /// Reads a DefaultIndexStore commit segment. Its schema and identity are
    /// validated by the commit-index decoder.
    pub fn readIndexSegment(reader: *const Reader, allocator: Allocator, segment_id: Id) Error![]u8 {
        return reader.readIndex(allocator, "segments", segment_id, @min(reader.options.max_segment_bytes, max_index_segment_bytes));
    }

    fn readIndex(reader: *const Reader, allocator: Allocator, subdir: []const u8, id: Id, limit: usize) Error![]u8 {
        try reader.io.checkCancel();
        const openers = reader.options.openers;
        const index = try openers.directory(openers.context, reader.io, reader.repo, "index");
        defer index.close(reader.io);
        try checkMarker(reader.io, openers, index, "default");
        return reader.readObject(allocator, index, subdir, id, limit);
    }

    fn readObject(reader: *const Reader, allocator: Allocator, store: Dir, name: []const u8, id: Id, limit: usize) Error![]u8 {
        const openers = reader.options.openers;
        const folder = try openers.directory(openers.context, reader.io, store, name);
        defer folder.close(reader.io);
        const hex = object.hex(id);
        return readRegular(allocator, reader.io, openers, folder, &hex, limit);
    }
};

/// Read a fresh iterable handle pinned by the caller to the heads directory.
pub fn readHeadNames(io: Io, allocator: Allocator, folder: Dir, max_entries: usize) HeadsError![]Id {
    var iterator = folder.iterateAssumeFirstIteration();
    var heads = std.ArrayList(Id).empty;
    defer heads.deinit(allocator);
    var seen: usize = 0;
    while (iterator.next(io) catch |err| return translate(err)) |entry| {
        try io.checkCancel();
        if (seen == max_entries) return error.OperationHeadsLimit;
        seen += 1;
        if (!std.unicode.utf8ValidateSlice(entry.name)) return error.InvalidOperationHead;
        if (!isHexName(entry.name)) continue;
        const id = object.parseId(entry.name) catch return error.InvalidOperationHead;
        try heads.append(allocator, id);
    }
    try io.checkCancel();
    if (heads.items.len == 0) return error.NoOperationHeads;
    std.mem.sortUnstable(Id, heads.items, {}, idLessThan);
    return heads.toOwnedSlice(allocator);
}

/// Read a bounded, verified regular file from a pinned directory.
pub fn readRegular(allocator: Allocator, io: Io, openers: Openers, folder: Dir, name: []const u8, maximum: usize) Error![]u8 {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or
        std.mem.findAny(u8, name, &.{ 0, '/', '\\' }) != null) return error.UnsafePath;
    const opened = try openRegular(io, openers, folder, name, maximum);
    defer opened.file.close(io);
    const result = try allocator.alloc(u8, @intCast(opened.stat.size));
    errdefer allocator.free(result);
    try readExact(io, opened, result);
    return result;
}

fn isHexName(name: []const u8) bool {
    if (name.len == 0 or name.len % 2 != 0) return false;
    for (name) |digit| if (!std.ascii.isHex(digit)) return false;
    return true;
}

fn idLessThan(_: void, left: Id, right: Id) bool {
    return std.mem.order(u8, &left, &right) == .lt;
}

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

fn openIterableDirectory(_: ?*anyopaque, io: Io, parent: Dir, name: []const u8) Error!Dir {
    try io.checkCancel();
    return switch (comptime builtin.os.tag) {
        .linux, .macos => parent.openDir(io, name, .{ .access_sub_paths = false, .iterate = true, .follow_symlinks = false }) catch |err| translate(err),
        .wasi => .{ .handle = try openWasi(io, parent, name, .iterable_directory) },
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

fn openWasi(io: Io, parent: Dir, name: []const u8, kind: enum { directory, iterable_directory, leaf }) Error!std.os.wasi.fd_t {
    const wasi = std.os.wasi;
    const directory = kind != .leaf;
    const base: wasi.rights_t = switch (kind) {
        .directory => .{ .PATH_OPEN = true, .PATH_FILESTAT_GET = true, .FD_FILESTAT_GET = true },
        .iterable_directory => .{ .FD_READDIR = true },
        .leaf => .{ .FD_READ = true, .FD_SEEK = true, .FD_TELL = true, .FD_FILESTAT_GET = true },
    };
    const inheriting: wasi.rights_t = if (kind == .directory)
        .{
            .PATH_OPEN = true,
            .PATH_FILESTAT_GET = true,
            .FD_READ = true,
            .FD_SEEK = true,
            .FD_TELL = true,
            .FD_FILESTAT_GET = true,
            .FD_READDIR = try inheritWasiReadDir(io, parent),
        }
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

fn inheritWasiReadDir(io: Io, parent: Dir) Error!bool {
    while (true) {
        try io.checkCancel();
        var stat: std.os.wasi.fdstat_t = undefined;
        switch (std.os.wasi.fd_fdstat_get(parent.handle, &stat)) {
            .SUCCESS => return stat.fs_rights_inheriting.FD_READDIR,
            .INTR => continue,
            .ACCES, .PERM, .NOTCAPABLE => return error.UnsafePath,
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
