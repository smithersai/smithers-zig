// SPDX-License-Identifier: Apache-2.0
//! Native SimpleWorkspaceStore registry CAS beneath a pinned repository.
const std = @import("std");
const builtin = @import("builtin");
const directory = @import("directory.zig");
const lock = @import("repo_lock.zig");
const proto = @import("proto.zig");
const working = @import("working_copy.zig");
const registry = @import("workspace_index_write.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = directory.Error || lock.Error || working.Error || registry.Error ||
    Dir.StatFileError || Dir.CreateFileAtomicError || File.Atomic.ReplaceError ||
    File.RealPathError || File.ReadPositionalError || File.WritePositionalError || File.SyncError ||
    error{ WorkspaceIndexDiverged, NonCanonicalWorkspaceIndex, WorkspaceIndexCommitUncertain };

pub const max_index_bytes = proto.max_message_bytes;
const store_name = "workspace_store";
const index_name = "index";
const marker_name = "type";
const store_type = "simple_workspace_store";

pub const Outcome = enum { replaced, reused };
pub const Sync = struct {
    context: ?*anyopaque = null,
    directory: *const fn (?*anyopaque, Io, Dir) File.SyncError!void = syncDirectory,
};
pub const Options = struct {
    openers: directory.Openers = .{},
    lock_opener: lock.Open = .{},
    sync: Sync = .{},
};

/// Compare the exact observed registry bytes and install the canonical
/// replacement. The current replacement is a successful idempotent retry.
pub fn compareAndSwap(
    allocator: Allocator,
    io: Io,
    repo: Dir,
    expected: []const u8,
    replacement: []const u8,
    options: Options,
) Error!Outcome {
    var session = try Session.acquire(allocator, io, repo, options);
    defer session.deinit();
    return session.compareAndSwap(allocator, expected, replacement);
}

pub const Session = struct {
    io: Io,
    store: Dir,
    lease: lock.Lock,
    options: Options,

    /// Native SimpleWorkspaceStore uses <workspace_store>/lock. The
    /// operation-heads lock kind provides the same fixed basename protocol.
    pub fn acquire(allocator: Allocator, io: Io, repo: Dir, options: Options) Error!Session {
        try io.checkCancel();
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
        const store = try options.openers.iterable_directory(options.openers.context, io, repo, store_name);
        errdefer store.close(io);
        var path: [Dir.max_path_bytes]u8 = undefined;
        const len = try store.realPath(io, &path);
        if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), store_name)) return error.UnsafePath;
        try checkStoreType(allocator, io, store, options.openers);
        var lease = try lock.Lock.acquire(io, store, .operation_heads, options.lock_opener);
        errdefer lease.release();
        try checkStoreType(allocator, io, store, options.openers);
        return .{ .io = io, .store = store, .lease = lease, .options = options };
    }

    pub fn deinit(session: *Session) void {
        session.lease.release();
        session.store.close(session.io);
        session.* = undefined;
    }

    /// The caller owns the unmodified bytes used as the CAS precondition.
    pub fn read(session: *const Session, allocator: Allocator) Error![]u8 {
        const opened = try openRegular(session.io, session.store, session.options.openers, index_name, max_index_bytes);
        defer opened.file.close(session.io);
        return readRegular(allocator, session.io, session.store, index_name, opened);
    }

    /// The lease covers the comparison, atomic replacement and directory sync.
    /// Other registry writers must hold the Jujutsu workspace-store lock.
    pub fn compareAndSwap(session: *const Session, allocator: Allocator, expected: []const u8, replacement: []const u8) Error!Outcome {
        if (expected.len > max_index_bytes) return error.MetadataLimit;
        try validateCanonical(allocator, replacement);
        const io = session.io;
        const opened = try openRegular(io, session.store, session.options.openers, index_name, max_index_bytes);
        defer opened.file.close(io);
        const current = try readRegular(allocator, io, session.store, index_name, opened);
        defer allocator.free(current);
        if (std.mem.eql(u8, current, replacement)) {
            try session.syncPinnedDirectory();
            return .reused;
        }
        if (!std.mem.eql(u8, current, expected)) return error.WorkspaceIndexDiverged;

        var staged = try session.store.createFileAtomic(io, index_name, .{ .permissions = .fromMode(0o600), .replace = true });
        defer staged.deinit(io);
        try staged.file.writePositionalAll(io, replacement, 0);
        try staged.file.sync(io);
        const prepared = try staged.file.stat(io);
        try checkRegular(prepared);
        if (prepared.size != replacement.len) return error.ObjectChanged;
        try verifyNamed(io, session.store, index_name, opened);
        try io.checkCancel();

        const previous = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(previous);
        try staged.replace(io);
        const published = session.store.statFile(io, index_name, .{ .follow_symlinks = false });
        try session.syncPinnedDirectory();
        const observed = published catch return error.WorkspaceIndexCommitUncertain;
        if (observed.kind != .file or observed.nlink != 1 or observed.inode != prepared.inode or observed.size != prepared.size)
            return error.WorkspaceIndexCommitUncertain;
        return .replaced;
    }

    fn syncPinnedDirectory(session: *const Session) Error!void {
        session.options.sync.directory(session.options.sync.context, session.io, session.store) catch
            return error.WorkspaceIndexCommitUncertain;
    }
};

fn validateCanonical(allocator: Allocator, replacement: []const u8) Error!void {
    if (replacement.len > max_index_bytes) return error.MetadataLimit;
    var decoded = try working.decodeWorkspaceIndex(allocator, replacement);
    defer decoded.deinit();
    const canonical = try registry.encode(allocator, decoded.value);
    defer allocator.free(canonical);
    if (!std.mem.eql(u8, replacement, canonical)) return error.NonCanonicalWorkspaceIndex;
}

fn checkStoreType(allocator: Allocator, io: Io, store: Dir, openers: directory.Openers) Error!void {
    const opened = openRegular(io, store, openers, marker_name, store_type.len) catch |err| switch (err) {
        error.ObjectTooLarge => return error.UnsupportedStore,
        else => |other| return other,
    };
    defer opened.file.close(io);
    const marker = try readRegular(allocator, io, store, marker_name, opened);
    defer allocator.free(marker);
    if (!std.mem.eql(u8, marker, store_type)) return error.UnsupportedStore;
}

const Opened = struct { file: File, stat: File.Stat };

fn openRegular(io: Io, store: Dir, openers: directory.Openers, name: []const u8, limit: usize) Error!Opened {
    const named = try store.statFile(io, name, .{ .follow_symlinks = false });
    try checkRegular(named);
    if (named.size > limit) return error.ObjectTooLarge;
    const file = try openers.leaf(openers.context, io, store, name);
    errdefer file.close(io);
    const pinned = try file.stat(io);
    try checkRegular(pinned);
    if (!sameFile(named, pinned)) return error.ObjectChanged;
    var path: [Dir.max_path_bytes]u8 = undefined;
    const len = try file.realPath(io, &path);
    if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), name)) return error.UnsafePath;
    return .{ .file = file, .stat = pinned };
}

fn readRegular(allocator: Allocator, io: Io, store: Dir, name: []const u8, opened: Opened) Error![]u8 {
    const bytes = try allocator.alloc(u8, @intCast(opened.stat.size));
    errdefer allocator.free(bytes);
    if (try opened.file.readPositionalAll(io, bytes, 0) != bytes.len) return error.ObjectChanged;
    try verifyNamed(io, store, name, opened);
    return bytes;
}

fn verifyNamed(io: Io, store: Dir, name: []const u8, opened: Opened) Error!void {
    const final = try opened.file.stat(io);
    try checkRegular(final);
    if (!sameFile(opened.stat, final)) return error.ObjectChanged;
    const named = try store.statFile(io, name, .{ .follow_symlinks = false });
    try checkRegular(named);
    if (!sameFile(final, named)) return error.ObjectChanged;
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

fn syncDirectory(_: ?*anyopaque, io: Io, store: Dir) File.SyncError!void {
    const file: File = .{ .handle = store.handle, .flags = .{ .nonblocking = false } };
    try file.sync(io);
}

test {
    _ = @import("workspace_index_publish_conformance.zig");
}
