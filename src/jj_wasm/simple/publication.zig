// SPDX-License-Identifier: Apache-2.0
//! Immutable, checked publication for the pinned Jujutsu SimpleBackend.
const std = @import("std");
const builtin = @import("builtin");
const object = @import("object.zig");
const commit = @import("commit.zig");
const op_store = @import("op_store.zig");
const directory = @import("directory.zig");
const commit_index = @import("commit_index.zig");
const index_append = @import("index_append.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Kind = object.Kind;
const Id = object.Id;

pub const Error = object.Error || op_store.Error || directory.Error || Io.RandomSecureError ||
    commit_index.ReadonlyIndexLoadError || commit_index.AssociationError ||
    Dir.OpenError || Dir.CreateDirError || Dir.DeleteDirError || Dir.DeleteFileError || Dir.RenamePreserveError ||
    File.OpenError || File.StatError || File.RealPathError || File.ReadPositionalError ||
    File.WritePositionalError || File.SyncError || error{
    ObjectCollision,
    VirtualObject,
    TemporaryNamesExhausted,
    DirectorySyncFailed,
    WriteStalled,
    UnsupportedIndexAssociation,
};

pub const Result = enum { created, reused };
pub const IndexResult = struct { segment: Result, link: Result };
/// Supply independent nonces to concurrent writers. Occupied names are retried.
pub const Names = struct {
    context: ?*anyopaque = null,
    next: *const fn (?*anyopaque, Io) Io.RandomSecureError![16]u8 = secureName,
};
/// Synchronize the pinned object directory after publication or identical reuse.
pub const SyncDirectory = struct {
    context: ?*anyopaque = null,
    sync: *const fn (?*anyopaque, Io, Dir) Error!void = nativeSyncDirectory,
};
/// Move "object" from the first directory to the given ID in the second.
/// The move must be atomic and return PathAlreadyExists if the ID exists.
pub const RenameExclusive = struct {
    context: ?*anyopaque = null,
    rename: *const fn (?*anyopaque, Io, Dir, Dir, *const [128]u8) Dir.RenamePreserveError!void = nativeRenameExclusive,
};
pub const Options = struct {
    names: Names = .{},
    openers: directory.Openers = .{},
    directory_sync: SyncDirectory = .{},
    rename_exclusive: RenameExclusive = .{},
};

const stage_prefix = ".smthrs-object-";
const stage_leaf = "object";
const stage_name_len = stage_prefix.len + 32;
const max_name_attempts = 16;

/// `repo` is a pinned `.jj/repo`. `bytes` must remain immutable during the
/// call. Store directories must already exist. Other writers are expected
/// to leave published objects immutable. An error after no-replace
/// publication can leave a complete object that an identical retry reuses.
pub fn publish(allocator: Allocator, io: Io, repo: Dir, kind: Kind, id: Id, bytes: []const u8, options: Options) Error!Result {
    try io.checkCancel();
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    try verify(allocator, kind, id, bytes);
    try io.checkCancel();
    const layout = Layout.forKind(kind);
    const store = try pinStore(io, options.openers, repo, layout.store, layout.marker);
    defer store.close(io);
    const folder = try pinDirectory(io, options.openers, store, layout.folder);
    defer folder.close(io);
    const name = object.hex(id);
    return publishCheckedLeaf(io, folder, &name, bytes, options);
}

/// Publish an already-built commit-only index over a verified current index.
/// The current chain and append bytes must remain immutable during this call.
/// The operation link becomes visible only after the segment directory sync.
/// An identical retry can reuse any complete files left by an earlier failure.
pub fn publishIndex(
    allocator: Allocator,
    io: Io,
    repo: Dir,
    current: *const commit_index.Segment,
    operation_id: Id,
    prepared: *const index_append.OwnedAppend,
    options: Options,
) Error!IndexResult {
    try io.checkCancel();
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    if (std.mem.eql(u8, &operation_id, &op_store.root_operation_id)) return error.VirtualObject;
    var association = try commit_index.decodeAssociation(allocator, &prepared.association_bytes);
    defer association.deinit(allocator);
    if (!std.mem.eql(u8, &association.commit_segment_id, &prepared.segment_id)) return error.IndexIdentityMismatch;
    if (association.changed_path_start_commit_pos != null) return error.UnsupportedIndexAssociation;
    if (current.depth == 0 or current.depth > commit_index.max_chain_depth) return error.InvalidIndex;
    var existing_budget: usize = commit_index.max_segment_bytes;
    if (prepared.segment_bytes) |bytes| {
        const layout = try verifyIndexAppend(io, current, prepared.position, prepared.segment_id, bytes);
        if (layout == .incremental) existing_budget -= bytes.len;
    } else {
        if (!std.mem.eql(u8, &current.id, &prepared.segment_id)) return error.IndexIdentityMismatch;
        if (current.entryByPosition(prepared.position) == null) return error.InvalidIndex;
    }

    const store = try pinStore(io, options.openers, repo, "index", "default");
    defer store.close(io);
    const segments = try pinDirectory(io, options.openers, store, "segments");
    defer segments.close(io);
    const links = try pinDirectory(io, options.openers, store, "op_links");
    defer links.close(io);
    const link_name = object.hex(operation_id);
    if (try compareExisting(io, options.openers, links, &link_name, &prepared.association_bytes) == .different)
        return error.ObjectCollision;
    try verifyStoredIndex(io, options.openers, segments, current, existing_budget);
    const segment_result: Result = if (prepared.segment_bytes) |bytes| result: {
        const name = object.hex(prepared.segment_id);
        break :result try publishCheckedLeaf(io, segments, &name, bytes, options);
    } else result: {
        try options.directory_sync.sync(options.directory_sync.context, io, segments);
        break :result .reused;
    };
    const link_result = try publishCheckedLeaf(io, links, &link_name, &prepared.association_bytes, options);
    return .{ .segment = segment_result, .link = link_result };
}

const IndexLayout = enum { incremental, compacted };

fn verifyIndexAppend(
    io: Io,
    current: *const commit_index.Segment,
    position: commit_index.Position,
    id: commit_index.SegmentId,
    bytes: []const u8,
) Error!IndexLayout {
    if (position != current.numCommits()) return error.InvalidIndex;
    if (try commit_index.readParentId(bytes) != null) {
        const segment = try commit_index.decode(bytes, current, id);
        if (segment.num_local_commits != 1) return error.InvalidIndex;
        return .incremental;
    }

    // A compacted segment has no parent file. Ensure that it changes only
    // storage layout and appends one row at the next global position.
    const segment = try commit_index.decode(bytes, null, id);
    if (segment.numCommits() != @as(u64, position) + 1) return error.InvalidIndex;
    for (0..position) |offset| {
        if (offset % 256 == 0) try io.checkCancel();
        const earlier = current.entryByPosition(@intCast(offset)) orelse return error.InvalidIndex;
        const compacted = segment.entryByPosition(@intCast(offset)) orelse return error.InvalidIndex;
        if (!sameIndexEntry(earlier, compacted)) return error.InvalidIndex;
    }
    return .compacted;
}

fn sameIndexEntry(earlier: commit_index.Entry, compacted: commit_index.Entry) bool {
    if (!std.mem.eql(u8, &earlier.commit_id, &compacted.commit_id) or
        !std.mem.eql(u8, &earlier.change_id, &compacted.change_id) or
        earlier.generation != compacted.generation or
        earlier.parents.count() != compacted.parents.count()) return false;
    for (0..earlier.parents.count()) |offset| {
        const position: commit_index.Position = @intCast(offset);
        if (earlier.parents.at(position) != compacted.parents.at(position)) return false;
    }
    return true;
}

fn verifyStoredIndex(io: Io, openers: directory.Openers, folder: Dir, current: *const commit_index.Segment, max_bytes: usize) Error!void {
    var remaining = current.depth;
    var remaining_bytes = max_bytes;
    var level: ?*const commit_index.Segment = current;
    while (level) |segment| : (level = segment.parent) {
        if (remaining == 0 or segment.depth != remaining) return error.InvalidIndex;
        remaining -= 1;
        const name = object.hex(segment.id);
        const opened = try openExisting(io, openers, folder, &name) orelse return error.ObjectNotFound;
        defer opened.file.close(io);
        if (opened.stat.size > remaining_bytes) return error.IndexLimit;
        remaining_bytes -= @intCast(opened.stat.size);
        // The decoded caller view already checked the graph and its parent
        // ID. Verify that those exact wire bytes are present in this store.
        var hash = std.crypto.hash.blake2.Blake2b512.init(.{});
        var scratch: [8192]u8 = undefined;
        var offset: u64 = 0;
        while (offset < opened.stat.size) {
            try io.checkCancel();
            const len: usize = @intCast(@min(scratch.len, opened.stat.size - offset));
            const bytes = scratch[0..len];
            const actual = try opened.file.readPositionalAll(io, bytes, offset);
            if (actual != len) return error.ObjectChanged;
            hash.update(bytes);
            offset += actual;
        }
        try verifyExisting(io, folder, &name, opened);
        var stored: Id = undefined;
        hash.final(&stored);
        if (!std.mem.eql(u8, &stored, &segment.id)) return error.IndexIdentityMismatch;
    }
    if (remaining != 0) return error.InvalidIndex;
}

fn pinStore(io: Io, openers: directory.Openers, repo: Dir, name: []const u8, marker: []const u8) Error!Dir {
    const store = try pinDirectory(io, openers, repo, name);
    errdefer store.close(io);
    if (try compareExisting(io, openers, store, "type", marker) != .matches) return error.UnsupportedStore;
    return store;
}

fn pinDirectory(io: Io, openers: directory.Openers, parent: Dir, name: []const u8) Error!Dir {
    const folder = try openers.directory(openers.context, io, parent, name);
    errdefer folder.close(io);
    try checkDirectoryName(io, folder, name);
    return folder;
}

fn publishCheckedLeaf(io: Io, folder: Dir, name: *const [128]u8, bytes: []const u8, options: Options) Error!Result {
    switch (try compareExisting(io, options.openers, folder, name, bytes)) {
        .matches => {
            try options.directory_sync.sync(options.directory_sync.context, io, folder);
            return .reused;
        },
        .different => return error.ObjectCollision,
        .missing => {},
    }

    var stage = try createStage(io, folder, options);
    defer stage.dir.close(io);
    const result = writeStage(io, folder, &stage, name, bytes, options) catch |failure| {
        removeStage(io, folder, stage) catch |cleanup| {
            std.log.warn("SimpleBackend publication cleanup failed with {s} after {s}", .{ @errorName(cleanup), @errorName(failure) });
        };
        if (stage.published) {
            const previous = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(previous);
            options.directory_sync.sync(options.directory_sync.context, io, folder) catch |durability| {
                std.log.warn("SimpleBackend publication directory sync failed with {s} after {s}", .{ @errorName(durability), @errorName(failure) });
            };
        }
        return failure;
    };
    const previous = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous);
    const cleanup = removeStage(io, folder, stage);
    const durability = options.directory_sync.sync(options.directory_sync.context, io, folder);
    try cleanup;
    try durability;
    return result;
}

const Layout = struct {
    store: []const u8,
    marker: []const u8,
    folder: []const u8,

    fn forKind(kind: Kind) Layout {
        const folder: []const u8 = switch (kind) {
            .commit => "commits",
            .tree => "trees",
            .file => "files",
            .symlink => "symlinks",
            .operation => "operations",
            .view => "views",
        };
        return switch (kind) {
            .commit, .tree, .file, .symlink => .{ .store = "store", .marker = "Simple", .folder = folder },
            .operation, .view => .{ .store = "op_store", .marker = "simple_op_store", .folder = folder },
        };
    }
};

fn verify(allocator: Allocator, kind: Kind, id: Id, bytes: []const u8) Error!void {
    if (bytes.len > object.max_object_bytes) return error.ObjectTooLarge;
    switch (kind) {
        .file, .symlink => {
            if (kind == .symlink and !std.unicode.utf8ValidateSlice(bytes)) return error.InvalidObject;
            try checkId(id, object.blobId(bytes));
        },
        .tree => {
            var tree = try object.readTree(allocator, id, bytes);
            defer tree.deinit();
        },
        .commit => {
            if (std.mem.eql(u8, &id, &object.root_commit)) return error.VirtualObject;
            var row = try commit.readCommit(allocator, id, bytes);
            defer row.deinit();
        },
        .operation => {
            if (std.mem.eql(u8, &id, &op_store.root_operation_id)) return error.VirtualObject;
            var row = try op_store.decodeOperation(allocator, bytes);
            defer row.deinit();
            try checkId(id, row.value.contentHash());
        },
        .view => {
            if (std.mem.eql(u8, &id, &op_store.root_view_id)) return error.VirtualObject;
            var row = try op_store.decodeView(allocator, bytes, .{});
            defer row.deinit();
            try checkId(id, row.value.contentHash());
        },
    }
}

fn checkId(expected: Id, actual: Id) Error!void {
    if (!std.mem.eql(u8, &expected, &actual)) return error.ObjectIdentityMismatch;
}

const Existing = enum { missing, matches, different };
const Opened = struct { file: File, stat: File.Stat };

fn compareExisting(io: Io, openers: directory.Openers, folder: Dir, name: []const u8, expected: []const u8) Error!Existing {
    const opened = try openExisting(io, openers, folder, name) orelse return .missing;
    defer opened.file.close(io);
    var scratch: [8192]u8 = undefined;
    var equal = opened.stat.size == expected.len;
    var offset: usize = 0;
    while (equal and offset < expected.len) {
        const chunk = scratch[0..@min(scratch.len, expected.len - offset)];
        const actual = try opened.file.readPositionalAll(io, chunk, offset);
        if (actual != chunk.len) return error.ObjectChanged;
        equal = std.mem.eql(u8, chunk, expected[offset..][0..actual]);
        offset += actual;
    }
    try verifyExisting(io, folder, name, opened);
    return if (equal) .matches else .different;
}

fn openExisting(io: Io, openers: directory.Openers, folder: Dir, name: []const u8) Error!?Opened {
    try io.checkCancel();
    const current = folder.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |other| return other,
    };
    try requireRegular(current);
    const file = try openers.leaf(openers.context, io, folder, name);
    errdefer file.close(io);
    const pinned = try file.stat(io);
    try requireRegular(pinned);
    if (!sameFile(current, pinned)) return error.ObjectChanged;
    var path: [Dir.max_path_bytes]u8 = undefined;
    const path_len = try file.realPath(io, &path);
    if (!std.mem.eql(u8, std.fs.path.basename(path[0..path_len]), name)) return error.UnsafePath;
    return .{ .file = file, .stat = pinned };
}

fn verifyExisting(io: Io, folder: Dir, name: []const u8, opened: Opened) Error!void {
    const final = try opened.file.stat(io);
    try requireRegular(final);
    if (!sameFile(opened.stat, final)) return error.ObjectChanged;
    const named = folder.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.ObjectChanged,
        else => |other| return other,
    };
    try requireRegular(named);
    if (!sameFile(final, named)) return error.ObjectChanged;
    try io.checkCancel();
}

fn requireRegular(stat: File.Stat) Error!void {
    if (stat.kind == .sym_link) return error.UnsafePath;
    if (stat.kind != .file) return error.NonRegularObject;
    if (stat.nlink != 1) return error.UnsafePath;
}

fn sameFile(left: File.Stat, right: File.Stat) bool {
    return left.inode == right.inode and left.size == right.size and
        left.mtime.nanoseconds == right.mtime.nanoseconds and left.ctime.nanoseconds == right.ctime.nanoseconds;
}

fn checkDirectoryName(io: Io, dir: Dir, name: []const u8) Error!void {
    var path: [Dir.max_path_bytes]u8 = undefined;
    const len = try dir.realPath(io, &path);
    if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), name)) return error.UnsafePath;
}

const Stage = struct {
    dir: Dir,
    name: [stage_name_len]u8,
    inode: File.INode,
    leaf_inode: ?File.INode = null,
    published: bool = false,
};

fn createStage(io: Io, folder: Dir, options: Options) Error!Stage {
    for (0..max_name_attempts) |_| {
        const nonce = try options.names.next(options.names.context, io);
        const name = stage_prefix.* ++ std.fmt.bytesToHex(nonce, .lower);
        try io.checkCancel();
        const previous = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(previous);
        folder.createDir(io, &name, Dir.Permissions.fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => |other| return other,
        };
        const named = try folder.statFile(io, &name, .{ .follow_symlinks = false });
        if (named.kind != .directory) return error.UnsafePath;
        errdefer removeEmptyStage(io, folder, &name, named.inode) catch |cleanup| {
            std.log.warn("SimpleBackend stage cleanup failed with {s}", .{@errorName(cleanup)});
        };
        const stage = try options.openers.directory(options.openers.context, io, folder, &name);
        errdefer stage.close(io);
        const pinned = try stage.stat(io);
        if (pinned.kind != .directory or pinned.inode != named.inode) return error.ObjectChanged;
        try checkDirectoryName(io, stage, &name);
        if (pinned.permissions.toMode() & 0o777 != 0o700 or !try ownedByCaller(io, stage)) return error.UnsafePath;
        return .{ .dir = stage, .name = name, .inode = pinned.inode };
    }
    return error.TemporaryNamesExhausted;
}

fn writeStage(io: Io, folder: Dir, stage: *Stage, name: *const [128]u8, bytes: []const u8, options: Options) Error!Result {
    const file = try stage.dir.createFile(io, stage_leaf, .{
        .exclusive = true,
        .truncate = false,
        .permissions = File.Permissions.fromMode(0o600),
    });
    defer file.close(io);
    const initial = try file.stat(io);
    try requireRegular(initial);
    stage.leaf_inode = initial.inode;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const n = try file.writePositional(io, &.{bytes[offset..]}, offset);
        if (n == 0) return error.WriteStalled;
        offset += n;
    }
    try file.sync(io);
    const material = try file.stat(io);
    try requireRegular(material);
    const named = try stage.dir.statFile(io, stage_leaf, .{ .follow_symlinks = false });
    try requireRegular(named);
    if (!sameFile(material, named) or material.inode != initial.inode or material.size != bytes.len) return error.ObjectChanged;
    try io.checkCancel();
    const previous = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous);
    options.rename_exclusive.rename(options.rename_exclusive.context, io, stage.dir, folder, name) catch |err| switch (err) {
        error.PathAlreadyExists => {
            switch (try compareExisting(io, options.openers, folder, name, bytes)) {
                .matches => return .reused,
                .different => return error.ObjectCollision,
                .missing => return error.ObjectChanged,
            }
        },
        else => |other| return other,
    };
    stage.published = true;
    const final = try folder.statFile(io, name, .{ .follow_symlinks = false });
    try requireRegular(final);
    if (final.inode != material.inode or final.size != material.size) return error.ObjectChanged;
    return .created;
}

fn removeStage(io: Io, folder: Dir, stage: Stage) Error!void {
    const previous = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous);
    if (stage.leaf_inode) |inode| {
        if (stage.dir.statFile(io, stage_leaf, .{ .follow_symlinks = false })) |named| {
            if (named.kind != .file or named.inode != inode) return error.ObjectChanged;
            try stage.dir.deleteFile(io, stage_leaf);
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => |other| return other,
        }
    }
    try removeEmptyStage(io, folder, &stage.name, stage.inode);
}

fn removeEmptyStage(io: Io, folder: Dir, name: []const u8, inode: File.INode) Error!void {
    const named = try folder.statFile(io, name, .{ .follow_symlinks = false });
    if (named.kind != .directory or named.inode != inode) return error.ObjectChanged;
    try folder.deleteDir(io, name);
}

fn secureName(_: ?*anyopaque, io: Io) Io.RandomSecureError![16]u8 {
    var bytes: [16]u8 = undefined;
    try io.randomSecure(&bytes);
    return bytes;
}

fn ownedByCaller(io: Io, dir: Dir) Error!bool {
    while (true) {
        try io.checkCancel();
        switch (comptime builtin.os.tag) {
            .linux => {
                const linux = std.os.linux;
                var stat: linux.Statx = undefined;
                switch (linux.errno(linux.statx(dir.handle, "", linux.AT.EMPTY_PATH, .{ .UID = true }, &stat))) {
                    .SUCCESS => return stat.mask.UID and stat.uid == linux.geteuid(),
                    .INTR => continue,
                    .NOSYS, .OPNOTSUPP => return error.UnsupportedPlatform,
                    else => |err| return std.posix.unexpectedErrno(err),
                }
            },
            .macos => {
                var stat: std.c.Stat = undefined;
                switch (std.posix.errno(std.c.fstat(dir.handle, &stat))) {
                    .SUCCESS => return stat.uid == std.c.geteuid(),
                    .INTR => continue,
                    else => |err| return std.posix.unexpectedErrno(err),
                }
            },
            else => return error.UnsupportedPlatform,
        }
    }
}

fn nativeRenameExclusive(_: ?*anyopaque, io: Io, from: Dir, to: Dir, name: *const [128]u8) Dir.RenamePreserveError!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.OperationUnsupported;
    const target = name.* ++ .{0};
    // Keep one link throughout publication. The generic Linux rename
    // fallback briefly creates a second link, which our reader refuses.
    while (true) {
        try io.checkCancel();
        const errno = switch (comptime builtin.os.tag) {
            .linux => std.os.linux.errno(std.os.linux.renameat2(from.handle, stage_leaf, to.handle, target[0..name.len :0].ptr, .{ .NOREPLACE = true })),
            .macos => std.posix.errno(std.c.renameatx_np(from.handle, stage_leaf, to.handle, target[0..name.len :0].ptr, .{ .EXCL = true })),
            else => unreachable,
        };
        switch (errno) {
            .SUCCESS => return,
            .INTR => continue,
            .EXIST, .ISDIR, .NOTEMPTY => return error.PathAlreadyExists,
            .INVAL, .NOSYS, .OPNOTSUPP => return error.OperationUnsupported,
            .ACCES => return error.AccessDenied,
            .PERM => return error.PermissionDenied,
            .BUSY => return error.FileBusy,
            .DQUOT => return error.DiskQuota,
            .IO => return error.HardwareFailure,
            .LOOP => return error.SymLinkLoop,
            .MLINK => return error.LinkQuotaExceeded,
            .NAMETOOLONG => return error.NameTooLong,
            .NOENT => return error.FileNotFound,
            .NOTDIR => return error.NotDir,
            .NOMEM => return error.SystemResources,
            .NOSPC => return error.NoSpaceLeft,
            .ROFS => return error.ReadOnlyFileSystem,
            .XDEV => return error.CrossDevice,
            else => |err| return std.posix.unexpectedErrno(err),
        }
    }
}

fn nativeSyncDirectory(_: ?*anyopaque, io: Io, folder: Dir) Error!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    // The pinned path descriptor may be O_PATH. Open the same directory as
    // an ordinary descriptor for fsync, with no need to enumerate entries.
    const syncable = try folder.openDir(io, ".", .{ .access_sub_paths = false, .iterate = true, .follow_symlinks = false });
    defer syncable.close(io);
    while (true) {
        try io.checkCancel();
        switch (std.posix.errno(std.posix.system.fsync(syncable.handle))) {
            .SUCCESS, .INVAL, .OPNOTSUPP, .NOSYS => return,
            .INTR => continue,
            .IO => return error.InputOutput,
            .NOSPC => return error.NoSpaceLeft,
            .DQUOT => return error.DiskQuota,
            .ACCES, .PERM => return error.AccessDenied,
            else => |err| return std.posix.unexpectedErrno(err),
        }
    }
}

test {
    _ = @import("publication_conformance.zig");
    _ = @import("index_publication_conformance.zig");
}
