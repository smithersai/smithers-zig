// SPDX-License-Identifier: Apache-2.0
//! No-replace publication of linked workspace metadata for Jujutsu
//! init_workspace_with_existing_repo at 1d7ce38.
const std = @import("std");
const builtin = @import("builtin");
const directory = @import("directory.zig");
const init_publish = @import("init_publish.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const proto = @import("proto.zig");
const working = @import("working_copy.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = init_publish.Error || Dir.DeleteFileError || error{InvalidLinkedWorkspace};
pub const Names = init_publish.Names;
pub const RenameExclusive = init_publish.RenameExclusive;
pub const SyncDirectory = init_publish.SyncDirectory;
pub const SyncDirectoryError = init_publish.Error;

pub const Prepared = struct {
    repo_pointer: []const u8,
    checkout: []const u8,
    tree_state: []const u8,
    workspace_name: working.WorkspaceName,
    operation_id: object.Id,
    tree_id: object.Id,
};

pub const Outcome = enum { published, already_published };

pub const FileSync = struct {
    context: ?*anyopaque = null,
    sync: *const fn (?*anyopaque, Io, File) File.SyncError!void = nativeSyncFile,
};

pub const Phase = enum { publication_confirmation, stage_cleanup };

pub const Observer = struct {
    context: ?*anyopaque = null,
    fault: *const fn (?*anyopaque, Phase, Error) void = logFault,

    fn logFault(_: ?*anyopaque, phase: Phase, err: Error) void {
        std.log.warn("SimpleBackend linked workspace {t} failed with {t}", .{ phase, err });
    }
};

pub const Options = struct {
    names: Names = .{},
    rename_exclusive: RenameExclusive = .{},
    directory_sync: SyncDirectory = .{},
    file_sync: FileSync = .{},
    openers: directory.Openers = .{},
    observer: Observer = .{},
};

const metadata = ".jj";
const wc_name = "working_copy";
const repo_name = "repo";
const stage_prefix = ".jj.link.tmp-";
const stage_attempts = 16;
const max_repo_pointer = 65_536;
const dir_mode = Dir.Permissions.fromMode(0o700);
const file_mode = File.Permissions.fromMode(0o600);
const Stage = struct { dir: Dir, name: [stage_prefix.len + 32]u8, inode: File.INode };

/// The destination is an authorized pinned workspace directory. The caller
/// admits its contents and verifies the shared repository separately. The
/// pointer is written as inert data. A private stage can survive interruption;
/// a retry verifies .jj or claims a fresh private name.
pub fn publish(allocator: Allocator, io: Io, destination: Dir, prepared: Prepared, options: Options) Error!Outcome {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    try io.checkCancel();
    try validatePrepared(allocator, prepared);
    if (try existing(allocator, io, destination, prepared, options, null)) {
        try syncDir(io, destination, options);
        return .already_published;
    }

    const stage = try createStage(io, destination, options);
    defer stage.dir.close(io);
    try stage.dir.createDir(io, metadata, dir_mode);
    const jj = try openDir(io, stage.dir, metadata, options);
    defer jj.close(io);
    const jj_inode = (try jj.stat(io)).inode;
    try checkDirName(io, stage.dir, metadata, jj_inode);
    try jj.createDir(io, wc_name, dir_mode);
    const wc = try openDir(io, jj, wc_name, options);
    defer wc.close(io);
    const wc_inode = (try wc.stat(io)).inode;
    try checkDirName(io, jj, wc_name, wc_inode);

    try write(io, jj, repo_name, prepared.repo_pointer, options);
    try write(io, wc, "type", "local", options);
    try write(io, wc, "checkout", prepared.checkout, options);
    try write(io, wc, "tree_state", prepared.tree_state, options);
    try inspect(allocator, io, jj, prepared, options, wc_inode);
    try syncDir(io, wc, options);
    try syncDir(io, jj, options);
    try syncDir(io, stage.dir, options);
    try syncDir(io, destination, options);
    try checkDirName(io, destination, &stage.name, stage.inode);
    try checkDirName(io, stage.dir, metadata, jj_inode);
    try checkDirName(io, jj, wc_name, wc_inode);
    try io.checkCancel();

    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    options.rename_exclusive.rename(options.rename_exclusive.context, io, stage.dir, destination) catch |err| switch (err) {
        error.PathAlreadyExists => {
            if (!try existing(allocator, io, destination, prepared, options, null)) return error.ObjectChanged;
            try syncDir(io, destination, options);
            // This attempt still owns its completed private stage. Remove
            // only the files it created, after rechecking their contents.
            discard(allocator, io, destination, stage, jj, jj_inode, wc, wc_inode, prepared, options) catch |cleanup_err| {
                options.observer.fault(options.observer.context, .stage_cleanup, cleanup_err);
                return error.PublishedCleanupIncomplete;
            };
            return .already_published;
        },
        else => return err,
    };
    confirm(allocator, io, destination, stage, jj_inode, prepared, options) catch |err| {
        options.observer.fault(options.observer.context, .publication_confirmation, err);
        return error.PublishUncertain;
    };
    removeEmptyStage(io, destination, stage, options) catch |err| {
        options.observer.fault(options.observer.context, .stage_cleanup, err);
        return error.PublishedCleanupIncomplete;
    };
    return .published;
}

/// Observe an exact linked workspace without creating or synchronizing files.
/// An absent .jj returns false. An incompatible .jj fails closed.
pub fn verify(allocator: Allocator, io: Io, destination: Dir, prepared: Prepared, options: Options) Error!bool {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    try io.checkCancel();
    try validatePrepared(allocator, prepared);
    return existing(allocator, io, destination, prepared, options, null);
}

fn validatePrepared(allocator: Allocator, prepared: Prepared) Error!void {
    if (prepared.repo_pointer.len == 0 or prepared.repo_pointer.len > max_repo_pointer or
        std.mem.findScalar(u8, prepared.repo_pointer, 0) != null or
        std.mem.eql(u8, &prepared.operation_id, &op_store.root_operation_id))
        return error.InvalidLinkedWorkspace;
    if (prepared.checkout.len > proto.max_message_bytes or prepared.tree_state.len > proto.max_message_bytes)
        return error.ObjectTooLarge;
    var state = try working.decodeSnapshot(allocator, prepared.checkout, prepared.tree_state);
    defer state.deinit();
    const actual = state.value;
    if (!std.mem.eql(u8, actual.checkout.workspace_name.value, prepared.workspace_name.value))
        return error.WorkspaceMismatch;
    if (!std.mem.eql(u8, &actual.checkout.operation_id, &prepared.operation_id) or
        actual.tree_state.root.tree_ids.len != 1 or
        !std.mem.eql(u8, &actual.tree_state.root.tree_ids[0], &prepared.tree_id))
        return error.InvalidLinkedWorkspace;
    if (std.mem.eql(u8, &prepared.tree_id, &object.empty_tree) and actual.tree_state.file_states.len != 0)
        return error.InvalidLinkedWorkspace;
}

fn existing(
    allocator: Allocator,
    io: Io,
    root: Dir,
    prepared: Prepared,
    options: Options,
    expected_inode: ?File.INode,
) Error!bool {
    const named = root.statFile(io, metadata, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    if (named.kind != .directory) return error.UnsafePath;
    if (expected_inode) |inode| if (inode != named.inode) return error.ObjectChanged;
    const jj = try openDir(io, root, metadata, options);
    defer jj.close(io);
    if (!sameStat(named, try jj.stat(io))) return error.ObjectChanged;
    try inspect(allocator, io, jj, prepared, options, null);
    try confirmStat(io, root, metadata, named);
    return true;
}

fn inspect(allocator: Allocator, io: Io, jj: Dir, prepared: Prepared, options: Options, expected_wc: ?File.INode) Error!void {
    const jj_stat = try jj.stat(io);
    if (jj_stat.kind != .directory) return error.UnsafePath;
    const wc_named = try jj.statFile(io, wc_name, .{ .follow_symlinks = false });
    if (wc_named.kind != .directory) return error.UnsafePath;
    if (expected_wc) |inode| if (inode != wc_named.inode) return error.ObjectChanged;
    const wc = try openDir(io, jj, wc_name, options);
    defer wc.close(io);
    if (!sameStat(wc_named, try wc.stat(io))) return error.ObjectChanged;
    const repo = try inspectFile(allocator, io, jj, repo_name, prepared.repo_pointer, options);
    const marker = try inspectFile(allocator, io, wc, "type", "local", options);
    const checkout = try inspectFile(allocator, io, wc, "checkout", prepared.checkout, options);
    const tree = try inspectFile(allocator, io, wc, "tree_state", prepared.tree_state, options);
    try confirmStat(io, jj, repo_name, repo);
    try confirmStat(io, wc, "type", marker);
    try confirmStat(io, wc, "checkout", checkout);
    try confirmStat(io, wc, "tree_state", tree);
    try confirmStat(io, jj, wc_name, wc_named);
    if (!sameStat(jj_stat, try jj.stat(io))) return error.ObjectChanged;
}

fn inspectFile(allocator: Allocator, io: Io, parent: Dir, name: []const u8, expected: []const u8, options: Options) Error!File.Stat {
    const stat = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.ExistingMetadataUnverified,
        else => return err,
    };
    if (stat.kind != .file or stat.nlink != 1) return error.UnsafePath;
    if (stat.size != expected.len) return error.ExistingMetadataUnverified;
    const bytes = try directory.readRegular(allocator, io, options.openers, parent, name, expected.len);
    defer allocator.free(bytes);
    if (!std.mem.eql(u8, bytes, expected)) return error.ExistingMetadataUnverified;
    try confirmStat(io, parent, name, stat);
    return stat;
}

fn write(io: Io, dir: Dir, name: []const u8, contents: []const u8, options: Options) Error!void {
    const file = try dir.createFile(io, name, .{ .exclusive = true, .truncate = false, .permissions = file_mode });
    defer file.close(io);
    var offset: usize = 0;
    while (offset < contents.len) {
        const amount = try file.writePositional(io, &.{contents[offset..]}, offset);
        if (amount == 0) return error.WriteStalled;
        offset += amount;
    }
    try options.file_sync.sync(options.file_sync.context, io, file);
}

fn createStage(io: Io, root: Dir, options: Options) Error!Stage {
    for (0..stage_attempts) |_| {
        const random = try options.names.next(options.names.context, io);
        const name = stage_prefix.* ++ std.fmt.bytesToHex(random, .lower);
        root.createDir(io, &name, dir_mode) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        const dir = try openDir(io, root, &name, options);
        errdefer dir.close(io);
        const stat = try dir.stat(io);
        if (stat.kind != .directory or stat.permissions.toMode() & 0o777 != 0o700) return error.UnsafePath;
        try checkDirName(io, root, &name, stat.inode);
        return .{ .dir = dir, .name = name, .inode = stat.inode };
    }
    return error.TemporaryNamesExhausted;
}

fn discard(allocator: Allocator, io: Io, root: Dir, stage: Stage, jj: Dir, jj_inode: File.INode, wc: Dir, wc_inode: File.INode, prepared: Prepared, options: Options) Error!void {
    try checkDirName(io, root, &stage.name, stage.inode);
    try checkDirName(io, stage.dir, metadata, jj_inode);
    try inspect(allocator, io, jj, prepared, options, wc_inode);
    // A losing stage is private to this call. Unexpected additional entries
    // cause deleteDir to refuse rather than recursively deleting them.
    try wc.deleteFile(io, "tree_state");
    try wc.deleteFile(io, "checkout");
    try wc.deleteFile(io, "type");
    try jj.deleteFile(io, repo_name);
    try jj.deleteDir(io, wc_name);
    try stage.dir.deleteDir(io, metadata);
    try removeEmptyStage(io, root, stage, options);
}

fn confirm(allocator: Allocator, io: Io, root: Dir, stage: Stage, inode: File.INode, prepared: Prepared, options: Options) Error!void {
    try syncDir(io, stage.dir, options);
    if (!try existing(allocator, io, root, prepared, options, inode)) return error.ObjectChanged;
    try syncDir(io, root, options);
}

fn removeEmptyStage(io: Io, root: Dir, stage: Stage, options: Options) Error!void {
    try checkDirName(io, root, &stage.name, stage.inode);
    try root.deleteDir(io, &stage.name);
    try syncDir(io, root, options);
}

fn checkDirName(io: Io, parent: Dir, name: []const u8, inode: File.INode) Error!void {
    const stat = try parent.statFile(io, name, .{ .follow_symlinks = false });
    if (stat.kind != .directory or stat.inode != inode) return error.ObjectChanged;
}

fn confirmStat(io: Io, parent: Dir, name: []const u8, expected: File.Stat) Error!void {
    const stat = try parent.statFile(io, name, .{ .follow_symlinks = false });
    if (!sameStat(stat, expected)) return error.ObjectChanged;
}

fn sameStat(left: File.Stat, right: File.Stat) bool {
    return left.inode == right.inode and left.kind == right.kind and left.size == right.size and
        left.nlink == right.nlink and left.permissions == right.permissions and
        left.mtime.nanoseconds == right.mtime.nanoseconds and left.ctime.nanoseconds == right.ctime.nanoseconds;
}

fn openDir(io: Io, parent: Dir, name: []const u8, options: Options) Error!Dir {
    return options.openers.directory(options.openers.context, io, parent, name);
}

fn syncDir(io: Io, dir: Dir, options: Options) Error!void {
    return options.directory_sync.sync(options.directory_sync.context, io, dir);
}

fn nativeSyncFile(_: ?*anyopaque, io: Io, file: File) File.SyncError!void {
    return file.sync(io);
}

test {
    _ = @import("linked_workspace_publish/conformance.zig");
}
