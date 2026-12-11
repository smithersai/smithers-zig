// SPDX-License-Identifier: Apache-2.0
//! Durable no-replace publication of the pinned embedded SimpleBackend layout.
//! The pinned Smithers jj-wasm `ops.rs` and Jujutsu `repo.rs` and `workspace.rs`
//! define the initial files and the requirement to load the metadata before publication.
const std = @import("std");
const builtin = @import("builtin");
const init_plan = @import("init_plan.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const working_copy = @import("working_copy.zig");
const directory = @import("directory.zig");
const reader_index = @import("reader_index.zig");
const commit_index = @import("commit_index.zig");
const store = @import("store.zig");
const proto = @import("proto.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Error = directory.HeadsError || store.Error || reader_index.Error || working_copy.Error ||
    Io.RandomSecureError || Dir.OpenError || Dir.CreateDirError || Dir.DeleteDirError || Dir.RenamePreserveError ||
    Dir.StatFileError || File.SyncError || File.WritePositionalError || error{
    InvalidInitPlan,
    WorkspaceMismatch,
    ExistingMetadataUnverified,
    TemporaryNamesExhausted,
    DirectorySyncUnsupported,
    WriteStalled,
    PublishUncertain,
    PublishedCleanupIncomplete,
};

pub const IndexPart = struct {
    segment_id: object.Id,
    segment_bytes: []const u8,
    association_bytes: []const u8,
};

pub const PreparedIndex = struct { root: IndexPart, initial: IndexPart };

pub const Outcome = union(enum) {
    initialized: object.Id,
    already_initialized: object.Id,
};

pub const Names = struct {
    context: ?*anyopaque = null,
    next: *const fn (?*anyopaque, Io) Io.RandomSecureError![16]u8 = secureName,
};

/// Moves `from/.jj` to `to/.jj` atomically. Occupied targets are preserved.
pub const RenameExclusive = struct {
    context: ?*anyopaque = null,
    rename: *const fn (?*anyopaque, Io, Dir, Dir) Dir.RenamePreserveError!void = nativeRename,
};

/// Synchronizes directory entries for a pinned directory handle.
pub const SyncDirectory = struct {
    context: ?*anyopaque = null,
    sync: *const fn (?*anyopaque, Io, Dir) Error!void = nativeSync,
};

pub const Observer = struct {
    context: ?*anyopaque = null,
    fault: *const fn (?*anyopaque, Phase, Error) void = logFault,

    pub const Phase = enum { publication_confirmation, stage_cleanup };

    fn logFault(_: ?*anyopaque, phase: Phase, err: Error) void {
        std.log.warn("SimpleBackend init {t} failed with {t}", .{ phase, err });
    }
};

pub const Options = struct {
    names: Names = .{},
    rename_exclusive: RenameExclusive = .{},
    directory_sync: SyncDirectory = .{},
    openers: directory.Openers = .{},
    observer: Observer = .{},
};

const layout = init_plan.embedded_posix;
const metadata = ".jj";
const stage_prefix = ".jj.tmp-";
const stage_marker = ".flows-jj-init";
const stage_attempts = 16;
const max_init_segment = 4096;
const mode = Dir.Permissions.fromMode(0o700);

const Stage = struct {
    dir: Dir,
    name: [stage_prefix.len + 32]u8,
    inode: File.INode,
};

/// `root` grants authority to a single POSIX workspace. The plan and indices
/// are immutable borrows. An interrupted writer's private stage can outlive
/// its call. A retry takes a new name because a marker alone cannot establish
/// that another stage has no active owner.
pub fn publish(allocator: Allocator, io: Io, root: Dir, plan: *const init_plan.Plan, indexes: PreparedIndex, options: Options) Error!Outcome {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    try io.checkCancel();
    var checkout = try working_copy.decodeCheckout(allocator, plan.checkout);
    defer checkout.deinit();
    const name = checkout.value.workspace_name;
    if (try existing(allocator, io, root, name, options)) |operation| return .{ .already_initialized = operation };
    try validatePlan(allocator, plan, indexes);

    const stage = try createStage(io, root, options);
    defer stage.dir.close(io);
    try stage.dir.createDir(io, stage_marker, mode);
    // Make the marker and private stage name durable before creating `.jj`.
    try sync(io, stage.dir, options);
    try sync(io, root, options);
    try stage.dir.createDir(io, metadata, mode);
    const jj = try openDir(io, stage.dir, metadata, options);
    defer jj.close(io);
    const jj_stat = try jj.stat(io);
    try populate(allocator, io, jj, plan, indexes, options);
    const operation = try inspect(allocator, io, jj, name, plan, options);
    try syncTree(io, jj, options);
    try sync(io, stage.dir, options);
    try checkDirName(io, root, &stage.name, stage.inode);
    try checkDirName(io, stage.dir, metadata, jj_stat.inode);
    try io.checkCancel();

    const previous = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous);
    options.rename_exclusive.rename(options.rename_exclusive.context, io, stage.dir, root) catch |err| switch (err) {
        error.PathAlreadyExists => {
            const winner = try existing(allocator, io, root, name, options) orelse return error.ObjectChanged;
            return .{ .already_initialized = winner };
        },
        else => return err,
    };
    finishPublish(io, root, stage, jj_stat.inode, options) catch |err| {
        options.observer.fault(options.observer.context, .publication_confirmation, err);
        return error.PublishUncertain;
    };
    cleanupStage(io, root, stage, options) catch |err| {
        options.observer.fault(options.observer.context, .stage_cleanup, err);
        return error.PublishedCleanupIncomplete;
    };
    return .{ .initialized = operation };
}

fn validatePlan(allocator: Allocator, plan: *const init_plan.Plan, indexes: PreparedIndex) Error!void {
    if (!equal(plan.empty_tree.id, object.empty_tree) or plan.empty_tree.bytes.len != 0 or
        !equal(plan.root_commit_id, object.root_commit) or !equal(plan.root_operation_id, op_store.root_operation_id) or
        !equal(plan.root_view_id, op_store.root_view_id) or !equal(plan.operation_head_id, plan.operation.id) or
        equal(plan.operation.id, op_store.root_operation_id) or equal(plan.view.id, op_store.root_view_id) or
        equal(plan.commit.id, object.root_commit) or equal(indexes.root.segment_id, indexes.initial.segment_id)) return error.InvalidInitPlan;
    if (plan.commit.bytes.len > object.max_object_bytes or plan.view.bytes.len > op_store.max_object_bytes or
        plan.operation.bytes.len > op_store.max_object_bytes or plan.tree_state.len > proto.max_message_bytes or
        plan.workspace_index.len > proto.max_message_bytes or plan.checkout.len > proto.max_message_bytes) return error.ObjectTooLarge;
    const root = try decodeIndexPart(allocator, indexes.root);
    const initial = try decodeIndexPart(allocator, indexes.initial);
    if (root.numCommits() != 1 or initial.numCommits() != 2) return error.InvalidIndex;
    try checkVirtualRoot(&root);
    try checkVirtualRoot(&initial);
    const entry = initial.entryByPosition(1) orelse return error.InvalidIndex;
    if (!equal(entry.commit_id, plan.commit.id) or entry.generation != 1 or entry.parents.count() != 1 or
        entry.parents.at(0) != 0) return error.InvalidIndex;
}

fn decodeIndexPart(allocator: Allocator, part: IndexPart) Error!commit_index.Segment {
    if (part.segment_bytes.len > max_init_segment or part.association_bytes.len != 66) return error.InvalidIndex;
    var association = try commit_index.decodeAssociation(allocator, part.association_bytes);
    defer association.deinit(allocator);
    if (!equal(association.commit_segment_id, part.segment_id) or association.changed_path_start_commit_pos != null or
        association.changed_path_segment_ids.len != 0) return error.InvalidIndex;
    return commit_index.decode(part.segment_bytes, null, part.segment_id);
}

fn checkVirtualRoot(segment: *const commit_index.Segment) Error!void {
    const entry = segment.entryByPosition(0) orelse return error.InvalidIndex;
    const zero: object.ChangeId = @splat(0);
    if (!equal(entry.commit_id, object.root_commit) or !std.mem.eql(u8, &entry.change_id, &zero) or
        entry.generation != 0 or entry.parents.count() != 0) return error.InvalidIndex;
}

fn existing(allocator: Allocator, io: Io, root: Dir, name: working_copy.WorkspaceName, options: Options) Error!?object.Id {
    const named = root.statFile(io, metadata, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    if (named.kind != .directory) return error.UnsafePath;
    const jj = try openDir(io, root, metadata, options);
    defer jj.close(io);
    if ((try jj.stat(io)).inode != named.inode) return error.ObjectChanged;
    const operation = try inspect(allocator, io, jj, name, null, options);
    try checkDirName(io, root, metadata, named.inode);
    // A prior call may have completed the rename before its root sync.
    try sync(io, root, options);
    return operation;
}

fn inspect(allocator: Allocator, io: Io, jj: Dir, name: working_copy.WorkspaceName, plan: ?*const init_plan.Plan, options: Options) Error!object.Id {
    for (layout.type_files) |marker| {
        const bytes = try readPath(allocator, io, jj, marker.path, marker.bytes.len, options);
        defer allocator.free(bytes);
        if (!std.mem.eql(u8, bytes, marker.bytes)) return error.UnsupportedStore;
    }
    const repo = try openDir(io, jj, "repo", options);
    defer repo.close(io);
    var reader = try directory.Reader.open(io, repo, .{ .openers = options.openers });
    defer reader.deinit();
    const heads = try reader.readOperationHeads(allocator);
    defer allocator.free(heads);
    if (heads.len != 1 or equal(heads[0], op_store.root_operation_id)) return error.ExistingMetadataUnverified;
    const head = heads[0];

    const checkout = try readPath(allocator, io, jj, layout.checkout, proto.max_message_bytes, options);
    defer allocator.free(checkout);
    const trees = try readPath(allocator, io, jj, layout.tree_state, proto.max_message_bytes, options);
    defer allocator.free(trees);
    var snapshot = try working_copy.decodeSnapshot(allocator, checkout, trees);
    defer snapshot.deinit();
    if (!std.mem.eql(u8, name.value, snapshot.value.checkout.workspace_name.value)) return error.WorkspaceMismatch;
    if (!equal(head, snapshot.value.checkout.operation_id)) return error.ExistingMetadataUnverified;
    const workspaces = try readPath(allocator, io, jj, layout.workspace_index, proto.max_message_bytes, options);
    defer allocator.free(workspaces);
    var workspace_index = try working_copy.decodeWorkspaceIndex(allocator, workspaces);
    defer workspace_index.deinit();
    const workspace = workspace_index.value.find(name) orelse return error.WorkspaceMismatch;
    if (!std.mem.eql(u8, workspace.path, layout.workspace_path_from_repo)) return error.WorkspaceMismatch;

    const objects: store.Store = .{ .source = .{ .context = &reader, .read = readObject } };
    var operation = try objects.readOperation(allocator, io, head);
    defer operation.deinit();
    var view = try objects.readView(allocator, io, operation.value.view_id);
    defer view.deinit();
    const commit_bytes = view.value.workspaceCommit(name.value) orelse return error.WorkspaceMismatch;
    const current = try object.exact(object.Id, commit_bytes);
    if (equal(current, object.root_commit)) return error.ExistingMetadataUnverified;
    var commit = try objects.readCommit(allocator, io, current);
    defer commit.deinit();
    var index = try reader_index.Index.open(allocator, &reader, head);
    defer index.deinit();
    const entry = index.segment.entryById(current) orelse return error.InvalidIndex;
    if (!std.mem.eql(u8, &entry.change_id, &commit.value.change_id)) return error.InvalidIndex;

    if (plan) |p| {
        if (!equal(head, p.operation.id) or !equal(operation.value.view_id, p.view.id) or
            operation.value.parents.len != 1 or !equal(operation.value.parents[0], p.root_operation_id) or
            !equal(current, p.commit.id) or commit.value.parents.len != 1 or !equal(commit.value.parents[0], p.root_commit_id) or
            commit.value.root_trees.len != 1 or !equal(commit.value.root_trees[0], p.empty_tree.id) or
            snapshot.value.tree_state.root.tree_ids.len != 1 or !equal(snapshot.value.tree_state.root.tree_ids[0], p.empty_tree.id) or
            snapshot.value.tree_state.file_states.len != 0 or workspace_index.value.workspaces.len != 1 or
            view.value.head_ids.len != 1 or !std.mem.eql(u8, view.value.head_ids[0], &current) or view.value.wc_commit_ids.len != 1)
            return error.InvalidInitPlan;
        var root = try reader_index.Index.open(allocator, &reader, p.root_operation_id);
        defer root.deinit();
        try checkVirtualRoot(root.segment);
    }
    return head;
}

fn readObject(context: ?*anyopaque, allocator: Allocator, _: Io, kind: object.Kind, id: object.Id) store.ReadError![]u8 {
    const reader: *const directory.Reader = @ptrCast(@alignCast(context.?));
    return reader.read(allocator, kind, id);
}

fn populate(allocator: Allocator, io: Io, jj: Dir, plan: *const init_plan.Plan, indexes: PreparedIndex, options: Options) Error!void {
    for (layout.directories) |path| {
        const parent = try openPath(io, jj, std.fs.path.dirnamePosix(path) orelse ".", options);
        defer parent.close(io);
        try parent.createDir(io, std.fs.path.basenamePosix(path), mode);
    }
    for (layout.type_files) |marker| try writePath(allocator, io, jj, marker.path, marker.bytes, options);
    try writePath(allocator, io, jj, layout.checkout, plan.checkout, options);
    try writePath(allocator, io, jj, layout.tree_state, plan.tree_state, options);
    try writePath(allocator, io, jj, layout.workspace_index, plan.workspace_index, options);
    const files = [_]struct { dir: []const u8, id: object.Id, bytes: []const u8 }{
        .{ .dir = layout.tree_store, .id = plan.empty_tree.id, .bytes = plan.empty_tree.bytes },
        .{ .dir = layout.commit_store, .id = plan.commit.id, .bytes = plan.commit.bytes },
        .{ .dir = layout.view_store, .id = plan.view.id, .bytes = plan.view.bytes },
        .{ .dir = layout.operation_store, .id = plan.operation.id, .bytes = plan.operation.bytes },
        .{ .dir = layout.operation_heads, .id = plan.operation_head_id, .bytes = "" },
        .{ .dir = "repo/index/segments", .id = indexes.root.segment_id, .bytes = indexes.root.segment_bytes },
        .{ .dir = "repo/index/segments", .id = indexes.initial.segment_id, .bytes = indexes.initial.segment_bytes },
        .{ .dir = "repo/index/op_links", .id = plan.root_operation_id, .bytes = indexes.root.association_bytes },
        .{ .dir = "repo/index/op_links", .id = plan.operation.id, .bytes = indexes.initial.association_bytes },
    };
    for (files) |file| {
        const folder = try openPath(io, jj, file.dir, options);
        defer folder.close(io);
        const name = object.hex(file.id);
        try writeChecked(allocator, io, folder, &name, file.bytes, options);
    }
}

fn readPath(allocator: Allocator, io: Io, root: Dir, path: []const u8, maximum: usize, options: Options) Error![]u8 {
    const folder = try openPath(io, root, std.fs.path.dirnamePosix(path) orelse ".", options);
    defer folder.close(io);
    return directory.readRegular(allocator, io, options.openers, folder, std.fs.path.basenamePosix(path), maximum);
}

fn writePath(allocator: Allocator, io: Io, root: Dir, path: []const u8, bytes: []const u8, options: Options) Error!void {
    const folder = try openPath(io, root, std.fs.path.dirnamePosix(path) orelse ".", options);
    defer folder.close(io);
    try writeChecked(allocator, io, folder, std.fs.path.basenamePosix(path), bytes, options);
}

fn writeChecked(allocator: Allocator, io: Io, folder: Dir, name: []const u8, bytes: []const u8, options: Options) Error!void {
    {
        const file = try folder.createFile(io, name, .{
            .exclusive = true,
            .truncate = false,
            .permissions = File.Permissions.fromMode(0o600),
        });
        defer file.close(io);
        var offset: usize = 0;
        while (offset < bytes.len) {
            const written = try file.writePositional(io, &.{bytes[offset..]}, offset);
            if (written == 0) return error.WriteStalled;
            offset += written;
        }
        try file.sync(io);
    }
    const actual = try directory.readRegular(allocator, io, options.openers, folder, name, bytes.len);
    defer allocator.free(actual);
    if (!std.mem.eql(u8, actual, bytes)) return error.ObjectChanged;
}

fn openDir(io: Io, parent: Dir, name: []const u8, options: Options) Error!Dir {
    return options.openers.directory(options.openers.context, io, parent, name);
}

// The only path strings entering this traversal are fixed layout constants.
fn openPath(io: Io, root: Dir, path: []const u8, options: Options) Error!Dir {
    var folder = try openDir(io, root, ".", options);
    errdefer folder.close(io);
    if (std.mem.eql(u8, path, ".")) return folder;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        const child = try openDir(io, folder, part, options);
        folder.close(io);
        folder = child;
    }
    return folder;
}

fn syncTree(io: Io, jj: Dir, options: Options) Error!void {
    var index = layout.directories.len;
    while (index > 0) {
        index -= 1;
        const folder = try openPath(io, jj, layout.directories[index], options);
        defer folder.close(io);
        try sync(io, folder, options);
    }
    try sync(io, jj, options);
}

fn createStage(io: Io, root: Dir, options: Options) Error!Stage {
    for (0..stage_attempts) |_| {
        const bytes = try options.names.next(options.names.context, io);
        const name = stage_prefix.* ++ std.fmt.bytesToHex(bytes, .lower);
        root.createDir(io, &name, mode) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        const assigned = try root.statFile(io, &name, .{ .follow_symlinks = false });
        if (assigned.kind != .directory) return error.UnsafePath;
        const dir = try openDir(io, root, &name, options);
        errdefer dir.close(io);
        const actual = try dir.stat(io);
        if (actual.inode != assigned.inode) return error.ObjectChanged;
        if (actual.permissions.toMode() & 0o777 != 0o700) return error.UnsafePath;
        return .{ .dir = dir, .name = name, .inode = actual.inode };
    }
    return error.TemporaryNamesExhausted;
}

fn checkDirName(io: Io, parent: Dir, name: []const u8, inode: File.INode) Error!void {
    const stat = try parent.statFile(io, name, .{ .follow_symlinks = false });
    if (stat.kind != .directory or stat.inode != inode) return error.ObjectChanged;
}

fn finishPublish(io: Io, root: Dir, stage: Stage, inode: File.INode, options: Options) Error!void {
    try checkDirName(io, root, metadata, inode);
    try sync(io, stage.dir, options);
    try sync(io, root, options);
}

fn cleanupStage(io: Io, root: Dir, stage: Stage, options: Options) Error!void {
    try checkDirName(io, root, &stage.name, stage.inode);
    try stage.dir.deleteDir(io, stage_marker);
    try root.deleteDir(io, &stage.name);
    try sync(io, root, options);
}

fn secureName(_: ?*anyopaque, io: Io) Io.RandomSecureError![16]u8 {
    var bytes: [16]u8 = undefined;
    try io.randomSecure(&bytes);
    return bytes;
}

fn sync(io: Io, dir: Dir, options: Options) Error!void {
    return options.directory_sync.sync(options.directory_sync.context, io, dir);
}

fn nativeSync(_: ?*anyopaque, io: Io, dir: Dir) Error!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    const descriptor = try dir.openDir(io, ".", .{ .access_sub_paths = false, .iterate = true, .follow_symlinks = false });
    defer descriptor.close(io);
    while (true) {
        try io.checkCancel();
        switch (std.posix.errno(std.posix.system.fsync(descriptor.handle))) {
            .SUCCESS => return,
            .INTR => continue,
            .INVAL, .OPNOTSUPP, .NOSYS => return error.DirectorySyncUnsupported,
            .IO => return error.InputOutput,
            .NOSPC => return error.NoSpaceLeft,
            .DQUOT => return error.DiskQuota,
            .ACCES, .PERM => return error.AccessDenied,
            else => |err| return std.posix.unexpectedErrno(err),
        }
    }
}

fn nativeRename(_: ?*anyopaque, io: Io, from: Dir, to: Dir) Dir.RenamePreserveError!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.OperationUnsupported;
    while (true) {
        try io.checkCancel();
        const errno = switch (comptime builtin.os.tag) {
            .linux => std.os.linux.errno(std.os.linux.renameat2(from.handle, metadata, to.handle, metadata, .{ .NOREPLACE = true })),
            .macos => std.posix.errno(std.c.renameatx_np(from.handle, metadata, to.handle, metadata, .{ .EXCL = true })),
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

fn equal(left: object.Id, right: object.Id) bool {
    return std.mem.eql(u8, &left, &right);
}

test {
    _ = @import("init_publish_conformance.zig");
}
