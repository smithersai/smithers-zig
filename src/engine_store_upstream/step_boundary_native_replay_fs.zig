//! Private stage and regular-file observations for explicit postimage replay.
const std = @import("std");
const fs = @import("step_boundary_native_fs.zig");
const metadata = @import("../platform_node/metadata.zig");
const stat = @import("../jj_wasm/simple/workspace_capture/posix.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");

const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;
pub const Error = fs.Error || error{ ConcurrentReplay, RecoveryRequired };

pub const Entry = struct {
    bytes: []u8,
    executable: bool,
    mode: u32,
};

pub const Files = struct {
    workspace: fs.Workspace,
    stage_root: Dir,
    rename: checkout.Rename,
    sync: checkout.SyncDirectory,

    pub fn validate(files: Files, io: Io) Error!fs.Identity {
        const root = try files.workspace.identity(io);
        const private = (try files.info(io, files.stage_root, null)) orelse return error.RecoveryRequired;
        try sameMount(root, private);
        if (private.kind != .directory or private.mode & 0o077 != 0 or private.inode == root.inode) return error.UnsafePath;
        return root;
    }

    pub fn ensureParents(files: Files, io: Io, root: fs.Identity, path: []const u8) Error!void {
        const parent = (try files.openParent(io, root, path, true)) orelse return error.ConcurrentReplay;
        parent.close(io);
    }

    pub fn inspect(files: Files, allocator: Allocator, io: Io, root: fs.Identity, path: []const u8, limit: usize) Error!?Entry {
        const parent = (try files.openParent(io, root, path, false)) orelse return null;
        defer parent.close(io);
        const before = (try files.named(io, root, parent.dir, parent.info, parent.leaf)) orelse return null;
        if (before.kind != .file or before.links != 1 or before.mode & 0o7000 != 0) return error.UnsafePath;
        const bytes = (try files.workspace.read(allocator, io, root, path, limit)) orelse return error.ConcurrentReplay;
        errdefer allocator.free(bytes);
        const after = (try files.named(io, root, parent.dir, parent.info, parent.leaf)) orelse return error.ConcurrentReplay;
        if (!std.meta.eql(before, after)) return error.ConcurrentReplay;
        return .{ .bytes = bytes, .executable = before.mode & 0o111 != 0, .mode = before.mode & 0o777 };
    }

    pub fn openStage(files: Files, io: Io, root: fs.Identity, name: *const [64]u8, create: bool) Error!?Dir {
        const root_info = (try files.info(io, files.stage_root, null)) orelse return error.RecoveryRequired;
        try sameMount(root, root_info);
        if (root_info.kind != .directory or root_info.mode & 0o077 != 0 or root_info.inode == root.inode) return error.UnsafePath;
        var initial = try files.named(io, root, files.stage_root, root_info, name);
        if (initial == null) {
            if (!create) return null;
            files.stage_root.createDir(io, name, .fromMode(0o700)) catch |err| return nativeError(err);
            initial = try files.named(io, root, files.stage_root, root_info, name);
        }
        const entry = initial orelse return error.RecoveryRequired;
        if (entry.kind != .directory or entry.mode & 0o077 != 0) return error.UnsafePath;
        const dir = files.stage_root.openDir(io, name, .{ .follow_symlinks = false }) catch |err| return nativeError(err);
        errdefer dir.close(io);
        const opened = (try files.info(io, dir, null)) orelse return error.RecoveryRequired;
        if (!sameDirectory(entry, opened)) return error.ConcurrentReplay;
        files.flush(io, files.stage_root) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.RecoveryRequired,
        };
        return dir;
    }

    pub fn pending(files: Files, io: Io, stage: Dir) Error!bool {
        return (try files.info(io, stage, "candidate")) != null or (try files.info(io, stage, "material")) != null;
    }

    /// A no-replace publication can have moved the last stage name before
    /// either directory was synced. Confirm its durable postimage on retry.
    pub fn syncVisible(files: Files, io: Io, root: fs.Identity, path: []const u8, stage: Dir) Error!void {
        const parent = try files.openParent(io, root, path, false);
        defer if (parent) |entry| entry.close(io);
        try files.flush(io, if (parent) |entry| entry.dir else files.workspace.root);
        try files.flush(io, stage);
    }

    pub fn publishIntent(files: Files, io: Io, stage: Dir, bytes: []const u8) Error!void {
        // A crash before rename can leave an empty or partial private draft.
        // Seeing checkout material would invalidate the unstarted premise.
        if (try files.pending(io, stage) or (try files.info(io, stage, "intent")) != null) return error.RecoveryRequired;
        if (try files.info(io, stage, "intent.pending")) |draft| {
            if (draft.kind != .file or draft.links != 1) return error.RecoveryRequired;
            stage.deleteFile(io, "intent.pending") catch |err| return nativeError(err);
        }
        const file = stage.createFile(io, "intent.pending", .{
            .exclusive = true,
            .truncate = false,
            .permissions = .fromMode(0o600),
        }) catch |err| return nativeError(err);
        defer file.close(io);
        var offset: usize = 0;
        while (offset < bytes.len) {
            const amount = file.writePositional(io, &.{bytes[offset..]}, offset) catch |err| return nativeError(err);
            if (amount == 0) return error.RecoveryRequired;
            offset += amount;
        }
        file.sync(io) catch |err| return nativeError(err);
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const atomic = files.rename;
        atomic.rename(atomic.context, io, stage, "intent.pending", stage, "intent", .no_replace) catch |err| return nativeError(err);
        try files.flush(io, stage);
    }

    fn flush(files: Files, io: Io, dir: Dir) Error!void {
        files.sync.sync(files.sync.context, io, dir) catch |err| return nativeError(err);
    }

    const Parent = struct {
        dir: Dir,
        info: stat.Stat,
        owned: bool,
        leaf: []const u8,

        fn close(parent_value: Parent, io: Io) void {
            if (parent_value.owned) parent_value.dir.close(io);
        }
    };

    fn openParent(files: Files, io: Io, root: fs.Identity, path: []const u8, create: bool) Error!?Parent {
        if (!fs.validPath(path)) return error.UnsafePath;
        var name = std.mem.splitScalar(u8, path, '/');
        var leaf = name.next().?;
        var dir = files.workspace.root;
        var current = (try files.info(io, dir, null)) orelse return error.UnsafePath;
        var owned = false;
        defer if (owned) dir.close(io);
        if (current.kind != .directory or current.inode != root.inode) return error.UnsafePath;
        try sameMount(root, current);
        var depth: usize = 0;
        while (name.next()) |next| {
            if (depth == 96) return error.BoundaryLimit;
            depth += 1;
            var found = try files.named(io, root, dir, current, leaf);
            if (found == null) {
                if (!create) return null;
                dir.createDir(io, leaf, .fromMode(0o755)) catch |err| return nativeError(err);
                found = try files.named(io, root, dir, current, leaf);
            }
            const before = found orelse return error.ConcurrentReplay;
            if (before.kind != .directory) return error.UnsafePath;
            const child = dir.openDir(io, leaf, .{ .follow_symlinks = false }) catch |err| return nativeError(err);
            errdefer child.close(io);
            const after = (try files.info(io, child, null)) orelse return error.ConcurrentReplay;
            if (!sameDirectory(before, after)) return error.ConcurrentReplay;
            if (create) {
                try files.rejectNested(io, child);
                try files.flush(io, dir);
            }
            if (owned) dir.close(io);
            dir = child;
            current = after;
            owned = true;
            leaf = next;
        }
        const result: Parent = .{ .dir = dir, .info = current, .owned = owned, .leaf = leaf };
        owned = false;
        return result;
    }

    fn named(files: Files, io: Io, root: fs.Identity, dir: Dir, parent_info: stat.Stat, leaf: []const u8) Error!?stat.Stat {
        const entry = (try files.info(io, dir, leaf)) orelse return null;
        try sameMount(root, entry);
        if (entry.kind == .sym_link) return error.UnsafePath;
        const spelling = files.workspace.spelling;
        const request = std.posix.toPosixPath(leaf) catch return error.UnsafePath;
        var scratch: [255]u8 = undefined;
        const exact = spelling.spelling(spelling.context, io, dir, request[0..leaf.len :0], identity(parent_info), identity(entry), &scratch) catch |err| return nativeError(err);
        if (!std.mem.eql(u8, exact, leaf)) return error.UnsafePath;
        return entry;
    }

    fn info(files: Files, io: Io, dir: Dir, name: ?[]const u8) Error!?stat.Stat {
        const probe = files.workspace.probe;
        return probe.stat(probe.context, io, dir.handle, name) catch |err| switch (err) {
            error.Missing => null,
            else => return nativeError(err),
        };
    }

    fn rejectNested(files: Files, io: Io, dir: Dir) Error!void {
        for ([_][]const u8{ ".git", ".jj" }) |name| if ((try files.info(io, dir, name)) != null) return error.UnsafePath;
    }
};

fn identity(info: stat.Stat) metadata.Identity {
    return .{ .device = info.device, .inode = info.inode };
}

fn sameDirectory(left: stat.Stat, right: stat.Stat) bool {
    return right.kind == .directory and left.kind == right.kind and left.device == right.device and
        left.mount == right.mount and left.inode == right.inode;
}

fn sameMount(root: fs.Identity, info: stat.Stat) Error!void {
    if (info.device != root.device or info.mount != root.mount) return error.UnsafePath;
}

pub fn nativeError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.UnsafePath, error.PermissionDenied, error.SymLinkLoop, error.NotDir => error.UnsafePath,
        error.PreimageMismatch, error.ConcurrentCheckout, error.FileChanged, error.PathAlreadyExists, error.EntryOccupied => error.ConcurrentReplay,
        error.RecoveryRequired, error.PublicationUncertain => error.RecoveryRequired,
        else => error.UnsupportedBoundary,
    };
}
