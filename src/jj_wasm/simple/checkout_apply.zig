// SPDX-License-Identifier: Apache-2.0
//! Guarded native checkout of one resolved Jujutsu SimpleBackend action.
//! The caller holds its working-copy mutation guard throughout this call.
const std = @import("std");
const builtin = @import("builtin");
const object = @import("object.zig");
const checkout = @import("checkout_plan.zig");
const directory = @import("directory.zig");
const posix = @import("workspace_capture/posix.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Stat = posix.Stat;

pub const Error = checkout.Error || directory.Error || posix.Error || Dir.OpenError ||
    Dir.CreateDirError || Dir.DeleteDirError || Dir.DeleteFileError || Dir.ReadLinkError || Dir.SymLinkError || Dir.Iterator.Error ||
    File.OpenError || File.ReadPositionalError || File.WritePositionalError || File.SetPermissionsError || File.SyncError || RenameError || error{
    PreimageMismatch,
    ConcurrentCheckout,
    RecoveryRequired,
    DirectorySyncUnsupported,
    WriteStalled,
};

pub const Result = enum { applied, already_applied };
pub const RenameKind = enum { no_replace, exchange };
pub const RenameError = Io.Cancelable || Io.UnexpectedError || error{
    EntryOccupied,
    EntryMissing,
    AtomicRenameUnsupported,
    RenameFailed,
};

pub const Rename = struct {
    context: ?*anyopaque = null,
    /// Names are validated leaf components. An error leaves both names intact.
    rename: *const fn (?*anyopaque, Io, Dir, []const u8, Dir, []const u8, RenameKind) RenameError!void = nativeRename,
};

pub const SyncDirectory = struct {
    context: ?*anyopaque = null,
    sync: *const fn (?*anyopaque, Io, Dir) Error!void = nativeSync,
};

pub const Options = struct {
    /// A durable, private, caller-owned directory reserved for this action.
    /// Supply the same descriptor's directory on every retry. Keep the stage
    /// on the workspace mount and exclude it from working-copy discovery.
    staging: Dir,
    openers: directory.Openers = .{},
    metadata: posix.Reader = .{},
    rename: Rename = .{},
    directory_sync: SyncDirectory = .{},
};

// `candidate` is written exclusively inside the private stage and never
// contains working-copy material. `material` may contain the displaced item.
const candidate = "candidate";
const material = "material";
const max_parents = 96;
const max_path_bytes = 65_536;
const max_symlink_bytes = 4095;

const Node = union(enum) { leaf: checkout.Leaf, directory: object.Id };
const Change = struct { before: ?Node = null, after: ?Node = null };
const Pin = struct { component: []const u8, dir: Dir, stat: Stat };

/// Install, exchange, or quarantine the checked path without traversing a
/// symlink or recursively removing anything. Alias/identity checks detect
/// concurrent changes before and after the move. The caller must keep the
/// directory hierarchy under its working-copy mutation guard. If a competing
/// writer prevents safe restoration, the displaced item stays in `material`
/// and the caller receives `RecoveryRequired`; the next action must wait.
pub fn apply(allocator: Allocator, io: Io, root: Dir, action: checkout.Action, options: Options) Error!Result {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    try io.checkCancel();
    try validatePath(action.posix_path);
    const change = toChange(action.operation);
    if (change.before) |node| try validateNode(node);
    if (change.after) |node| try validateNode(node);
    const root_stat = try stat(options, io, root, null);
    if (root_stat.kind != .directory) return error.UnsafePath;
    const context: Context = .{ .io = io, .root = root, .root_stat = root_stat, .options = options };
    const stage = try stat(options, io, options.staging, null);
    try context.admit(stage);
    if (stage.kind != .directory or stage.mode & 0o077 != 0 or sameIdentity(stage, root_stat)) return error.UnsafePath;
    var parents = std.ArrayList(Pin).empty;
    defer {
        for (parents.items) |pin| pin.dir.close(io);
        parents.deinit(allocator);
    }
    const folder = try context.pinParents(allocator, action.posix_path, &parents) orelse {
        if (try context.stageStat(candidate) != null or try context.stageStat(material) != null) return error.RecoveryRequired;
        if (change.after != null) return error.PreimageMismatch;
        try context.sync(root);
        return .already_applied;
    };
    const name = std.fs.path.basenamePosix(action.posix_path);
    const state = Apply{ .context = context, .parents = parents.items, .folder = folder, .name = name, .change = change };
    return state.run();
}

const Apply = struct {
    context: Context,
    parents: []const Pin,
    folder: Dir,
    name: []const u8,
    change: Change,

    fn run(state: Apply) Error!Result {
        const ctx = state.context;
        try ctx.checkParents(state.parents);
        const live = try ctx.located(state.folder, state.name);
        const pending = try ctx.stageStat(material);
        const preparing = try ctx.stageStat(candidate);
        if (preparing != null and (pending != null or state.change.after == null)) return error.RecoveryRequired;
        if (try ctx.matches(state.folder, state.name, live, state.change.after)) {
            if (pending) |entry| {
                // In a replacement/delete, `material` must prove it is the
                // displaced preimage. In a creation it can only be prepared.
                const expected = state.change.before orelse state.change.after orelse return error.RecoveryRequired;
                if (!try ctx.matchesPending(entry, expected)) return error.RecoveryRequired;
                try state.syncVisible();
                try ctx.exactName(state.folder, state.name, live);
                try ctx.removeStage(material, entry);
            }
            if (preparing) |entry| try ctx.removeCandidate(entry, state.change.after.?);
            try state.syncVisible();
            try ctx.exactName(state.folder, state.name, live);
            return .already_applied;
        }
        if (!try ctx.matches(state.folder, state.name, live, state.change.before)) {
            if (pending != null) return error.RecoveryRequired;
            return error.PreimageMismatch;
        }
        const ready = if (state.change.after) |after|
            try state.prepare(pending, preparing, after)
        else ready: {
            if (pending != null) return error.RecoveryRequired;
            break :ready null;
        };
        try ctx.checkParents(state.parents);
        try ctx.exactName(state.folder, state.name, live);
        try ctx.exactName(ctx.options.staging, material, ready);
        try ctx.io.checkCancel();
        const previous = ctx.io.swapCancelProtection(.blocked);
        defer _ = ctx.io.swapCancelProtection(previous);
        const staging = ctx.options.staging;
        if (state.change.before == null) {
            ctx.move(staging, material, state.folder, state.name, .no_replace) catch |err| switch (err) {
                error.EntryOccupied => return error.ConcurrentCheckout,
                else => return err,
            };
        } else if (ready != null) {
            try ctx.move(staging, material, state.folder, state.name, .exchange);
        } else {
            try ctx.move(state.folder, state.name, staging, material, .no_replace);
        }
        state.confirm(live, ready) catch |err| {
            std.log.warn("checkout move confirmation failed with {s}", .{@errorName(err)});
            if (state.change.before != null and err != error.RecoveryRequired) {
                state.rollback(ready) catch |restore| {
                    std.log.warn("checkout rollback failed with {s}", .{@errorName(restore)});
                    return error.RecoveryRequired;
                };
                return err;
            }
            return error.RecoveryRequired;
        };
        return .applied;
    }

    fn prepare(state: Apply, pending: ?Stat, preparing: ?Stat, after: Node) Error!Stat {
        const ctx = state.context;
        const stage = ctx.options.staging;
        if (pending) |entry| {
            if (!try ctx.matchesPending(entry, after)) return error.RecoveryRequired;
            try ctx.sync(stage);
            try ctx.exactName(stage, material, entry);
            return entry;
        }
        if (preparing) |entry| {
            // A failed write may leave partial bytes only under `candidate`.
            // It is safe to recreate in the private caller-owned directory.
            try ctx.removeCandidate(entry, after);
        }
        try ctx.writeCandidate(after);
        const entry = try ctx.stageStat(candidate) orelse return error.ConcurrentCheckout;
        if (!try ctx.matches(stage, candidate, entry, after)) return error.RecoveryRequired;
        try ctx.move(stage, candidate, stage, material, .no_replace);
        try ctx.sync(stage);
        const prepared = try ctx.stageStat(material) orelse return error.RecoveryRequired;
        if (!sameMoved(entry, prepared)) return error.RecoveryRequired;
        return prepared;
    }

    fn confirm(state: Apply, original: ?Stat, ready: ?Stat) Error!void {
        const ctx = state.context;
        try ctx.checkParents(state.parents);
        const visible = try ctx.located(state.folder, state.name);
        if (!sameOptionalMoved(ready, visible)) return error.RecoveryRequired;
        if (!try ctx.matches(state.folder, state.name, visible, state.change.after)) return error.RecoveryRequired;
        const staged = try ctx.stageStat(material);
        if (!sameOptionalMoved(original, staged)) return error.ConcurrentCheckout;
        if (!try ctx.matches(ctx.options.staging, material, staged, state.change.before)) return error.ConcurrentCheckout;
        // Preserve the verified preimage in the stage until both directory
        // entries are durable. Errors after this point are retryable in place.
        state.syncVisible() catch return error.RecoveryRequired;
        ctx.exactName(state.folder, state.name, visible) catch return error.RecoveryRequired;
        if (staged) |entry| {
            ctx.removeStage(material, entry) catch |err| switch (err) {
                error.DirNotEmpty => return error.ConcurrentCheckout,
                else => return error.RecoveryRequired,
            };
        }
    }

    fn rollback(state: Apply, ready: ?Stat) Error!void {
        const ctx = state.context;
        try ctx.checkParents(state.parents);
        const live = try ctx.located(state.folder, state.name);
        if (!sameOptionalMoved(ready, live)) return error.RecoveryRequired;
        if (!try ctx.matches(state.folder, state.name, live, state.change.after)) return error.RecoveryRequired;
        // Do not read a raced preimage. Restore the name with an atomic
        // no-replace move or exchange and leave any uncertainty recoverable.
        const stage = ctx.options.staging;
        _ = try ctx.stageStat(material) orelse return error.RecoveryRequired;
        try ctx.move(stage, material, state.folder, state.name, if (ready == null) .no_replace else .exchange);
        try state.syncVisible();
    }

    fn syncVisible(state: Apply) Error!void {
        try state.context.checkParents(state.parents);
        try state.context.sync(state.folder);
        try state.context.sync(state.context.options.staging);
    }
};

const Context = struct {
    io: Io,
    root: Dir,
    root_stat: Stat,
    options: Options,

    fn pinParents(ctx: Context, allocator: Allocator, path: []const u8, parents: *std.ArrayList(Pin)) Error!?Dir {
        var folder = ctx.root;
        const relative = std.fs.path.dirnamePosix(path) orelse return folder;
        var parts = std.mem.splitScalar(u8, relative, '/');
        while (parts.next()) |component| {
            const named = try ctx.located(folder, component) orelse return null;
            if (named.kind != .directory) return error.UnsafePath;
            const openers = ctx.options.openers;
            const child = try openers.directory(openers.context, ctx.io, folder, component);
            errdefer child.close(ctx.io);
            const actual = try stat(ctx.options, ctx.io, child, null);
            if (!sameIdentity(named, actual)) return error.ConcurrentCheckout;
            try ctx.exactName(folder, component, named);
            try ctx.checkNested(child);
            try parents.append(allocator, .{ .component = component, .dir = child, .stat = named });
            folder = child;
        }
        return folder;
    }

    fn checkParents(ctx: Context, parents: []const Pin) Error!void {
        const current = try stat(ctx.options, ctx.io, ctx.root, null);
        if (!sameIdentity(ctx.root_stat, current)) return error.ConcurrentCheckout;
        var folder = ctx.root;
        for (parents) |pin| {
            const named = try ctx.located(folder, pin.component) orelse return error.ConcurrentCheckout;
            if (!sameIdentity(pin.stat, named)) return error.ConcurrentCheckout;
            folder = pin.dir;
            try ctx.checkNested(folder);
        }
    }

    fn checkNested(ctx: Context, folder: Dir) Error!void {
        for ([_][]const u8{ ".git", ".jj" }) |reserved| {
            if (try ctx.statMaybe(folder, reserved) != null) return error.UnsafePath;
        }
    }

    fn located(ctx: Context, folder: Dir, name: []const u8) Error!?Stat {
        const entry = try ctx.statMaybe(folder, name) orelse return null;
        try ctx.admit(entry);
        for ([_][]const u8{ ".git", ".jj" }) |reserved| {
            if (try ctx.statMaybe(folder, reserved)) |identity| {
                if (sameIdentity(entry, identity)) return error.ReservedPathComponent;
            }
        }
        return entry;
    }

    fn stageStat(ctx: Context, name: []const u8) Error!?Stat {
        return ctx.located(ctx.options.staging, name);
    }

    fn admit(ctx: Context, entry: Stat) Error!void {
        if (entry.device != ctx.root_stat.device or entry.mount != ctx.root_stat.mount) return error.UnsafePath;
    }

    fn exactName(ctx: Context, folder: Dir, name: []const u8, expected: ?Stat) Error!void {
        const entry = try ctx.located(folder, name);
        if (!std.meta.eql(expected, entry)) return error.ConcurrentCheckout;
    }

    fn statMaybe(ctx: Context, folder: Dir, name: []const u8) Error!?Stat {
        return stat(ctx.options, ctx.io, folder, name) catch |err| switch (err) {
            error.Missing => null,
            else => return err,
        };
    }

    fn matches(ctx: Context, folder: Dir, name: []const u8, observed: ?Stat, expected: ?Node) Error!bool {
        const entry = observed orelse return expected == null;
        if (entry.kind != .directory and entry.links != 1) return error.UnsafePath;
        const node = expected orelse return false;
        return switch (node) {
            .directory => if (entry.kind == .directory) ctx.isEmpty(folder, name, entry) else false,
            .leaf => |leaf| switch (leaf.value) {
                .file => |file| if (entry.kind == .file and entry.size == file.bytes.len and
                    (entry.mode & 0o111 != 0) == file.executable and entry.mode & 0o7000 == 0)
                    ctx.matchesFile(folder, name, entry, leaf.id)
                else
                    false,
                .symlink => |target| if (entry.kind == .sym_link and entry.size == target.len)
                    ctx.matchesSymlink(folder, name, entry, target)
                else
                    false,
            },
        };
    }

    fn matchesPending(ctx: Context, entry: Stat, expected: Node) Error!bool {
        return ctx.matches(ctx.options.staging, material, entry, expected) catch |err| switch (err) {
            error.Canceled => return err,
            else => return error.RecoveryRequired,
        };
    }

    fn matchesFile(ctx: Context, folder: Dir, name: []const u8, entry: Stat, expected: object.Id) Error!bool {
        const openers = ctx.options.openers;
        const file = try openers.leaf(openers.context, ctx.io, folder, name);
        defer file.close(ctx.io);
        const before = try statHandle(ctx.options, ctx.io, file.handle, null);
        if (!std.meta.eql(entry, before)) return error.ConcurrentCheckout;
        var hash = std.crypto.hash.blake2.Blake2b512.init(.{});
        var bytes: [8192]u8 = undefined;
        var offset: u64 = 0;
        while (offset < entry.size) {
            const len: usize = @intCast(@min(bytes.len, entry.size - offset));
            const read = try file.readPositional(ctx.io, &.{bytes[0..len]}, offset);
            if (read == 0) return error.ConcurrentCheckout;
            hash.update(bytes[0..read]);
            offset += read;
        }
        const after = try statHandle(ctx.options, ctx.io, file.handle, null);
        if (!std.meta.eql(entry, after)) return error.ConcurrentCheckout;
        try ctx.exactName(folder, name, entry);
        var actual: object.Id = undefined;
        hash.final(&actual);
        return std.mem.eql(u8, &expected, &actual);
    }

    fn matchesSymlink(ctx: Context, folder: Dir, name: []const u8, entry: Stat, target: []const u8) Error!bool {
        var buffer: [max_symlink_bytes + 1]u8 = undefined;
        const len = try folder.readLink(ctx.io, name, &buffer);
        try ctx.exactName(folder, name, entry);
        return std.mem.eql(u8, target, buffer[0..len]);
    }

    fn isEmpty(ctx: Context, folder: Dir, name: []const u8, entry: Stat) Error!bool {
        const openers = ctx.options.openers;
        const dir = try openers.iterable_directory(openers.context, ctx.io, folder, name);
        defer dir.close(ctx.io);
        const actual = try stat(ctx.options, ctx.io, dir, null);
        if (!std.meta.eql(entry, actual)) return error.ConcurrentCheckout;
        var iterator = dir.iterateAssumeFirstIteration();
        const child = try iterator.next(ctx.io);
        try ctx.exactName(folder, name, entry);
        return child == null;
    }

    fn writeCandidate(ctx: Context, after: Node) Error!void {
        const stage = ctx.options.staging;
        switch (after) {
            .directory => {
                try stage.createDir(ctx.io, candidate, Dir.Permissions.fromMode(0o755));
                const openers = ctx.options.openers;
                const dir = try openers.directory(openers.context, ctx.io, stage, candidate);
                defer dir.close(ctx.io);
                try ctx.sync(dir);
            },
            .leaf => |leaf| switch (leaf.value) {
                .symlink => |target| try stage.symLink(ctx.io, target, candidate, .{}),
                .file => |file| {
                    const fd = try stage.createFile(ctx.io, candidate, .{
                        .exclusive = true,
                        .truncate = false,
                        .permissions = File.Permissions.fromMode(0o600),
                    });
                    defer fd.close(ctx.io);
                    var offset: usize = 0;
                    while (offset < file.bytes.len) {
                        const written = try fd.writePositional(ctx.io, &.{file.bytes[offset..]}, offset);
                        if (written == 0) return error.WriteStalled;
                        offset += written;
                    }
                    try fd.setPermissions(ctx.io, File.Permissions.fromMode(if (file.executable) 0o755 else 0o644));
                    try fd.sync(ctx.io);
                },
            },
        }
    }

    fn removeCandidate(ctx: Context, entry: Stat, after: Node) Error!void {
        const kind: File.Kind = switch (after) {
            .directory => .directory,
            .leaf => |leaf| switch (leaf.value) {
                .file => .file,
                .symlink => .sym_link,
            },
        };
        if (entry.kind != kind) return error.RecoveryRequired;
        if (kind != .directory and entry.links != 1) return error.RecoveryRequired;
        try ctx.removeStage(candidate, entry);
    }

    fn removeStage(ctx: Context, name: []const u8, entry: Stat) Error!void {
        const stage = ctx.options.staging;
        try ctx.exactName(stage, name, entry);
        switch (entry.kind) {
            .directory => try stage.deleteDir(ctx.io, name),
            .file, .sym_link => {
                if (entry.links != 1) return error.UnsafePath;
                try stage.deleteFile(ctx.io, name);
            },
            else => return error.UnsafePath,
        }
        try ctx.sync(stage);
    }

    fn sync(ctx: Context, dir: Dir) Error!void {
        const port = ctx.options.directory_sync;
        return port.sync(port.context, ctx.io, dir);
    }

    fn move(ctx: Context, from: Dir, name: []const u8, to: Dir, target: []const u8, kind: RenameKind) RenameError!void {
        const port = ctx.options.rename;
        return port.rename(port.context, ctx.io, from, name, to, target, kind);
    }
};

fn toChange(operation: checkout.Operation) Change {
    return switch (operation) {
        .create => |leaf| .{ .after = .{ .leaf = leaf } },
        .replace => |leaves| .{ .before = .{ .leaf = leaves.before }, .after = .{ .leaf = leaves.after } },
        .delete => |leaf| .{ .before = .{ .leaf = leaf } },
        .create_directory => |id| .{ .after = .{ .directory = id } },
        .delete_directory => |id| .{ .before = .{ .directory = id } },
    };
}

fn validateNode(node: Node) Error!void {
    const leaf = switch (node) {
        .directory => return,
        .leaf => |value| value,
    };
    const bytes = switch (leaf.value) {
        .file => |file| file.bytes,
        .symlink => |target| blk: {
            if (target.len == 0 or target.len > max_symlink_bytes or !std.unicode.utf8ValidateSlice(target) or
                std.mem.findScalar(u8, target, 0) != null) return error.InvalidSymlinkTarget;
            break :blk target;
        },
    };
    if (bytes.len > object.max_object_bytes) return error.ObjectTooLarge;
    if (!std.mem.eql(u8, &leaf.id, &object.blobId(bytes))) return error.ObjectIdentityMismatch;
}

fn validatePath(path: []const u8) Error!void {
    if (path.len == 0 or path.len > max_path_bytes) return error.InvalidRepoPath;
    var count: usize = 0;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        count += 1;
        if (count > max_parents + 1 or part.len == 0 or part.len > 255 or std.mem.findScalar(u8, part, 0) != null or
            std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.InvalidRepoPath;
        if (std.ascii.eqlIgnoreCase(part, ".git") or std.ascii.eqlIgnoreCase(part, ".jj")) return error.ReservedPathComponent;
    }
}

fn stat(options: Options, io: Io, dir: Dir, name: ?[]const u8) posix.Error!Stat {
    return statHandle(options, io, dir.handle, name);
}

fn statHandle(options: Options, io: Io, fd: File.Handle, name: ?[]const u8) posix.Error!Stat {
    return options.metadata.stat(options.metadata.context, io, fd, name);
}

fn sameIdentity(a: Stat, b: Stat) bool {
    return a.device == b.device and a.mount == b.mount and a.inode == b.inode and a.kind == b.kind;
}

fn sameMoved(a: Stat, b: Stat) bool {
    return sameIdentity(a, b) and a.mode == b.mode and a.size == b.size and a.links == b.links and a.mtime_ns == b.mtime_ns;
}

fn sameOptionalMoved(a: ?Stat, b: ?Stat) bool {
    const lhs = a orelse return b == null;
    return sameMoved(lhs, b orelse return false);
}

fn nativeSync(_: ?*anyopaque, io: Io, directory_handle: Dir) Error!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedPlatform;
    const fd = try directory_handle.openDir(io, ".", .{ .access_sub_paths = false, .iterate = true, .follow_symlinks = false });
    defer fd.close(io);
    while (true) {
        try io.checkCancel();
        switch (std.posix.errno(std.posix.system.fsync(fd.handle))) {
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

fn nativeRename(_: ?*anyopaque, io: Io, from: Dir, name: []const u8, to: Dir, target: []const u8, kind: RenameKind) RenameError!void {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.AtomicRenameUnsupported;
    const source = std.posix.toPosixPath(name) catch return error.RenameFailed;
    const dest = std.posix.toPosixPath(target) catch return error.RenameFailed;
    while (true) {
        try io.checkCancel();
        const errno = switch (comptime builtin.os.tag) {
            .linux => std.os.linux.errno(std.os.linux.renameat2(from.handle, &source, to.handle, &dest, .{
                .NOREPLACE = kind == .no_replace,
                .EXCHANGE = kind == .exchange,
            })),
            .macos => std.posix.errno(std.c.renameatx_np(from.handle, &source, to.handle, &dest, .{
                .EXCL = kind == .no_replace,
                .SWAP = kind == .exchange,
            })),
            else => unreachable,
        };
        switch (errno) {
            .SUCCESS => return,
            .INTR => continue,
            .EXIST, .ISDIR, .NOTEMPTY => return error.EntryOccupied,
            .NOENT => return error.EntryMissing,
            .INVAL, .NOSYS, .OPNOTSUPP, .XDEV => return error.AtomicRenameUnsupported,
            else => return error.RenameFailed,
        }
    }
}

test {
    _ = @import("checkout_apply_conformance.zig");
}
