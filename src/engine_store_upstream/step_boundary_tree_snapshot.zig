//! Quiescent, unfiltered snapshots of an authorized sandbox directory.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const path_scope = @import("step_boundary_native_fs.zig");
const stat = @import("../jj_wasm/simple/workspace_capture/posix.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;

pub const Error = path_scope.Error || crypto.DigestError || error{
    InvalidScope,
    UnsafeTreeEntry,
    SnapshotChanged,
    SnapshotLimit,
};

pub const Phase = enum { before, after };
pub const Identity = path_scope.Identity;
pub const Scope = struct {
    /// A trusted host supplies the dispatch digest and its durable coordinate.
    dispatch_digest: [64]u8,
    generation: u53,
    attempt: u53,

    pub fn valid(scope: Scope) bool {
        _ = crypto.parseDigest(&scope.dispatch_digest) catch return false;
        return scope.attempt != 0;
    }
};

/// Supplied by a trusted sandbox controller that holds a stable private
/// workspace view for this phase. The caller keeps all writers quiescent
/// during capture. This port does not attest to how the body ran.
pub const Lease = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Dir, Scope, Phase) (Io.Cancelable || error{UnsupportedBoundary})!void,
};

pub const Limits = struct {
    entries: usize = 4096,
    depth: usize = 48,
    file_bytes: usize = 8 * 1024 * 1024,
    total_file_bytes: usize = 64 * 1024 * 1024,
    total_path_bytes: usize = 2 * 1024 * 1024,

    pub fn validate(limits: Limits) Error!void {
        if (limits.entries > 4096 or limits.depth > 64 or limits.file_bytes > 16 * 1024 * 1024 or
            limits.total_file_bytes > 128 * 1024 * 1024 or limits.total_path_bytes > 4 * 1024 * 1024)
            return error.SnapshotLimit;
    }
};

pub const File = struct {
    digest: [32]u8,
    size: usize,
    mode: u9,
};

pub const Entry = struct {
    path: []const u8,
    node: union(enum) { file: File, directory: u9 },
};

pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    root: Identity,
    scope: Scope,
    phase: Phase,
    entries: []const Entry,

    pub fn deinit(snapshot: *Snapshot) void {
        snapshot.arena.deinit();
        snapshot.* = undefined;
    }
};

pub const View = struct {
    workspace: path_scope.Workspace,
    lease: Lease,
    digest: crypto.Digest,
    limits: Limits = .{},

    /// Filesystem shape and content evidence only. No entries are ignored,
    /// and inaccessible or unrepresentable entries refuse the entire view.
    pub fn capture(view: View, allocator: Allocator, io: Io, scope: Scope, phase: Phase) Error!Snapshot {
        if (!scope.valid()) return error.InvalidScope;
        try view.limits.validate();
        const workspace = view.workspace;
        try view.lease.check(view.lease.context, io, workspace.root, scope, phase);
        const root = try workspace.identity(io);
        const info = try statAt(workspace, io, workspace.root, null);
        if (info.kind != .directory or info.mode & 0o077 != 0 or !sameRoot(root, info)) return error.UnsafeTreeEntry;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var walk: Walk = .{
            .view = view,
            .io = io,
            .root = root,
            .allocator = allocator,
            .owner = arena.allocator(),
            .file_remaining = view.limits.total_file_bytes,
            .path_remaining = view.limits.total_path_bytes,
        };
        defer walk.path.deinit(allocator);
        defer walk.spellings.deinit(allocator);
        try walk.scan(workspace.root, info, 0);
        try view.lease.check(view.lease.context, io, workspace.root, scope, phase);
        std.mem.sortUnstable(Entry, walk.entries.items, {}, entryLess);
        return .{ .arena = arena, .root = root, .scope = scope, .phase = phase, .entries = walk.entries.items };
    }
};

const Walk = struct {
    view: View,
    io: Io,
    root: path_scope.Identity,
    allocator: Allocator,
    owner: Allocator,
    path: std.ArrayList(u8) = .empty,
    entries: std.ArrayList(Entry) = .empty,
    spellings: std.StringHashMapUnmanaged(void) = .empty,
    file_remaining: usize,
    path_remaining: usize,

    fn scan(walk: *Walk, directory: Dir, before: stat.Stat, depth: usize) Error!void {
        if (depth > walk.view.limits.depth) return error.SnapshotLimit;
        const workspace = walk.view.workspace;
        const io = walk.io;
        const opened = directory.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false }) catch |err| return map(err);
        defer opened.close(io);
        if (!std.meta.eql(before, try statAt(workspace, io, opened, null))) return error.SnapshotChanged;
        var iterator = opened.iterateAssumeFirstIteration();
        while (iterator.next(io) catch |err| return map(err)) |item| {
            try io.checkCancel();
            if (std.mem.eql(u8, item.name, ".") or std.mem.eql(u8, item.name, "..")) continue;
            if (walk.entries.items.len == walk.view.limits.entries) return error.SnapshotLimit;
            const suffix_len = item.name.len + @as(usize, @intFromBool(walk.path.items.len != 0));
            if (suffix_len > walk.path_remaining or walk.path.items.len +| suffix_len > 4096) return error.SnapshotLimit;
            const prefix = walk.path.items.len;
            defer walk.path.shrinkRetainingCapacity(prefix);
            if (prefix != 0) try walk.path.append(walk.allocator, '/');
            try walk.path.appendSlice(walk.allocator, item.name);
            if (!validName(walk.path.items)) return error.UnsafeTreeEntry;
            if (walk.path.items.len > walk.path_remaining) return error.SnapshotLimit;
            walk.path_remaining -= walk.path.items.len;
            const full = try walk.owner.dupe(u8, walk.path.items);
            const folded = try walk.owner.alloc(u8, full.len);
            _ = std.ascii.lowerString(folded, full);
            const existing = try walk.spellings.getOrPut(walk.allocator, folded);
            if (existing.found_existing) return error.UnsafeTreeEntry;
            const named = try statAt(workspace, io, directory, item.name);
            if (!sameMount(walk.root, named) or named.mode & 0o7000 != 0) return error.UnsafeTreeEntry;
            if (item.inode != 0 and item.inode != named.inode) return error.SnapshotChanged;
            switch (named.kind) {
                .file => {
                    if (named.links != 1) return error.UnsafeTreeEntry;
                    const bytes = (try workspace.read(walk.allocator, io, walk.root, full, @min(walk.file_remaining, walk.view.limits.file_bytes))) orelse return error.SnapshotChanged;
                    defer walk.allocator.free(bytes);
                    walk.file_remaining -= bytes.len;
                    try walk.entries.append(walk.owner, .{ .path = full, .node = .{ .file = .{
                        .digest = try walk.view.digest.hash(bytes),
                        .size = bytes.len,
                        .mode = @truncate(named.mode),
                    } } });
                },
                .directory => {
                    try walk.entries.append(walk.owner, .{ .path = full, .node = .{ .directory = @truncate(named.mode) } });
                    const child = directory.openDir(io, item.name, .{ .follow_symlinks = false }) catch |err| return map(err);
                    defer child.close(io);
                    try walk.scan(child, named, depth + 1);
                },
                else => return error.UnsafeTreeEntry,
            }
            if (!std.meta.eql(named, try statAt(workspace, io, directory, item.name))) return error.SnapshotChanged;
        }
        if (!std.meta.eql(before, try statAt(workspace, io, directory, null))) return error.SnapshotChanged;
    }
};

pub fn validName(path: []const u8) bool {
    if (!path_scope.validPath(path)) return false;
    for (path) |byte| if (byte > 127) return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (std.ascii.eqlIgnoreCase(part, ".smithers-workspace-lock")) return false;
    }
    return true;
}

fn statAt(workspace: path_scope.Workspace, io: Io, folder: Dir, name: ?[]const u8) Error!stat.Stat {
    return workspace.probe.stat(workspace.probe.context, io, folder.handle, name) catch |err| return map(err);
}

fn sameMount(root: path_scope.Identity, value: stat.Stat) bool {
    return root.device == value.device and root.mount == value.mount;
}

fn sameRoot(root: path_scope.Identity, value: stat.Stat) bool {
    return sameMount(root, value) and root.inode == value.inode;
}

fn entryLess(_: void, a: Entry, b: Entry) bool {
    return canonical.utf16LessThan(a.path, b.path);
}

fn map(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.Missing, error.FileNotFound, error.NotDir => error.SnapshotChanged,
        error.UnsafePath, error.SymLinkLoop, error.PermissionDenied => error.UnsafeTreeEntry,
        else => error.UnsupportedBoundary,
    };
}
