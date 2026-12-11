// SPDX-License-Identifier: Apache-2.0
//! Read-only POSIX capture of a resolved workspace, based on Jujutsu's
//! LocalWorkingCopy scanner at 1d7ce38. The caller pins the workspace root.
const std = @import("std");
const directory = @import("directory.zig");
const ignore = @import("ignore.zig");
const object = @import("object.zig");
const repo_path = @import("repo_path.zig");
const snapshot_tree = @import("snapshot_tree.zig");
const posix = @import("workspace_capture/posix.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;

pub const Leaf = snapshot_tree.Leaf;
pub const Stat = posix.Stat;
pub const StatReader = posix.Reader;
pub const StatError = posix.Error;
pub const Error = directory.Error || ignore.Error || posix.Error || error{
    InvalidTrackedPath,
    InvalidUtf8SymlinkTarget,
    MtimeOutOfRange,
    NonRegularFile,
    SnapshotLimit,
    WorkspaceChanged,
};

pub const max_depth = 96;
pub const max_paths = 100_000;
pub const Options = struct {
    /// Canonical repository paths already tracked in the current tree.
    tracked_paths: []const []const u8 = &.{},
    tracked_only: bool = false,
    /// Optional ignore layers supplied by the caller before local files.
    base_ignore: ?*const ignore.GitIgnoreFile = null,
    openers: directory.Openers = .{},
    metadata: StatReader = .{},
    max_depth: usize = 64,
    max_paths: usize = 100_000,
    max_scanned: usize = 200_000,
    max_bytes: usize = 64 * 1024 * 1024,
    max_file_bytes: usize = object.max_object_bytes,
    max_symlink_bytes: usize = 4096,
};

pub const Capture = struct {
    arena: std.heap.ArenaAllocator,
    leaves: []const Leaf,

    pub fn deinit(result: *Capture) void {
        result.arena.deinit();
        result.* = undefined;
    }
};

/// `pinned_root` is borrowed. File data and paths in the result are owned.
/// The capture revalidates observations and reports concurrent changes it
/// detects. Callers requiring point-in-time isolation must pin a stable view.
pub fn capture(allocator: Allocator, io: Io, pinned_root: Dir, options: Options) Error!Capture {
    try io.checkCancel();
    if (options.tracked_paths.len > max_paths) return error.SnapshotLimit;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const tracked = try allocator.dupe([]const u8, options.tracked_paths);
    defer allocator.free(tracked);
    const depth = @min(options.max_depth, max_depth);
    for (tracked) |key| try validateTracked(key);
    std.mem.sortUnstable([]const u8, tracked, {}, pathLess);
    if (tracked.len > 1) {
        for (tracked[0 .. tracked.len - 1], tracked[1..]) |left, right| {
            if (std.mem.eql(u8, left, right) or isDescendant(right, left)) return error.InvalidTrackedPath;
        }
    }

    const root = try options.metadata.stat(options.metadata.context, io, pinned_root.handle, null);
    if (root.kind != .directory) return error.UnsafePath;
    var scan: Scanner = .{
        .allocator = allocator,
        .owner = arena.allocator(),
        .scratch = scratch.allocator(),
        .io = io,
        .options = options,
        .root = root,
        .tracked = tracked,
        .remaining_depth = depth,
        .remaining_entries = options.max_scanned,
        .remaining_bytes = options.max_bytes,
    };
    defer scan.path.deinit(allocator);
    const base = options.base_ignore orelse &ignore.GitIgnoreFile.empty;
    const observation = try scan.scanDirectory(pinned_root, root, base, options.tracked_only, 0);
    try scan.verifyDirectory(pinned_root, observation);
    std.mem.sortUnstable(Leaf, scan.leaves.items, {}, leafLess);
    if (scan.leaves.items.len > 1) {
        for (scan.leaves.items[0 .. scan.leaves.items.len - 1], scan.leaves.items[1..]) |left, right| {
            if (std.mem.eql(u8, left.path, right.path)) return error.WorkspaceChanged;
        }
    }
    try io.checkCancel();
    return .{ .arena = arena, .leaves = scan.leaves.items };
}

const Observation = struct {
    name: []const u8,
    stat: Stat,
    children: ?*const DirectoryObservation = null,
};

const DirectoryObservation = struct {
    stat: Stat,
    ignore_stat: ?Stat,
    entries: []const Observation,
};

const Tracked = struct { exact: bool, descendants: bool };

const Scanner = struct {
    allocator: Allocator,
    owner: Allocator,
    scratch: Allocator,
    io: Io,
    options: Options,
    root: Stat,
    tracked: []const []const u8,
    path: std.ArrayList(u8) = .empty,
    leaves: std.ArrayList(Leaf) = .empty,
    remaining_depth: usize,
    remaining_entries: usize,
    remaining_bytes: usize,

    fn scanDirectory(scanner: *Scanner, folder: Dir, before: Stat, base: *const ignore.GitIgnoreFile, tracked_only: bool, depth: usize) Error!*const DirectoryObservation {
        try scanner.verifyHandle(folder.handle, before);
        var own_ignore = ignore.GitIgnoreFile.empty;
        defer own_ignore.deinit();
        var matcher = base;
        var ignore_stat: ?Stat = null;
        if (!tracked_only) {
            if (try scanner.statMaybe(folder, ".gitignore")) |state| {
                if (state.kind == .file) {
                    const bytes = try scanner.readRegular(scanner.allocator, folder, ".gitignore", state, ignore.max_source_bytes);
                    defer scanner.allocator.free(bytes);
                    own_ignore = try ignore.GitIgnoreFile.chainRepoPath(scanner.allocator, base, scanner.path.items, bytes);
                    matcher = &own_ignore;
                    ignore_stat = state;
                }
            }
        }

        const openers = scanner.options.openers;
        const cursor = openers.iterable_directory(openers.context, scanner.io, folder, ".") catch |err| return openError(err);
        defer cursor.close(scanner.io);
        try scanner.verifyHandle(cursor.handle, before);
        var entries: std.ArrayList(Observation) = .empty;
        var iterator = cursor.iterateAssumeFirstIteration();
        while (iterator.next(scanner.io) catch |err| return readError(err)) |entry| {
            try scanner.io.checkCancel();
            if (isDot(entry.name)) continue;
            if (scanner.remaining_entries == 0) return error.SnapshotLimit;
            scanner.remaining_entries -= 1;
            try validateName(entry.name);
            if (isReserved(entry.name)) continue;

            const start = scanner.path.items.len;
            try scanner.appendName(entry.name);
            defer scanner.path.shrinkRetainingCapacity(start);
            const known = scanner.findTracked(scanner.path.items);
            const named = try scanner.statPresent(folder, entry.name);
            if (entry.inode != 0 and entry.inode != named.inode) return error.WorkspaceChanged;

            var subtree: ?*const DirectoryObservation = null;
            switch (named.kind) {
                .directory => {
                    const ignored = tracked_only or
                        try matcher.matchRepoPath(scanner.path.items, .directory) == .excluded;
                    if (ignored and !known.descendants) continue;
                    if (depth >= scanner.remaining_depth) return error.SnapshotLimit;
                    const child = try scanner.openDirectory(folder, entry.name, named);
                    defer child.close(scanner.io);
                    if (!try scanner.isNestedRepo(child)) {
                        subtree = try scanner.scanDirectory(child, named, matcher, ignored, depth + 1);
                    }
                    try scanner.verifyHandle(child.handle, named);
                    try scanner.verifyNamed(folder, entry.name, named);
                },
                else => {
                    if (!known.exact and (tracked_only or try matcher.matchRepoPath(scanner.path.items, .file) == .excluded)) continue;
                    try scanner.captureLeaf(folder, entry.name, named);
                },
            }
            try scanner.spend(entry.name.len);
            try entries.append(scanner.scratch, .{
                .name = try scanner.scratch.dupe(u8, entry.name),
                .stat = named,
                .children = subtree,
            });
        }
        try scanner.verifyHandle(folder.handle, before);
        const result = try scanner.scratch.create(DirectoryObservation);
        result.* = .{ .stat = before, .ignore_stat = ignore_stat, .entries = entries.items };
        return result;
    }

    fn verifyDirectory(scanner: *Scanner, folder: Dir, observed: *const DirectoryObservation) Error!void {
        try scanner.verifyHandle(folder.handle, observed.stat);
        if (observed.ignore_stat) |seen| try scanner.verifyNamed(folder, ".gitignore", seen);
        for (observed.entries) |entry| {
            try scanner.verifyNamed(folder, entry.name, entry.stat);
            if (entry.children) |children| {
                const child = try scanner.openDirectory(folder, entry.name, entry.stat);
                defer child.close(scanner.io);
                try scanner.verifyDirectory(child, children);
                try scanner.verifyNamed(folder, entry.name, entry.stat);
            }
        }
        try scanner.verifyHandle(folder.handle, observed.stat);
    }

    fn captureLeaf(scanner: *Scanner, folder: Dir, name: []const u8, state: Stat) Error!void {
        if (scanner.leaves.items.len >= @min(scanner.options.max_paths, max_paths)) return error.SnapshotLimit;
        if (state.kind != .file and state.kind != .sym_link) return error.NonRegularFile;
        const millis = std.math.cast(i64, @divTrunc(state.mtime_ns, std.time.ns_per_ms)) orelse return error.MtimeOutOfRange;
        try scanner.spend(scanner.path.items.len);
        const path = try scanner.owner.dupe(u8, scanner.path.items);
        const leaf: Leaf = switch (state.kind) {
            .file => .{
                .path = path,
                .data = try scanner.readRegular(scanner.owner, folder, name, state, @min(scanner.options.max_file_bytes, object.max_object_bytes)),
                .mtime_ms = millis,
                .kind = .{ .file = .{ .executable = state.mode & 0o111 != 0, .stat_size = state.size } },
            },
            .sym_link => .{
                .path = path,
                .data = try scanner.readSymlink(folder, name, state),
                .mtime_ms = millis,
                .kind = .{ .symlink = .{ .stat_size = state.size } },
            },
            else => return error.NonRegularFile,
        };
        try scanner.leaves.append(scanner.owner, leaf);
    }

    fn readRegular(scanner: *Scanner, allocator: Allocator, folder: Dir, name: []const u8, named: Stat, limit: usize) Error![]u8 {
        try scanner.admit(named, true);
        if (named.size > limit) return error.SnapshotLimit;
        const openers = scanner.options.openers;
        const file = openers.leaf(openers.context, scanner.io, folder, name) catch |err| return openError(err);
        defer file.close(scanner.io);
        try scanner.verifyHandle(file.handle, named);
        try scanner.verifyNamed(folder, name, named);
        try scanner.spend(@intCast(named.size));
        const bytes = try allocator.alloc(u8, @intCast(named.size));
        errdefer allocator.free(bytes);
        const count = file.readPositionalAll(scanner.io, bytes, 0) catch |err| return readError(err);
        if (count != bytes.len) return error.WorkspaceChanged;
        var extra: [1]u8 = undefined;
        const tail = file.readPositionalAll(scanner.io, &extra, named.size) catch |err| return readError(err);
        if (tail != 0) return error.WorkspaceChanged;
        try scanner.verifyHandle(file.handle, named);
        try scanner.verifyNamed(folder, name, named);
        return bytes;
    }

    fn readSymlink(scanner: *Scanner, folder: Dir, name: []const u8, named: Stat) Error![]u8 {
        try scanner.admit(named, true);
        const limit = @min(scanner.options.max_symlink_bytes, ignore.max_path_bytes);
        const bytes = try scanner.allocator.alloc(u8, limit + 1);
        defer scanner.allocator.free(bytes);
        const count = folder.readLink(scanner.io, name, bytes) catch |err| return readError(err);
        if (count > limit) return error.SnapshotLimit;
        const target = bytes[0..count];
        if (!std.unicode.utf8ValidateSlice(target) or std.mem.findScalar(u8, target, 0) != null) return error.InvalidUtf8SymlinkTarget;
        try scanner.verifyNamed(folder, name, named);
        try scanner.spend(count);
        return scanner.owner.dupe(u8, target);
    }

    fn openDirectory(scanner: *Scanner, folder: Dir, name: []const u8, state: Stat) Error!Dir {
        try scanner.admit(state, false);
        const openers = scanner.options.openers;
        const child = openers.directory(openers.context, scanner.io, folder, name) catch |err| return openError(err);
        errdefer child.close(scanner.io);
        try scanner.verifyHandle(child.handle, state);
        try scanner.verifyNamed(folder, name, state);
        return child;
    }

    fn admit(scanner: *const Scanner, stat: Stat, single_link: bool) Error!void {
        if (stat.device != scanner.root.device or stat.mount != scanner.root.mount) return error.UnsafePath;
        if (single_link and stat.links != 1) return error.UnsafePath;
    }

    fn isNestedRepo(scanner: *Scanner, folder: Dir) Error!bool {
        for ([_][]const u8{ ".git", ".jj" }) |name| {
            if (try scanner.statMaybe(folder, name) != null) return true;
        }
        return false;
    }

    fn statMaybe(scanner: *Scanner, folder: Dir, name: []const u8) Error!?Stat {
        const port = scanner.options.metadata;
        return port.stat(port.context, scanner.io, folder.handle, name) catch |err| switch (err) {
            error.Missing => null,
            else => |other| return other,
        };
    }

    fn statPresent(scanner: *Scanner, folder: Dir, name: []const u8) Error!Stat {
        return try scanner.statMaybe(folder, name) orelse error.WorkspaceChanged;
    }

    fn verifyHandle(scanner: *Scanner, fd: File.Handle, expected: Stat) Error!void {
        const port = scanner.options.metadata;
        const current = try port.stat(port.context, scanner.io, fd, null);
        if (!std.meta.eql(expected, current)) return error.WorkspaceChanged;
    }

    fn verifyNamed(scanner: *Scanner, folder: Dir, name: []const u8, expected: Stat) Error!void {
        const current = try scanner.statPresent(folder, name);
        if (!std.meta.eql(expected, current)) return error.WorkspaceChanged;
    }

    fn findTracked(scanner: *const Scanner, path: []const u8) Tracked {
        var start: usize = 0;
        var end = scanner.tracked.len;
        while (start < end) {
            const mid = start + (end - start) / 2;
            if (pathLess({}, scanner.tracked[mid], path)) start = mid + 1 else end = mid;
        }
        const exact = start < scanner.tracked.len and std.mem.eql(u8, scanner.tracked[start], path);
        const next = start + @intFromBool(exact);
        return .{ .exact = exact, .descendants = next < scanner.tracked.len and isDescendant(scanner.tracked[next], path) };
    }

    fn appendName(scanner: *Scanner, name: []const u8) Error!void {
        if (scanner.path.items.len != 0) try scanner.path.append(scanner.allocator, '/');
        const hex = "0123456789ABCDEF";
        var start: usize = 0;
        while (start < name.len) {
            const byte = name[start];
            const width = std.unicode.utf8ByteSequenceLength(byte) catch 0;
            if (width != 0 and width <= name.len - start and std.unicode.utf8ValidateSlice(name[start..][0..width])) {
                try scanner.path.appendSlice(scanner.allocator, name[start..][0..width]);
                start += width;
            } else {
                try scanner.path.appendSlice(scanner.allocator, &.{ 0, hex[byte >> 4], hex[byte & 15] });
                start += 1;
            }
        }
        if (scanner.path.items.len > 3 * ignore.max_path_bytes) return error.SnapshotLimit;
    }

    fn spend(scanner: *Scanner, amount: usize) Error!void {
        if (amount > scanner.remaining_bytes) return error.SnapshotLimit;
        scanner.remaining_bytes -= amount;
    }
};

fn pathLess(_: void, left: []const u8, right: []const u8) bool {
    return repo_path.order(left, right) == .lt;
}

fn leafLess(_: void, left: Leaf, right: Leaf) bool {
    return pathLess({}, left.path, right.path);
}

fn isDescendant(path: []const u8, prefix: []const u8) bool {
    return path.len > prefix.len and path[prefix.len] == '/' and std.mem.startsWith(u8, path, prefix);
}

fn isDot(name: []const u8) bool {
    return std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..");
}

fn isReserved(name: []const u8) bool {
    return std.mem.eql(u8, name, ".jj") or std.mem.eql(u8, name, ".git");
}

fn validateName(name: []const u8) Error!void {
    if (name.len == 0 or std.mem.findAny(u8, name, "/\x00") != null) return error.UnsafePath;
}

fn validateTracked(path: []const u8) Error!void {
    if (path.len > ignore.max_path_bytes * 3) return error.InvalidTrackedPath;
    var pieces = std.mem.splitScalar(u8, path, '/');
    var count: usize = 0;
    while (pieces.next()) |part| {
        count += 1;
        if (count > max_depth + 1 or !repo_path.isCanonicalComponent(part) or isDot(part) or isReserved(part)) return error.InvalidTrackedPath;
    }
}

fn openError(err: directory.Error) Error {
    return switch (err) {
        error.ObjectNotFound, error.ObjectChanged => error.WorkspaceChanged,
        else => err,
    };
}

fn readError(err: anyerror) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.FileNotFound, error.NotLink, error.IsDir, error.Unseekable => error.WorkspaceChanged,
        error.AccessDenied, error.PermissionDenied, error.SymLinkLoop => error.UnsafePath,
        else => error.ReadFailed,
    };
}

test {
    _ = @import("workspace_capture/conformance.zig");
}
