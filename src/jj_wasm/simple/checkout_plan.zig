// SPDX-License-Identifier: Apache-2.0
//! Pure resolved checkout planning for Jujutsu SimpleBackend at 1d7ce38.
//! Ordering follows core/src/merged_tree.rs::diff_stream_for_file_system and
//! lib/src/local_working_copy.rs. A later executor must verify the pinned
//! working tree and refuse untracked entries, linked parents and aliases.
const std = @import("std");
const object = @import("object.zig");
const repo_path = @import("repo_path.zig");
const storage = @import("store.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Id = object.Id;

pub const Error = storage.Error || error{
    InvalidRepoPath,
    ReservedPathComponent,
    InvalidSymlinkTarget,
};

pub const File = struct {
    bytes: []const u8,
    executable: bool,
    copy_id: []const u8,
};

pub const Leaf = struct {
    id: Id,
    value: union(enum) {
        file: File,
        /// The UTF-8 target is literal link content. It must never be used
        /// for traversal when validating or applying an action.
        symlink: []const u8,
    },
};

pub const Operation = union(enum) {
    create: Leaf,
    replace: struct { before: Leaf, after: Leaf },
    delete: Leaf,
    create_directory: Id,
    /// Remove only the empty named directory, after its tracked descendants.
    delete_directory: Id,
};

pub const Action = struct {
    /// Canonical internal bytes, including Jujutsu's escaped non-UTF-8 names.
    path: []const u8,
    /// Raw POSIX names, valid only for component-wise scoped operations.
    posix_path: []const u8,
    operation: Operation,
};

pub const Stats = struct {
    added_files: usize = 0,
    updated_files: usize = 0,
    removed_files: usize = 0,
};

pub const Plan = struct {
    arena: std.heap.ArenaAllocator,
    before: Id,
    after: Id,
    actions: []const Action,
    stats: Stats,

    pub fn deinit(planned: *Plan) void {
        planned.arena.deinit();
        planned.* = undefined;
    }
};

const max_depth = 96;
const max_entries = 100_000;
const max_path_bytes = 65_536;
const max_name_bytes = 255;
const max_symlink_bytes = 4095;

/// Plan only resolved root trees. The store is read only, and all action
/// paths and leaf material are owned by the result. Budgets cap cumulative
/// tree/blob reads, copied path bytes, and visited entries, including entries
/// that produce no actions. Unchanged subtree IDs prune traversal.
pub fn plan(allocator: Allocator, io: Io, store: storage.Store, before: []const Id, after: []const Id) Error!Plan {
    try io.checkCancel();
    if (before.len != 1 or after.len != 1) return error.UnresolvedTree;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    var walk: Walker = .{
        .store = store,
        .io = io,
        .scratch = allocator,
        .owner = arena.allocator(),
        .remaining_bytes = store.limits.bytes,
        .remaining_entries = @min(max_entries, store.limits.entries),
    };
    defer walk.path.deinit(allocator);
    defer walk.posix_path.deinit(allocator);
    if (equal(before[0], after[0])) {
        var tree = try walk.tree(before[0]);
        tree.deinit();
    } else {
        try walk.compare(before[0], after[0], 0);
    }
    return .{
        .arena = arena,
        .before = before[0],
        .after = after[0],
        .actions = walk.actions.items,
        .stats = walk.stats,
    };
}

const Walker = struct {
    store: storage.Store,
    io: Io,
    scratch: Allocator,
    owner: Allocator,
    remaining_bytes: usize,
    remaining_entries: usize,
    path: std.ArrayList(u8) = .empty,
    posix_path: std.ArrayList(u8) = .empty,
    actions: std.ArrayList(Action) = .empty,
    stats: Stats = .{},

    fn compare(walk: *Walker, before: Id, after: Id, depth: usize) Error!void {
        try walk.io.checkCancel();
        if (equal(before, after)) return;
        if (depth > max_depth or walk.remaining_entries == 0) return error.TraversalLimit;
        var lhs = try walk.tree(before);
        defer lhs.deinit();
        var rhs = try walk.tree(after);
        defer rhs.deinit();
        const left = lhs.value.entries;
        const right = rhs.value.entries;
        var i: usize = 0;
        var j: usize = 0;
        while (i < left.len or j < right.len) {
            if (walk.remaining_entries == 0) return error.TraversalLimit;
            walk.remaining_entries -= 1;
            if (walk.remaining_entries % 256 == 0) try walk.io.checkCancel();
            const order: std.math.Order = if (i == left.len) .gt else if (j == right.len) .lt else std.mem.order(u8, left[i].name, right[j].name);
            switch (order) {
                .lt => {
                    try walk.entry(left[i].name, left[i].value, null, depth);
                    i += 1;
                },
                .gt => {
                    try walk.entry(right[j].name, null, right[j].value, depth);
                    j += 1;
                },
                .eq => {
                    try walk.entry(left[i].name, left[i].value, right[j].value, depth);
                    i += 1;
                    j += 1;
                },
            }
        }
    }

    fn entry(walk: *Walker, name: []const u8, lhs: ?object.TreeValue, rhs: ?object.TreeValue, depth: usize) Error!void {
        const before = visibleValue(lhs);
        const after = visibleValue(rhs);
        if (sameValue(before, after)) return;
        const old_path = walk.path.items.len;
        const old_posix = walk.posix_path.items.len;
        defer walk.path.items.len = old_path;
        defer walk.posix_path.items.len = old_posix;
        try walk.pushPath(name);

        const old_dir = treeId(before);
        const new_dir = treeId(after);
        if (old_dir) |id| {
            if (new_dir) |other| return walk.compare(id, other, depth + 1);
            const start = walk.actions.items.len;
            try walk.compare(id, object.empty_tree, depth + 1);
            if (walk.actions.items.len != start) try walk.emit(.{ .delete_directory = id });
            if (after) |value| try walk.create(value);
            return;
        }
        if (new_dir) |id| {
            if (before) |value| try walk.remove(value);
            // The filesystem stream omits directory-only differences. Keep
            // a directory action only when the tree will materialize leaves.
            const index = walk.actions.items.len;
            const operation: Operation = .{ .create_directory = id };
            try walk.actions.append(walk.owner, .{ .path = &.{}, .posix_path = &.{}, .operation = operation });
            try walk.compare(object.empty_tree, id, depth + 1);
            if (walk.actions.items.len == index + 1) {
                walk.actions.items.len = index;
                return;
            }
            walk.actions.items[index] = try walk.makeAction(operation);
            return;
        }
        if (before) |old_leaf| {
            if (after) |new_leaf| {
                const old = try walk.leaf(old_leaf);
                const new = try walk.leaf(new_leaf);
                try walk.emit(.{ .replace = .{ .before = old, .after = new } });
                walk.stats.updated_files += 1;
                return;
            }
            return walk.remove(old_leaf);
        }
        if (after) |new_leaf| return walk.create(new_leaf);
    }

    fn create(walk: *Walker, value: object.TreeValue) Error!void {
        try walk.emit(.{ .create = try walk.leaf(value) });
        walk.stats.added_files += 1;
    }

    fn remove(walk: *Walker, value: object.TreeValue) Error!void {
        try walk.emit(.{ .delete = try walk.leaf(value) });
        walk.stats.removed_files += 1;
    }

    fn emit(walk: *Walker, operation: Operation) Error!void {
        try walk.actions.append(walk.owner, try walk.makeAction(operation));
    }

    fn makeAction(walk: *Walker, operation: Operation) Error!Action {
        try walk.spend(walk.path.items.len);
        const path = try walk.owner.dupe(u8, walk.path.items);
        const posix_path = if (std.mem.eql(u8, walk.path.items, walk.posix_path.items)) path else owned: {
            try walk.spend(walk.posix_path.items.len);
            break :owned try walk.owner.dupe(u8, walk.posix_path.items);
        };
        return .{ .path = path, .posix_path = posix_path, .operation = operation };
    }

    fn pushPath(walk: *Walker, name: []const u8) Error!void {
        const separator: usize = @intFromBool(walk.path.items.len != 0);
        const limit = @min(max_path_bytes, walk.store.limits.path_bytes);
        if (walk.path.items.len + separator + name.len > limit) return error.TraversalLimit;
        var buffer: [max_name_bytes]u8 = undefined;
        const decoded = try decodeName(name, &buffer);
        if (separator != 0) {
            try walk.path.append(walk.scratch, '/');
            try walk.posix_path.append(walk.scratch, '/');
        }
        try walk.path.appendSlice(walk.scratch, name);
        try walk.posix_path.appendSlice(walk.scratch, decoded);
    }

    fn tree(walk: *Walker, id: Id) Error!object.OwnedTree {
        if (equal(id, object.empty_tree))
            return .{ .arena = .init(walk.scratch), .value = .{ .entries = &.{} } };
        const bytes = try walk.read(walk.scratch, .tree, id);
        defer walk.scratch.free(bytes);
        return object.readTree(walk.scratch, id, bytes);
    }

    fn leaf(walk: *Walker, value: object.TreeValue) Error!Leaf {
        const id, const kind: object.Kind = switch (value) {
            .file => |file| .{ file.id, .file },
            .symlink => |id| .{ id, .symlink },
            .tree => return error.InvalidObject,
        };
        const bytes = try walk.read(walk.owner, kind, id);
        if (!equal(id, object.blobId(bytes))) return error.ObjectIdentityMismatch;
        switch (value) {
            .file => |file| {
                try walk.spend(file.copy_id.len);
                return .{ .id = id, .value = .{ .file = .{
                    .bytes = bytes,
                    .executable = file.executable,
                    .copy_id = try walk.owner.dupe(u8, file.copy_id),
                } } };
            },
            .symlink => {
                if (bytes.len == 0 or bytes.len > max_symlink_bytes or !std.unicode.utf8ValidateSlice(bytes) or
                    std.mem.findScalar(u8, bytes, 0) != null) return error.InvalidSymlinkTarget;
                return .{ .id = id, .value = .{ .symlink = bytes } };
            },
            .tree => return error.InvalidObject,
        }
    }

    fn read(walk: *Walker, allocator: Allocator, kind: object.Kind, id: Id) Error![]u8 {
        try walk.io.checkCancel();
        const bytes = try walk.store.source.read(walk.store.source.context, allocator, walk.io, kind, id);
        errdefer allocator.free(bytes);
        if (bytes.len > object.max_object_bytes) return error.ObjectTooLarge;
        try walk.spend(bytes.len);
        return bytes;
    }

    fn spend(walk: *Walker, n: usize) Error!void {
        if (n > walk.remaining_bytes) return error.TraversalLimit;
        walk.remaining_bytes -= n;
    }
};

fn decodeName(name: []const u8, buffer: *[max_name_bytes]u8) Error![]const u8 {
    if (!repo_path.isCanonicalComponent(name)) return error.InvalidRepoPath;
    var offset: usize = 0;
    var len: usize = 0;
    while (offset < name.len) {
        if (len == buffer.len) return error.InvalidRepoPath;
        if (name[offset] == 0) {
            _ = std.fmt.hexToBytes(buffer[len..][0..1], name[offset + 1 ..][0..2]) catch return error.InvalidRepoPath;
            offset += 3;
        } else {
            buffer[len] = name[offset];
            offset += 1;
        }
        len += 1;
    }
    const result = buffer[0..len];
    if (std.mem.eql(u8, result, ".") or std.mem.eql(u8, result, "..")) return error.InvalidRepoPath;
    if (std.ascii.eqlIgnoreCase(result, ".git") or std.ascii.eqlIgnoreCase(result, ".jj")) return error.ReservedPathComponent;
    return result;
}

fn treeId(value: ?object.TreeValue) ?Id {
    const entry = value orelse return null;
    return switch (entry) {
        .tree => |id| id,
        else => null,
    };
}

fn visibleValue(value: ?object.TreeValue) ?object.TreeValue {
    const entry = value orelse return null;
    if (entry == .tree and equal(entry.tree, object.empty_tree)) return null;
    return entry;
}

fn sameValue(before: ?object.TreeValue, after: ?object.TreeValue) bool {
    const lhs = before orelse return after == null;
    const rhs = after orelse return false;
    if (std.meta.activeTag(lhs) != std.meta.activeTag(rhs)) return false;
    return switch (lhs) {
        .file => |file| equal(file.id, rhs.file.id) and file.executable == rhs.file.executable and
            std.mem.eql(u8, file.copy_id, rhs.file.copy_id),
        .symlink => |id| equal(id, rhs.symlink),
        .tree => |id| equal(id, rhs.tree),
    };
}

fn equal(lhs: Id, rhs: Id) bool {
    return std.mem.eql(u8, &lhs, &rhs);
}

test {
    _ = @import("checkout_plan_conformance.zig");
}
