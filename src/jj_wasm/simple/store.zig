// SPDX-License-Identifier: Apache-2.0
//! Read and compare content-addressed SimpleBackend snapshots.
//! The source is scoped by the caller. Repository path strings are display data.
const std = @import("std");
const commits = @import("commit.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const render = @import("../render.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Id = object.Id;

pub const ReadError = object.Error || Io.Cancelable || error{
    UnsupportedPlatform,
    UnsupportedStore,
    ObjectNotFound,
    UnsafePath,
    NonRegularObject,
    ObjectChanged,
    ReadFailed,
};

pub const Error = ReadError || op_store.Error || error{ UnresolvedTree, TraversalLimit, MissingWorkingCopy };

pub const Source = struct {
    context: ?*anyopaque,
    /// Returns a buffer owned by the caller and allocated with `allocator`.
    read: *const fn (?*anyopaque, Allocator, Io, object.Kind, Id) ReadError![]u8,
};

pub const Limits = struct {
    bytes: usize = 32 * 1024 * 1024,
    entries: usize = 100_000,
    path_bytes: usize = 65_536,
};
const max_depth = 96;

pub const Store = struct {
    source: Source,
    limits: Limits = .{},

    /// The synthetic root is implicit in the repository format.
    pub fn readCommit(store: Store, allocator: Allocator, io: Io, id: Id) Error!commits.OwnedCommit {
        if (equal(id, object.root_commit))
            return .{ .arena = .init(allocator), .value = commits.Commit.root };
        const bytes = try store.read(allocator, io, .commit, id);
        defer allocator.free(bytes);
        return commits.readCommit(allocator, id, bytes);
    }

    pub fn readTree(store: Store, allocator: Allocator, io: Io, id: Id) Error!object.OwnedTree {
        if (equal(id, object.empty_tree))
            return .{ .arena = .init(allocator), .value = .{ .entries = &.{} } };
        const bytes = try store.read(allocator, io, .tree, id);
        defer allocator.free(bytes);
        return object.readTree(allocator, id, bytes);
    }

    pub fn readOperation(store: Store, allocator: Allocator, io: Io, id: Id) Error!op_store.DecodedOperation {
        try io.checkCancel();
        if (equal(id, op_store.root_operation_id))
            return .{ .arena = .init(allocator), .value = op_store.Operation.root() };
        const bytes = try store.read(allocator, io, .operation, id);
        defer allocator.free(bytes);
        var operation = try op_store.decodeOperation(allocator, bytes);
        errdefer operation.deinit();
        if (!equal(id, operation.value.contentHash())) return error.ObjectIdentityMismatch;
        return operation;
    }

    pub fn readView(store: Store, allocator: Allocator, io: Io, id: Id) Error!op_store.DecodedView {
        try io.checkCancel();
        if (equal(id, op_store.root_view_id)) return op_store.rootView(allocator, &object.root_commit);
        const bytes = try store.read(allocator, io, .view, id);
        defer allocator.free(bytes);
        var view = try op_store.decodeView(allocator, bytes, .{});
        errdefer view.deinit();
        if (!equal(id, view.value.contentHash())) return error.ObjectIdentityMismatch;
        return view;
    }

    /// The view referenced by an immutable operation selects the working-copy
    /// commit. The caller chooses the operation and authorized workspace.
    pub fn workspaceCommit(store: Store, allocator: Allocator, io: Io, operation_id: Id, workspace: []const u8) Error!Id {
        var operation = try store.readOperation(allocator, io, operation_id);
        defer operation.deinit();
        var view = try store.readView(allocator, io, operation.value.view_id);
        defer view.deinit();
        const id = view.value.workspaceCommit(workspace) orelse return error.MissingWorkingCopy;
        return object.exact(Id, id);
    }

    pub fn diffCommits(store: Store, allocator: Allocator, io: Io, from: Id, to: Id) Error!OwnedDiff {
        var before = try store.readCommit(allocator, io, from);
        defer before.deinit();
        var after = try store.readCommit(allocator, io, to);
        defer after.deinit();
        return store.diff(allocator, io, before.value.root_trees, after.value.root_trees);
    }

    /// Compare the recorded workspace commit with its recorded parent.
    pub fn statusAt(store: Store, allocator: Allocator, io: Io, operation_id: Id, workspace: []const u8) Error!RecordedStatus {
        const id = try store.workspaceCommit(allocator, io, operation_id, workspace);
        var commit = try store.readCommit(allocator, io, id);
        defer commit.deinit();
        if (commit.value.parents.len > 1) return error.UnresolvedTree;
        const parent_id = if (commit.value.parents.len == 1) commit.value.parents[0] else object.root_commit;
        var parent = try store.readCommit(allocator, io, parent_id);
        defer parent.deinit();
        return .{
            .commit_id = id,
            .change_id = commit.value.shortChangeId(),
            .status = try store.status(allocator, io, parent.value.root_trees, commit.value.root_trees),
        };
    }

    pub fn diff(store: Store, allocator: Allocator, io: Io, from: []const Id, to: []const Id) Error!OwnedDiff {
        const before = try resolved(from);
        const after = try resolved(to);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();

        var walker: Walker = .{ .store = store, .io = io, .scratch = allocator, .owner = owner, .remaining = store.limits };
        defer walker.path.deinit(allocator);
        var changes: std.ArrayList(render.DiffEntry) = .empty;
        try walker.compare(before, after, .{ .diff = &changes }, 0);
        return .{ .arena = arena, .entries = changes.items };
    }

    pub fn status(store: Store, allocator: Allocator, io: Io, from: []const Id, to: []const Id) Error!OwnedStatus {
        const before = try resolved(from);
        const after = try resolved(to);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();

        var walker: Walker = .{ .store = store, .io = io, .scratch = allocator, .owner = owner, .remaining = store.limits };
        defer walker.path.deinit(allocator);
        var changes: std.ArrayList(render.StatusChange) = .empty;
        try walker.compare(before, after, .{ .status = &changes }, 0);
        return .{ .arena = arena, .changes = changes.items };
    }

    fn read(store: Store, allocator: Allocator, io: Io, kind: object.Kind, id: Id) Error![]u8 {
        try io.checkCancel();
        const bytes = try store.source.read(store.source.context, allocator, io, kind, id);
        errdefer allocator.free(bytes);
        if (bytes.len > object.max_object_bytes or bytes.len > store.limits.bytes) return error.ObjectTooLarge;
        return bytes;
    }
};

pub const OwnedDiff = struct {
    arena: std.heap.ArenaAllocator,
    entries: []const render.DiffEntry,

    pub fn deinit(diff: *OwnedDiff) void {
        diff.arena.deinit();
        diff.* = undefined;
    }
};

pub const RecordedStatus = struct {
    commit_id: Id,
    change_id: [12]u8,
    status: OwnedStatus,

    pub fn deinit(recorded: *RecordedStatus) void {
        recorded.status.deinit();
        recorded.* = undefined;
    }
};

pub const OwnedStatus = struct {
    arena: std.heap.ArenaAllocator,
    changes: []const render.StatusChange,

    pub fn deinit(status: *OwnedStatus) void {
        status.arena.deinit();
        status.* = undefined;
    }
};

fn resolved(terms: []const Id) Error!Id {
    if (terms.len != 1) return error.UnresolvedTree;
    return terms[0];
}

const Sink = union(enum) {
    diff: *std.ArrayList(render.DiffEntry),
    status: *std.ArrayList(render.StatusChange),
};

fn equal(lhs: Id, rhs: Id) bool {
    return std.mem.eql(u8, &lhs, &rhs);
}

const Walker = struct {
    store: Store,
    io: Io,
    scratch: Allocator,
    owner: Allocator,
    remaining: Limits,
    path: std.ArrayList(u8) = .empty,

    fn compare(walk: *Walker, before: Id, after: Id, sink: Sink, depth: usize) Error!void {
        try walk.io.checkCancel();
        if (equal(before, after)) return;
        if (depth > max_depth or walk.remaining.entries == 0) return error.TraversalLimit;

        var left = try walk.tree(before);
        defer left.deinit();
        var right = try walk.tree(after);
        defer right.deinit();

        const lhs = left.value.entries;
        const rhs = right.value.entries;
        var i: usize = 0;
        var j: usize = 0;
        while (i < lhs.len or j < rhs.len) {
            if (walk.remaining.entries == 0) return error.TraversalLimit;
            walk.remaining.entries -= 1;
            if (walk.remaining.entries % 256 == 0) try walk.io.checkCancel();
            const order: std.math.Order = if (i == lhs.len) .gt else if (j == rhs.len) .lt else std.mem.order(u8, lhs[i].name, rhs[j].name);
            switch (order) {
                .lt => {
                    try walk.entry(lhs[i].name, lhs[i].value, null, sink, depth);
                    i += 1;
                },
                .gt => {
                    try walk.entry(rhs[j].name, null, rhs[j].value, sink, depth);
                    j += 1;
                },
                .eq => {
                    try walk.entry(lhs[i].name, lhs[i].value, rhs[j].value, sink, depth);
                    i += 1;
                    j += 1;
                },
            }
        }
    }

    fn entry(walk: *Walker, name: []const u8, before: ?object.TreeValue, after: ?object.TreeValue, sink: Sink, depth: usize) Error!void {
        if (sameValue(before, after)) return;
        const old_length = walk.path.items.len;
        defer walk.path.items.len = old_length;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidObject;
        const separator: usize = @intFromBool(old_length != 0);
        if (old_length + separator + name.len > @min(walk.remaining.path_bytes, 65_536))
            return error.TraversalLimit;
        if (separator != 0) try walk.path.append(walk.scratch, '/');
        try walk.path.appendSlice(walk.scratch, name);

        const old_tree = treeId(before);
        const new_tree = treeId(after);
        const old_leaf = if (old_tree == null) before else null;
        const new_leaf = if (new_tree == null) after else null;
        if (old_leaf != null or new_leaf != null) {
            try walk.spend(walk.path.items.len);
            const path = try walk.owner.dupe(u8, walk.path.items);
            switch (sink) {
                .status => |rows| try rows.append(walk.owner, .{
                    .path = path,
                    .kind = if (old_leaf == null) .added else if (new_leaf == null) .deleted else .modified,
                }),
                .diff => |rows| try rows.append(walk.owner, .{
                    .source = path,
                    .target = path,
                    .before = if (old_leaf) |leaf| try walk.side(leaf) else null,
                    .after = if (new_leaf) |leaf| try walk.side(leaf) else null,
                }),
            }
        }
        if (old_tree != null or new_tree != null)
            try walk.compare(old_tree orelse object.empty_tree, new_tree orelse object.empty_tree, sink, depth + 1);
    }

    fn tree(walk: *Walker, id: Id) Error!object.OwnedTree {
        if (equal(id, object.empty_tree))
            return .{ .arena = .init(walk.scratch), .value = .{ .entries = &.{} } };
        const bytes = try walk.store.read(walk.scratch, walk.io, .tree, id);
        defer walk.scratch.free(bytes);
        try walk.spend(bytes.len);
        return object.readTree(walk.scratch, id, bytes);
    }

    fn side(walk: *Walker, leaf: object.TreeValue) Error!render.Side {
        const id, const mode, const kind = switch (leaf) {
            .file => |file| .{
                file.id,
                @as(render.Mode, if (file.executable) .executable else .file),
                @as(object.Kind, .file),
            },
            .symlink => |id| .{ id, @as(render.Mode, .symlink), @as(object.Kind, .symlink) },
            .tree => return error.InvalidObject,
        };
        const bytes = try walk.store.read(walk.owner, walk.io, kind, id);
        if (!equal(id, object.blobId(bytes))) return error.ObjectIdentityMismatch;
        if (kind == .symlink and !std.unicode.utf8ValidateSlice(bytes)) return error.InvalidObject;
        try walk.spend(bytes.len + 128);
        const hash = object.hex(id);
        return .{ .mode = mode, .object = try walk.owner.dupe(u8, &hash), .bytes = bytes };
    }

    fn spend(walk: *Walker, bytes: usize) Error!void {
        if (bytes > walk.remaining.bytes) return error.TraversalLimit;
        walk.remaining.bytes -= bytes;
    }
};

fn treeId(value: ?object.TreeValue) ?Id {
    const entry = value orelse return null;
    return switch (entry) {
        .tree => |id| id,
        else => null,
    };
}

fn sameValue(before: ?object.TreeValue, after: ?object.TreeValue) bool {
    const lhs = before orelse return after == null;
    const rhs = after orelse return false;
    if (std.meta.activeTag(lhs) != std.meta.activeTag(rhs)) return false;
    return switch (lhs) {
        .tree => |id| equal(id, rhs.tree),
        .symlink => |id| equal(id, rhs.symlink),
        .file => |file| equal(file.id, rhs.file.id) and file.executable == rhs.file.executable and
            std.mem.eql(u8, file.copy_id, rhs.file.copy_id),
    };
}

test {
    _ = @import("store_conformance.zig");
}
