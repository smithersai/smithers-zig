// SPDX-License-Identifier: Apache-2.0
//! Native, owner-scoped snapshots for a SimpleBackend working copy.
const std = @import("std");
const crypto = @import("../../crypto.zig");
const index = @import("reader_index.zig");
const index_append = @import("index_append.zig");
const index_compact = @import("index_compact.zig");
const commit_index = @import("commit_index.zig");
const object = @import("object.zig");
const op = @import("snapshot_operation.zig");
const ancestry = @import("op_ancestry.zig");
const capture = @import("workspace_capture.zig");
const directory = @import("directory.zig");
const publication = @import("publication.zig");
const simple = @import("../simple.zig");
const storage = @import("store.zig");
const intent = @import("snapshot_intent.zig");
const tree = @import("snapshot_tree.zig");
const working = @import("working_copy.zig");
const encode_working = @import("working_copy_encode.zig");
const writer = @import("working_write.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Id = object.Id;
pub const Error = op.Error || ancestry.Error || writer.Error || storage.Error || index.Error || index_append.Error || index_compact.Error ||
    tree.Error || capture.Error || publication.Error || encode_working.Error ||
    error{ UnsupportedWorkingCopy, SnapshotTreeMismatch };

pub const Result = struct {
    commit_id: Id,
    operation_id: Id,
    change_id: [12]u8,
};

pub const Snapshotter = struct {
    reader: *directory.Reader,
    workspace: Io.Dir,
    working_copy: Io.Dir,
    digest: crypto.Digest,
    workspace_name: ?[]const u8 = null,
    capture_options: capture.Options = .{},
    publication_options: publication.Options = .{},
    sync: writer.Sync = .{},
    limits: storage.Limits = .{},

    pub fn snapshot(self: Snapshotter, allocator: Allocator, metadata: op.Metadata) Error!Result {
        const io = self.reader.io;
        const repo = simple.fromDirectory(self.reader, self.limits);
        var verifier: Target = .{ .repo = repo, .reader = self.reader, .workspace_name = self.workspace_name };
        var session = try writer.Session.acquire(allocator, self.reader, self.working_copy, .{
            .digest = self.digest,
            .sync = self.sync,
            .verify = .{ .context = &verifier, .target = Target.verify },
        });
        defer session.deinit();
        if (try session.readCheckoutIntent(allocator) != null) return error.CheckoutRecoveryRequired;
        _ = try session.recover(allocator);

        const heads = try session.readHeads(allocator);
        defer allocator.free(heads);
        if (heads.len != 1) return error.RequiresOperationReconciliation;
        var seen = try session.readMetadata(allocator);
        defer writer.freeMetadata(allocator, seen);
        var snapshot_state = try working.decodeSnapshot(allocator, seen.checkout, seen.tree);
        defer snapshot_state.deinit();
        var state = snapshot_state.value;
        if (self.workspace_name) |expected| {
            if (!std.mem.eql(u8, expected, state.checkout.workspace_name.value)) return error.WorkspaceNotFound;
        }
        if (state.tree_state.sparse_patterns.len != 1 or state.tree_state.sparse_patterns[0].value.len != 0 or
            state.tree_state.watchman_clock != null) return error.UnsupportedWorkingCopy;
        if (state.tree_state.root.tree_ids.len != 1) return error.UnsupportedWorkingCopy;

        var operation = try repo.readOperation(allocator, io, heads[0]);
        defer operation.deinit();
        var view = try repo.readView(allocator, io, operation.value.view_id);
        defer view.deinit();
        const id = try object.exact(Id, view.value.workspaceCommit(state.checkout.workspace_name.value) orelse return error.WorkspaceNotFound);
        var commit = try repo.readCommit(allocator, io, id);
        defer commit.deinit();
        if (commit.value.root_trees.len != 1 or !same(commit.value.root_trees[0], state.tree_state.root.tree_ids[0]))
            return error.SnapshotTreeMismatch;

        var indexed = try index.Index.open(allocator, self.reader, heads[0]);
        defer indexed.deinit();

        if (!same(state.checkout.operation_id, heads[0])) {
            if (!try ancestry.isAncestor(allocator, io, repo, state.checkout.operation_id, heads[0], .{}))
                return error.CheckoutNeedsRefresh;
            state.checkout.operation_id = heads[0];
            const refreshed = try encode_working.encodeCheckout(allocator, state.checkout);
            errdefer allocator.free(refreshed);
            try session.refreshCheckout(allocator, seen, heads[0], refreshed);
            allocator.free(seen.checkout);
            seen.checkout = refreshed;
        }

        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var tracked: Tracked = .{ .remaining = self.limits };
        try tracked.collect(repo, scratch, io, commit.value.root_trees[0], "", 0);
        var options = self.capture_options;
        options.tracked_paths = tracked.paths.items;
        options.max_bytes = @min(options.max_bytes, self.limits.bytes);
        var captured = try capture.capture(allocator, io, self.workspace, options);
        defer captured.deinit();
        const entries = try scratch.dupe(tree.Leaf, captured.leaves);
        for (entries) |*entry| {
            if (entry.kind == .file) entry.kind.file.copy_id = tracked.copy_ids.get(entry.path) orelse &.{};
        }
        var staged = try tree.build(allocator, io, entries, .{
            .max_bytes = self.limits.bytes,
            .max_paths = self.limits.entries,
        });
        defer staged.deinit();

        var parent = if (commit.value.parents.len == 1 and !same(commit.value.parents[0], object.root_commit))
            try repo.readCommit(allocator, io, commit.value.parents[0])
        else
            null;
        defer if (parent) |*item| item.deinit();
        var planned = try op.plan(allocator, .{
            .operation_id = heads[0],
            .operation = operation.value,
            .view = view.value,
            .operation_heads = heads,
            .checkout = state.checkout,
            .working_commit_id = id,
            .working_commit = commit.value,
            .candidate_tree = staged.state.root.tree_ids[0],
            .metadata = metadata,
            .commit_index = .{ .context = indexed.segment, .contains = hasCommit },
            .parent = if (parent) |item| .{ .id = commit.value.parents[0], .commit = item.value } else null,
        });
        defer planned.deinit();
        const next_state = try encode_working.encodeTreeState(allocator, staged.state);
        defer allocator.free(next_state);
        const base: intent.Base = .{ .head = heads[0], .metadata = seen };
        switch (planned) {
            .unchanged => |existing| {
                if (!std.mem.eql(u8, seen.tree, next_state)) {
                    try session.publish(allocator, base, .{ .head = heads[0], .metadata = .{ .tree = next_state, .checkout = seen.checkout } });
                }
                return .{ .commit_id = existing.commit_id, .operation_id = existing.operation_id, .change_id = existing.short_change_id };
            },
            .rewritten => |replacement| {
                const parents = try scratch.alloc(u32, commit.value.parents.len);
                for (commit.value.parents, parents) |parent_id, *position| {
                    position.* = (indexed.segment.entryById(parent_id) orelse return error.CommitIndexMismatch).position;
                }
                var appended = try prepareIndex(allocator, indexed, replacement.commit.id, commit.value.change_id, parents);
                defer appended.deinit();
                const next_checkout = try encode_working.encodeCheckout(allocator, .{
                    .operation_id = replacement.operation.id,
                    .workspace_name = state.checkout.workspace_name,
                });
                defer allocator.free(next_checkout);
                for (staged.objects) |entry| try self.publish(allocator, entry.kind, entry.id, entry.bytes);
                try self.publish(allocator, .commit, replacement.commit.id, replacement.commit.bytes);
                try self.publish(allocator, .view, replacement.view.id, replacement.view.bytes);
                try self.publish(allocator, .operation, replacement.operation.id, replacement.operation.bytes);
                _ = try publication.publishIndex(allocator, io, self.reader.repo, indexed.segment, replacement.operation.id, &appended, self.publication_options);
                try session.publish(allocator, base, .{
                    .head = replacement.operation.id,
                    .metadata = .{ .tree = next_state, .checkout = next_checkout },
                });
                return .{ .commit_id = replacement.commit.id, .operation_id = replacement.operation.id, .change_id = replacement.short_change_id };
            },
        }
    }

    fn publish(self: Snapshotter, allocator: Allocator, kind: object.Kind, id: Id, bytes: []const u8) Error!void {
        _ = try publication.publish(allocator, self.reader.io, self.reader.repo, kind, id, bytes, self.publication_options);
    }
};

pub const Tracked = struct {
    remaining: storage.Limits,
    paths: std.ArrayList([]const u8) = .empty,
    copy_ids: std.StringHashMapUnmanaged([]const u8) = .empty,

    pub fn collect(tracked: *Tracked, repo: storage.Store, arena: Allocator, io: Io, id: Id, prefix: []const u8, depth: usize) Error!void {
        if (depth > 96) return error.SnapshotLimit;
        try io.checkCancel();
        var old = try repo.readTree(arena, io, id);
        defer old.deinit();
        if (old.value.entries.len > tracked.remaining.entries) return error.SnapshotLimit;
        tracked.remaining.entries -= old.value.entries.len;
        for (old.value.entries) |entry| {
            const size = if (prefix.len == 0) entry.name.len else prefix.len + entry.name.len + 1;
            if (size > tracked.remaining.path_bytes or size > tracked.remaining.bytes) return error.SnapshotLimit;
            tracked.remaining.bytes -= size;
            const path = if (prefix.len == 0) try arena.dupe(u8, entry.name) else try std.mem.concat(arena, u8, &.{ prefix, "/", entry.name });
            switch (entry.value) {
                .tree => |child| try tracked.collect(repo, arena, io, child, path, depth + 1),
                .symlink => try tracked.paths.append(arena, path),
                .file => |file| {
                    try tracked.paths.append(arena, path);
                    if (file.copy_id.len != 0) {
                        if (file.copy_id.len > tracked.remaining.bytes) return error.SnapshotLimit;
                        tracked.remaining.bytes -= file.copy_id.len;
                        try tracked.copy_ids.put(arena, path, try arena.dupe(u8, file.copy_id));
                    }
                },
            }
        }
    }
};

const Target = struct {
    repo: storage.Store,
    reader: *const directory.Reader,
    workspace_name: ?[]const u8,

    fn verify(context: ?*anyopaque, allocator: Allocator, io: Io, prepared: intent.Intent) writer.Error!void {
        const target: *const Target = @ptrCast(@alignCast(context orelse return error.InvalidSnapshotTarget));
        target.check(allocator, io, prepared) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => error.InvalidSnapshotTarget,
        };
    }

    fn check(target: *const Target, allocator: Allocator, io: Io, prepared: intent.Intent) Error!void {
        var state = try working.decodeSnapshot(allocator, prepared.after.checkout, prepared.after.tree);
        defer state.deinit();
        const workspace = state.value.checkout.workspace_name.value;
        if (target.workspace_name) |expected| if (!std.mem.eql(u8, expected, workspace)) return error.InvalidSnapshotTarget;
        var operation = try target.repo.readOperation(allocator, io, prepared.after_head);
        defer operation.deinit();
        if (!same(prepared.before_head, prepared.after_head) and
            (operation.value.parents.len != 1 or !same(operation.value.parents[0], prepared.before_head) or !operation.value.metadata.is_snapshot))
            return error.InvalidSnapshotTarget;
        var view = try target.repo.readView(allocator, io, operation.value.view_id);
        defer view.deinit();
        const commit_id = try object.exact(Id, view.value.workspaceCommit(workspace) orelse return error.InvalidSnapshotTarget);
        var commit = try target.repo.readCommit(allocator, io, commit_id);
        defer commit.deinit();
        const roots = state.value.tree_state.root.tree_ids;
        if (roots.len != 1 or commit.value.root_trees.len != 1 or !same(roots[0], commit.value.root_trees[0]))
            return error.InvalidSnapshotTarget;
        var verified = try target.repo.readTree(allocator, io, roots[0]);
        defer verified.deinit();
        var indexed = try index.Index.open(allocator, target.reader, prepared.after_head);
        defer indexed.deinit();
        const entry = indexed.segment.entryById(commit_id) orelse return error.InvalidSnapshotTarget;
        if (!std.mem.eql(u8, &entry.change_id, &commit.value.change_id) or entry.parents.count() != commit.value.parents.len)
            return error.InvalidSnapshotTarget;
        for (commit.value.parents, 0..) |id, offset| {
            const pos = entry.parents.at(@intCast(offset)) orelse return error.InvalidSnapshotTarget;
            const parent = indexed.segment.entryByPosition(pos) orelse return error.InvalidSnapshotTarget;
            if (!same(parent.commit_id, id)) return error.InvalidSnapshotTarget;
        }
    }
};

pub fn prepareIndex(allocator: Allocator, indexed: index.Index, id: Id, change: object.ChangeId, parents: []const u32) Error!index_append.OwnedAppend {
    if (indexed.has_changed_path_index) return error.UnsupportedIndexAssociation;
    return if (shouldCompact(indexed.segment))
        index_compact.compactAppend(allocator, indexed.segment, id, change, parents)
    else
        index_append.build(allocator, indexed.segment, id, change, parents);
}

fn shouldCompact(current: *const commit_index.Segment) bool {
    if (current.depth == commit_index.max_chain_depth) return true;
    var pending: u64 = 1;
    var cursor: ?*const commit_index.Segment = current;
    while (cursor) |segment| : (cursor = segment.parent) {
        if (pending * 2 < segment.num_local_commits) return false;
        pending += segment.num_local_commits;
    }
    return true;
}

fn hasCommit(context: ?*const anyopaque, id: Id) bool {
    const segment: *const commit_index.Segment = @ptrCast(@alignCast(context orelse return false));
    return segment.entryById(id) != null;
}

fn same(left: Id, right: Id) bool {
    return std.mem.eql(u8, &left, &right);
}

test {
    _ = @import("snapshot_engine_conformance.zig");
}
