// SPDX-License-Identifier: Apache-2.0
//! Native Jujutsu SimpleBackend object storage and immutable snapshot reads.
pub const checkout_apply = @import("simple/checkout_apply.zig");
pub const checkout_journal = @import("simple/checkout_journal.zig");
pub const checkout_plan = @import("simple/checkout_plan.zig");
pub const checkout_transaction = @import("simple/checkout_transaction.zig");
pub const commit = @import("simple/commit.zig");
pub const commit_index = @import("simple/commit_index.zig");
pub const directory = @import("simple/directory.zig");
pub const ignore = @import("simple/ignore.zig");
pub const index_append = @import("simple/index_append.zig");
pub const index_compact = @import("simple/index_compact.zig");
pub const init_plan = @import("simple/init_plan.zig");
pub const init_publish = @import("simple/init_publish.zig");
pub const linked_workspace_publish = @import("simple/linked_workspace_publish.zig");
pub const native_engine = @import("simple/native_engine.zig");
pub const object = @import("simple/object.zig");
pub const op_ancestry = @import("simple/op_ancestry.zig");
pub const op_restore_plan = @import("simple/op_restore_plan.zig");
pub const op_store = @import("simple/op_store.zig");
pub const publication = @import("simple/publication.zig");
pub const reader_index = @import("simple/reader_index.zig");
pub const repo_lock = @import("simple/repo_lock.zig");
pub const restore_engine = @import("simple/restore_engine.zig");
pub const restore_plan = @import("simple/restore_plan.zig");
pub const snapshot_engine = @import("simple/snapshot_engine.zig");
pub const snapshot_intent = @import("simple/snapshot_intent.zig");
pub const snapshot_operation = @import("simple/snapshot_operation.zig");
pub const snapshot_tree = @import("simple/snapshot_tree.zig");
pub const store = @import("simple/store.zig");
pub const working_copy = @import("simple/working_copy.zig");
pub const working_copy_encode = @import("simple/working_copy_encode.zig");
pub const working_write = @import("simple/working_write.zig");
pub const workspace_add_engine = @import("simple/workspace_add_engine.zig");
pub const workspace_add_intent = @import("simple/workspace_add_intent.zig");
pub const workspace_add_plan = @import("simple/workspace_add_plan.zig");
pub const workspace_capture = @import("simple/workspace_capture.zig");
pub const workspace_forget_engine = @import("simple/workspace_forget_engine.zig");
pub const workspace_forget_plan = @import("simple/workspace_forget_plan.zig");
pub const workspace_open = @import("simple/workspace_open.zig");
pub const workspace_index_publish = @import("simple/workspace_index_publish.zig");
pub const workspace_index_write = @import("simple/workspace_index_write.zig");

/// Scope the source to a live reader and the same I/O instance used to pin
/// its directories. The caller keeps the reader alive through all operations.
pub fn fromDirectory(reader: *directory.Reader, limits: store.Limits) store.Store {
    return .{ .source = .{ .context = reader, .read = directoryRead }, .limits = limits };
}

pub const Archive = struct {
    reader: *directory.Reader,
    limits: store.Limits = .{},

    pub const Error = store.Error || directory.HeadsError || reader_index.Error || error{MultipleOperationHeads};
    pub const RevisionIssue = enum { no_match, ambiguous_commit, ambiguous_change, hidden, divergent };
    pub const Difference = union(enum) {
        changes: store.OwnedDiff,
        invalid_ref: struct { side: enum { from, to }, issue: RevisionIssue },
    };

    /// Multiple heads require history reconciliation. A reader can instead
    /// select an immutable operation explicitly.
    pub fn soleHead(archive: Archive, allocator: std.mem.Allocator) Error!object.Id {
        const heads = try archive.reader.readOperationHeads(allocator);
        defer allocator.free(heads);
        if (heads.len != 1) return error.MultipleOperationHeads;
        return heads[0];
    }

    pub fn statusAt(archive: Archive, allocator: std.mem.Allocator, operation_id: object.Id, workspace: []const u8) Error!store.RecordedStatus {
        const repo = fromDirectory(archive.reader, archive.limits);
        return repo.statusAt(allocator, archive.reader.io, operation_id, workspace);
    }

    pub fn diffAt(archive: Archive, allocator: std.mem.Allocator, operation_id: object.Id, workspace: []const u8, from: []const u8, to: []const u8) Error!Difference {
        const io = archive.reader.io;
        const repo = fromDirectory(archive.reader, archive.limits);
        var operation = try repo.readOperation(allocator, io, operation_id);
        defer operation.deinit();
        var view = try repo.readView(allocator, io, operation.value.view_id);
        defer view.deinit();
        const raw = view.value.workspaceCommit(workspace) orelse return error.MissingWorkingCopy;
        const current = try object.exact(object.Id, raw);

        var index = try reader_index.Index.open(allocator, archive.reader, operation_id);
        defer index.deinit();
        const before = try index.resolve(allocator, io, from, current, view.value.head_ids);
        if (before != .found) return .{ .invalid_ref = .{ .side = .from, .issue = revisionIssue(before) } };
        const after = try index.resolve(allocator, io, to, current, view.value.head_ids);
        if (after != .found) return .{ .invalid_ref = .{ .side = .to, .issue = revisionIssue(after) } };
        return .{ .changes = try repo.diffCommits(allocator, io, before.found, after.found) };
    }

    pub fn revisionIssue(revision: reader_index.Revision) RevisionIssue {
        return switch (revision) {
            .no_match, .found => .no_match,
            .ambiguous_commit => .ambiguous_commit,
            .ambiguous_change => .ambiguous_change,
            .hidden => .hidden,
            .divergent => .divergent,
        };
    }
};

fn directoryRead(context: ?*anyopaque, allocator: std.mem.Allocator, io: std.Io, kind: object.Kind, id: object.Id) store.ReadError![]u8 {
    try io.checkCancel();
    const reader: *const directory.Reader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
    if (io.vtable != reader.io.vtable or io.userdata != reader.io.userdata) return error.ReadFailed;
    return reader.read(allocator, kind, id);
}

const std = @import("std");

test {
    _ = directory;
    _ = ignore;
    _ = index_append;
    _ = index_compact;
    _ = init_plan;
    _ = init_publish;
    _ = linked_workspace_publish;
    _ = repo_lock;
    _ = publication;
    _ = checkout_apply;
    _ = checkout_journal;
    _ = checkout_plan;
    _ = op_ancestry;
    _ = op_restore_plan;
    _ = restore_plan;
    _ = workspace_index_publish;
    _ = workspace_index_write;
    _ = workspace_add_intent;
    _ = workspace_add_engine;
    _ = workspace_add_plan;
    _ = workspace_open;
    _ = workspace_forget_engine;
    _ = workspace_forget_plan;
    _ = reader_index;
    _ = snapshot_engine;
    _ = snapshot_intent;
    _ = snapshot_operation;
    _ = snapshot_tree;
    _ = store;
    _ = working_copy;
    _ = working_copy_encode;
    _ = working_write;
    _ = workspace_capture;
}

test "pinned repository directories reproduce WASI status and diff without a subprocess" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const expected = @import("simple/repository_golden.zig");
    const render = @import("render.zig");
    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try root.createDirPath(io, "store");
    try root.createDirPath(io, "op_store");
    try root.writeFile(io, .{ .sub_path = "store/type", .data = "Simple" });
    try root.writeFile(io, .{ .sub_path = "op_store/type", .data = "simple_op_store" });
    var bytes: [512]u8 = undefined;
    for (expected.rows) |row| {
        const name = switch (row.kind) {
            .commit => "store/commits",
            .tree => "store/trees",
            .file => "store/files",
            .symlink => "store/symlinks",
            .operation => "op_store/operations",
            .view => "op_store/views",
        };
        try root.createDirPath(io, name);
        const folder = try root.openDir(io, name, .{});
        defer folder.close(io);
        try folder.writeFile(io, .{ .sub_path = row.id, .data = try std.fmt.hexToBytes(&bytes, row.wire) });
    }

    try root.createDirPath(io, "op_heads/heads");
    try root.createDirPath(io, "index/op_links");
    try root.createDirPath(io, "index/segments");
    try root.writeFile(io, .{ .sub_path = "op_heads/type", .data = "simple_op_heads_store" });
    try root.writeFile(io, .{ .sub_path = "index/type", .data = "default" });
    const heads = try root.openDir(io, "op_heads/heads", .{});
    defer heads.close(io);
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    try heads.writeFile(io, .{ .sub_path = expected.operation_id, .data = "" });
    try links.writeFile(io, .{ .sub_path = expected.operation_id, .data = try std.fmt.hexToBytes(&bytes, expected.association) });
    try segments.writeFile(io, .{ .sub_path = expected.segment_id, .data = try std.fmt.hexToBytes(&bytes, expected.segment) });

    var reader = try directory.Reader.open(io, root, .{});
    defer reader.deinit();
    const archive: Archive = .{ .reader = &reader };
    const op = try archive.soleHead(allocator);
    try std.testing.expectEqual(try object.parseId(expected.operation_id), op);
    var recorded = try archive.statusAt(allocator, op, "default");
    defer recorded.deinit();
    const status = try render.status(allocator, recorded.status.changes, &recorded.change_id);
    defer allocator.free(status);
    try std.testing.expectEqualStrings(expected.status, status);
    const root_hex = object.hex(object.root_commit);
    var diff = try archive.diffAt(allocator, op, "default", &root_hex, expected.change_id);
    try std.testing.expect(diff == .changes);
    defer diff.changes.deinit();
    const patch = try render.gitDiff(allocator, diff.changes.entries, 4096);
    defer allocator.free(patch);
    try std.testing.expectEqualStrings(expected.patch, patch);
    const missing = try archive.diffAt(allocator, op, "default", "@", "!unknown");
    try std.testing.expect(missing == .invalid_ref);
    try std.testing.expect(missing.invalid_ref.side == .to);
    try std.testing.expect(missing.invalid_ref.issue == .no_match);
    try heads.writeFile(io, .{ .sub_path = &root_hex, .data = "" });
    try std.testing.expectError(error.MultipleOperationHeads, archive.soleHead(allocator));
}
