// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const object = @import("object.zig");
const store = @import("store.zig");
const render = @import("../render.zig");
const fixture = @import("object_conformance.zig");

const ConformanceSource = struct {
    rows: []const Row,
    file_reads: usize = 0,

    const Row = struct { kind: object.Kind, id: object.Id, bytes: []const u8 };

    fn read(context: ?*anyopaque, allocator: std.mem.Allocator, io: std.Io, kind: object.Kind, id: object.Id) store.ReadError![]u8 {
        try io.checkCancel();
        const source: *ConformanceSource = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        if (kind == .file or kind == .symlink) source.file_reads += 1;
        for (source.rows) |row| {
            if (row.kind == kind and std.mem.eql(u8, &row.id, &id)) return allocator.dupe(u8, row.bytes);
        }
        return error.ObjectNotFound;
    }
};

test "SimpleBackend native tree reader walks nested pinned fixtures and validates every changed blob" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nested_buffer: [fixture.upstream_tree.len / 2]u8 = undefined;
    const nested_tree = try std.fmt.hexToBytes(&nested_buffer, fixture.upstream_tree);
    const nested_id = try object.parseId(fixture.upstream_tree_id);
    const file_id = object.blobId("nested\n");
    const old_file = object.blobId("old");
    const link = object.blobId("dir/nested.txt");
    const before: object.Tree = .{ .entries = &.{.{ .name = "dir", .value = .{ .file = .{ .id = old_file, .executable = true } } }} };
    const after: object.Tree = .{ .entries = &.{
        .{ .name = "dir", .value = .{ .tree = nested_id } },
        .{ .name = "dir-\x00FF", .value = .{ .symlink = link } },
    } };
    const before_id = try before.contentHash();
    const after_id = try after.contentHash();
    const before_bytes = try object.encodeTree(allocator, before);
    defer allocator.free(before_bytes);
    const after_bytes = try object.encodeTree(allocator, after);
    defer allocator.free(after_bytes);
    var rows = [_]ConformanceSource.Row{
        .{ .kind = .tree, .id = before_id, .bytes = before_bytes },
        .{ .kind = .tree, .id = after_id, .bytes = after_bytes },
        .{ .kind = .tree, .id = nested_id, .bytes = nested_tree },
        .{ .kind = .file, .id = old_file, .bytes = "old" },
        .{ .kind = .file, .id = file_id, .bytes = "nested\n" },
        .{ .kind = .symlink, .id = link, .bytes = "dir/nested.txt" },
    };
    var source: ConformanceSource = .{ .rows = &rows };
    const reader: store.Store = .{ .source = .{ .context = &source, .read = ConformanceSource.read } };

    var status = try reader.status(allocator, io, &.{before_id}, &.{after_id});
    defer status.deinit();
    try std.testing.expectEqual(@as(usize, 0), source.file_reads);
    const text = try render.status(allocator, status.changes, "kxy");
    defer allocator.free(text);
    try std.testing.expectEqualStrings(
        "Working copy changes:\nA \"dir-\\000FF\"\nA dir/nested.txt\nD dir\nWorking copy  (@) : kxy\n",
        text,
    );

    var diff = try reader.diff(allocator, io, &.{before_id}, &.{after_id});
    defer diff.deinit();
    try std.testing.expectEqual(@as(usize, 3), source.file_reads);
    try std.testing.expectEqual(@as(usize, 3), diff.entries.len);
    try std.testing.expectEqualStrings("dir", diff.entries[0].target);
    try std.testing.expectEqual(render.Mode.executable, diff.entries[0].before.?.mode);
    try std.testing.expectEqualStrings("dir/nested.txt", diff.entries[1].target);
    try std.testing.expectEqualStrings("nested\n", diff.entries[1].after.?.bytes);
    try std.testing.expectEqual(render.Mode.symlink, diff.entries[2].after.?.mode);
    const patch = try render.gitDiff(allocator, diff.entries, 4096);
    defer allocator.free(patch);
    try std.testing.expect(std.mem.containsAtLeast(u8, patch, 1, "new file mode 120000\n"));
    try std.testing.expect(std.mem.containsAtLeast(u8, patch, 1, "diff --git \"a/dir-\\000FF\" \"b/dir-\\000FF\"\n"));

    rows[4].bytes = "corrupt";
    try std.testing.expectError(error.ObjectIdentityMismatch, reader.diff(allocator, io, &.{before_id}, &.{after_id}));
    rows[2].bytes = before_bytes;
    try std.testing.expectError(error.ObjectIdentityMismatch, reader.status(allocator, io, &.{before_id}, &.{after_id}));
    rows[2].bytes = nested_tree;
    try std.testing.expectError(error.UnresolvedTree, reader.status(allocator, io, &.{}, &.{after_id}));
    var limited = reader;
    limited.limits.entries = 1;
    try std.testing.expectError(error.TraversalLimit, limited.status(allocator, io, &.{before_id}, &.{after_id}));
}

test "SimpleBackend synthetic objects and identical snapshots require no store reads" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var source: ConformanceSource = .{ .rows = &.{} };
    const reader: store.Store = .{ .source = .{ .context = &source, .read = ConformanceSource.read } };
    var root = try reader.readCommit(allocator, io, object.root_commit);
    defer root.deinit();
    try std.testing.expectEqualSlices(object.Id, &.{object.empty_tree}, root.value.root_trees);
    var tree = try reader.readTree(allocator, io, object.empty_tree);
    defer tree.deinit();
    try std.testing.expectEqual(@as(usize, 0), tree.value.entries.len);
    var diff = try reader.diff(allocator, io, &.{object.empty_tree}, &.{object.empty_tree});
    defer diff.deinit();
    try std.testing.expectEqual(@as(usize, 0), diff.entries.len);
    try std.testing.expectError(error.ObjectNotFound, reader.readTree(allocator, io, @splat(1)));
}

test "native repository reads reproduce the pinned WASI status and patch from one saved operation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const repository = @import("repository_golden.zig");
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var rows: [repository.rows.len]ConformanceSource.Row = undefined;
    for (repository.rows, &rows) |row, *slot| {
        const bytes = try scratch.alloc(u8, row.wire.len / 2);
        slot.* = .{
            .kind = row.kind,
            .id = try object.parseId(row.id),
            .bytes = try std.fmt.hexToBytes(bytes, row.wire),
        };
    }

    var source: ConformanceSource = .{ .rows = &rows };
    const reader: store.Store = .{ .source = .{ .context = &source, .read = ConformanceSource.read } };
    const operation_id = try object.parseId(repository.operation_id);
    const commit_id = try object.parseId(repository.commit_id);
    try std.testing.expectEqual(commit_id, try reader.workspaceCommit(allocator, io, operation_id, "default"));
    try std.testing.expectError(error.MissingWorkingCopy, reader.workspaceCommit(allocator, io, operation_id, "gone"));
    try std.testing.expectError(error.MissingWorkingCopy, reader.workspaceCommit(allocator, io, @splat(0), "default"));
    var recorded = try reader.statusAt(allocator, io, operation_id, "default");
    defer recorded.deinit();
    try std.testing.expectEqual(commit_id, recorded.commit_id);
    try std.testing.expectEqualStrings(repository.change_id, &recorded.change_id);
    const status = try render.status(allocator, recorded.status.changes, &recorded.change_id);
    defer allocator.free(status);
    try std.testing.expectEqualStrings(repository.status, status);
    try std.testing.expectEqual(@as(usize, 0), source.file_reads);

    var diff = try reader.diffCommits(allocator, io, object.root_commit, commit_id);
    defer diff.deinit();
    const patch = try render.gitDiff(allocator, diff.entries, 4096);
    defer allocator.free(patch);
    try std.testing.expectEqualStrings(repository.patch, patch);
}
