// SPDX-License-Identifier: Apache-2.0
//! Native Jujutsu SimpleBackend object storage and immutable snapshot reads.
pub const commit = @import("simple/commit.zig");
pub const directory = @import("simple/directory.zig");
pub const object = @import("simple/object.zig");
pub const op_store = @import("simple/op_store.zig");
pub const store = @import("simple/store.zig");
pub const working_copy = @import("simple/working_copy.zig");

/// Scope the source to a live reader and the same I/O instance used to pin
/// its directories. The caller keeps the reader alive through all operations.
pub fn fromDirectory(reader: *directory.Reader, limits: store.Limits) store.Store {
    return .{ .source = .{ .context = reader, .read = directoryRead }, .limits = limits };
}

fn directoryRead(context: ?*anyopaque, allocator: std.mem.Allocator, io: std.Io, kind: object.Kind, id: object.Id) store.ReadError![]u8 {
    try io.checkCancel();
    const reader: *const directory.Reader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
    if (io.vtable != reader.io.vtable or io.userdata != reader.io.userdata) return error.ReadFailed;
    return reader.read(allocator, kind, id);
}

const std = @import("std");

test {
    _ = directory;
    _ = store;
    _ = working_copy;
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

    var reader = try directory.Reader.open(io, root, .{});
    defer reader.deinit();
    const repository = fromDirectory(&reader, .{});
    const op = try object.parseId(expected.operation_id);
    var recorded = try repository.statusAt(allocator, io, op, "default");
    defer recorded.deinit();
    const status = try render.status(allocator, recorded.status.changes, &recorded.change_id);
    defer allocator.free(status);
    try std.testing.expectEqualStrings(expected.status, status);
    var diff = try repository.diffCommits(allocator, io, object.root_commit, recorded.commit_id);
    defer diff.deinit();
    const patch = try render.gitDiff(allocator, diff.entries, 4096);
    defer allocator.free(patch);
    try std.testing.expectEqualStrings(expected.patch, patch);
}
