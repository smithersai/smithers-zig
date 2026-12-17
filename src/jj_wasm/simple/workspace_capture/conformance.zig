// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const capture = @import("../workspace_capture.zig");
const directory = @import("../directory.zig");
const snapshot_tree = @import("../snapshot_tree.zig");
const testing = std.testing;
const Io = std.Io;
const io = testing.io;
const allocator = testing.allocator;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

test "POSIX workspace capture records scoped ignore, raw names, links and metadata" {
    if (!supported) return error.SkipZigTest;
    const raw_name = if (builtin.os.tag == .linux) "raw-\xff" else "raw-octets";
    const stored_name = if (builtin.os.tag == .linux) "raw-\x00FF" else raw_name;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try root.createDirPath(io, "workspace/ignored/deep");
    try root.createDirPath(io, "workspace/project/inside");
    try root.createDirPath(io, "workspace/vendor/.git");
    try root.createDirPath(io, "workspace/.jj");
    try root.writeFile(io, .{ .sub_path = "outside", .data = "external content" });
    const work = try root.openDir(io, "workspace", .{});
    defer work.close(io);
    try work.writeFile(io, .{ .sub_path = ".gitignore", .data = "/ignored/\n*.tmp\n" });
    try work.writeFile(io, .{ .sub_path = ".jj/private", .data = "metadata" });
    try work.writeFile(io, .{ .sub_path = "vendor/code", .data = "nested repository" });
    try work.writeFile(io, .{ .sub_path = "ignored/.gitignore", .data = "!/scratch\n" });
    try work.writeFile(io, .{ .sub_path = "ignored/scratch", .data = "untracked" });
    try work.writeFile(io, .{ .sub_path = "ignored/deep/keep.tmp", .data = "tracked" });
    try work.writeFile(io, .{ .sub_path = "project/.gitignore", .data = "!/keep.tmp\n" });
    try work.writeFile(io, .{ .sub_path = "project/keep.tmp", .data = "unignored" });
    try work.writeFile(io, .{ .sub_path = "project/inside/keep.tmp", .data = "still ignored" });
    try work.writeFile(io, .{ .sub_path = raw_name, .data = "binary\x00octets\xff" });
    try work.symLink(io, "../outside", "symlink", .{});
    try work.symLink(io, "../no-such-directory", "dangling", .{ .is_directory = true });
    const raw = try work.openFile(io, raw_name, .{ .mode = .read_write });
    defer raw.close(io);
    try raw.setPermissions(io, .fromMode(0o650));
    try raw.setTimestamps(io, .{ .modify_timestamp = .{ .new = .{ .nanoseconds = -25_750_001 } } });

    var result = try capture.capture(allocator, io, work, .{ .tracked_paths = &.{ "gone", "ignored/deep/keep.tmp" } });
    defer result.deinit();
    const expect = [_][]const u8{
        ".gitignore", "dangling", "ignored/deep/keep.tmp", "project/.gitignore", "project/keep.tmp", stored_name, "symlink",
    };
    try testing.expectEqual(expect.len, result.leaves.len);
    for (expect, result.leaves) |path, leaf| try testing.expectEqualStrings(path, leaf.path);
    try testing.expectEqualStrings("tracked", result.leaves[2].data);
    try testing.expectEqualStrings("unignored", result.leaves[4].data);
    try testing.expectEqualStrings("binary\x00octets\xff", result.leaves[5].data);
    try testing.expect(result.leaves[5].kind.file.executable);
    try testing.expectEqual(@as(i64, -25), result.leaves[5].mtime_ms);
    try testing.expectEqual(@as(u64, 14), result.leaves[5].kind.file.stat_size.?);
    try testing.expectEqualStrings("../outside", result.leaves[6].data);
    try testing.expectEqualStrings("../no-such-directory", result.leaves[1].data);
    const link = try work.statFile(io, "symlink", .{ .follow_symlinks = false });
    try testing.expectEqual(link.size, result.leaves[6].kind.symlink.stat_size);

    var snapshot = try snapshot_tree.build(allocator, io, result.leaves, .{});
    defer snapshot.deinit();
    try testing.expectEqual(expect.len, snapshot.state.file_states.len);
    try testing.expectEqualStrings(stored_name, snapshot.state.file_states[5].path.value);
}

test "POSIX workspace capture never loads a symlink as a gitignore source" {
    if (!supported) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try root.createDirPath(io, "workspace");
    try root.writeFile(io, .{ .sub_path = "outside", .data = "*\n" });
    const work = try root.openDir(io, "workspace", .{});
    defer work.close(io);
    try work.symLink(io, "../outside", ".gitignore", .{});
    try work.writeFile(io, .{ .sub_path = "normal", .data = "contents" });
    var result = try capture.capture(allocator, io, work, .{});
    defer result.deinit();
    try testing.expectEqual(@as(usize, 2), result.leaves.len);
    try testing.expectEqualStrings("../outside", result.leaves[0].data);
    try testing.expectEqualStrings("contents", result.leaves[1].data);
}

test "POSIX workspace capture refuses risk and resource limits before publishing a partial result" {
    if (!supported) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try root.writeFile(io, .{ .sub_path = "file", .data = "four" });
    try testing.expectError(error.SnapshotLimit, capture.capture(allocator, io, root, .{ .max_file_bytes = 3 }));
    try testing.expectError(error.SnapshotLimit, capture.capture(allocator, io, root, .{ .max_paths = 0 }));
    try testing.expectError(error.SnapshotLimit, capture.capture(allocator, io, root, .{ .max_scanned = 0 }));
    try testing.expectError(error.SnapshotLimit, capture.capture(allocator, io, root, .{ .max_bytes = 3 }));
    try testing.expectError(error.InvalidTrackedPath, capture.capture(allocator, io, root, .{ .tracked_paths = &.{ "dir", "dir/leaf" } }));
    try testing.expectError(error.InvalidTrackedPath, capture.capture(allocator, io, root, .{ .tracked_paths = &.{"dir/../leaf"} }));
    try root.symLink(io, "\xff", "invalid-target", .{});
    try testing.expectError(error.InvalidUtf8SymlinkTarget, capture.capture(allocator, io, root, .{}));
    try root.deleteFile(io, "invalid-target");
    try root.hardLink("file", root, "alias", io, .{});
    try testing.expectError(error.UnsafePath, capture.capture(allocator, io, root, .{}));
    try root.deleteFile(io, "alias");
    if (comptime builtin.os.tag == .linux) {
        const linux = std.os.linux;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(root.handle, "pipe", linux.S.IFIFO | 0o600, 0)));
        try testing.expectError(error.NonRegularFile, capture.capture(allocator, io, root, .{}));
        try root.deleteFile(io, "pipe");
    }
    try root.createDirPath(io, "sub");
    try testing.expectError(error.SnapshotLimit, capture.capture(allocator, io, root, .{ .max_depth = 0 }));

    const Mounted = struct {
        fn stat(_: ?*anyopaque, operation_io: Io, fd: Io.File.Handle, name: ?[]const u8) capture.StatError!capture.Stat {
            const native: capture.StatReader = .{};
            var value = try native.stat(null, operation_io, fd, name);
            if (name) |component| if (std.mem.eql(u8, component, "file")) {
                value.mount +%= 1;
            };
            return value;
        }
    };
    try testing.expectError(error.UnsafePath, capture.capture(allocator, io, root, .{ .metadata = .{ .stat = Mounted.stat } }));
}

test "POSIX workspace capture rejects regular replacement and directory changes" {
    if (!supported) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try root.writeFile(io, .{ .sub_path = "file", .data = "original" });
    const Replacement = struct {
        fn leaf(_: ?*anyopaque, operation_io: Io, folder: Io.Dir, name: []const u8) directory.Error!Io.File {
            folder.rename(name, folder, "former", operation_io) catch return error.ReadFailed;
            folder.writeFile(operation_io, .{ .sub_path = name, .data = "replaced" }) catch return error.ReadFailed;
            const standard: directory.Openers = .{};
            return standard.leaf(null, operation_io, folder, name);
        }
    };
    try testing.expectError(error.WorkspaceChanged, capture.capture(allocator, io, root, .{ .openers = .{ .leaf = Replacement.leaf } }));

    const DirectoryChange = struct {
        fn iterable(_: ?*anyopaque, operation_io: Io, folder: Io.Dir, name: []const u8) directory.Error!Io.Dir {
            const standard: directory.Openers = .{};
            const opened = try standard.iterable_directory(null, operation_io, folder, name);
            errdefer opened.close(operation_io);
            folder.writeFile(operation_io, .{ .sub_path = "new", .data = "arrival" }) catch return error.ReadFailed;
            return opened;
        }
    };
    try testing.expectError(error.WorkspaceChanged, capture.capture(allocator, io, root, .{
        .openers = .{ .iterable_directory = DirectoryChange.iterable },
    }));
}

test "POSIX workspace capture rechecks earlier file observations before returning" {
    if (!supported) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try root.createDirPath(io, "sub");
    try root.writeFile(io, .{ .sub_path = "sub/content", .data = "before" });
    const Change = struct {
        opened: usize = 0,

        fn directoryOp(context: ?*anyopaque, operation_io: Io, folder: Io.Dir, name: []const u8) directory.Error!Io.Dir {
            const change: *@This() = @ptrCast(@alignCast(context orelse return error.ReadFailed));
            const standard: directory.Openers = .{};
            const opened = try standard.directory(null, operation_io, folder, name);
            errdefer opened.close(operation_io);
            change.opened += 1;
            if (change.opened == 2) {
                opened.writeFile(operation_io, .{ .sub_path = "content", .data = "after" }) catch return error.ReadFailed;
            }
            return opened;
        }
    };
    var changing: Change = .{};
    try testing.expectError(error.WorkspaceChanged, capture.capture(allocator, io, root, .{
        .openers = .{ .context = &changing, .directory = Change.directoryOp },
    }));
    try testing.expectEqual(@as(usize, 2), changing.opened);
}
