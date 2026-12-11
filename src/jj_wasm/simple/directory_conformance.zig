// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const directory = @import("directory.zig");
const object = @import("object.zig");
const testing = std.testing;
const io = testing.io;
const allocator = testing.allocator;
const id: object.Id = @splat(0xab);
const hex = object.hex(id);

fn makeStore(root: std.Io.Dir) !void {
    try root.createDirPath(io, "store");
    try root.createDirPath(io, "op_store");
    try root.writeFile(io, .{ .sub_path = "store/type", .data = "Simple" });
    try root.writeFile(io, .{ .sub_path = "op_store/type", .data = "simple_op_store" });
}

test "SimpleBackend reads fixed typed object paths through pinned verified store directories" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    const cases = [_]struct { kind: directory.Kind, path: []const u8, payload: []const u8 }{
        .{ .kind = .commit, .path = "store/commits", .payload = "commit" },
        .{ .kind = .tree, .path = "store/trees", .payload = "" },
        .{ .kind = .file, .path = "store/files", .payload = "file\x00" },
        .{ .kind = .symlink, .path = "store/symlinks", .payload = "relative-name" },
        .{ .kind = .operation, .path = "op_store/operations", .payload = "operation" },
        .{ .kind = .view, .path = "op_store/views", .payload = "view" },
    };
    for (cases) |case| {
        try root.createDirPath(io, case.path);
        const folder = try root.openDir(io, case.path, .{});
        defer folder.close(io);
        try folder.writeFile(io, .{ .sub_path = &hex, .data = case.payload });
    }
    var reader = try directory.Reader.open(io, root, .{});
    defer reader.deinit();
    for (cases) |case| {
        const bytes = try reader.read(allocator, case.kind, id);
        defer allocator.free(bytes);
        try testing.expectEqualStrings(case.payload, bytes);
    }
    try testing.expectError(error.ObjectNotFound, reader.read(allocator, .tree, @splat(0x12)));
    try testing.expectEqual(@as(u64, 6), (try root.statFile(io, "store/type", .{})).size);
}

test "SimpleBackend store markers are exact and admission refuses linked components" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.writeFile(io, .{ .sub_path = "store/type", .data = "simple" });
    try testing.expectError(error.UnsupportedStore, directory.Reader.open(io, root, .{}));
    try root.writeFile(io, .{ .sub_path = "store/type", .data = "Simple" });
    try root.writeFile(io, .{ .sub_path = "op_store/type", .data = "simple_op_store\n" });
    try testing.expectError(error.UnsupportedStore, directory.Reader.open(io, root, .{}));
    try root.deleteFile(io, "op_store/type");
    try root.writeFile(io, .{ .sub_path = "marker", .data = "simple_op_store" });
    try root.symLink(io, "../marker", "op_store/type", .{});
    try testing.expectError(error.UnsafePath, directory.Reader.open(io, root, .{}));
    try root.rename("store", root, "other-store", io);
    try root.symLink(io, "other-store", "store", .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, directory.Reader.open(io, root, .{}));
}

test "SimpleBackend refuses linked directories and nonregular leaves before reading object bytes" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.createDirPath(io, "other-files");
    try root.symLink(io, "../other-files", "store/files", .{ .is_directory = true });
    try root.createDirPath(io, "store/trees");
    const trees = try root.openDir(io, "store/trees", .{});
    defer trees.close(io);
    try root.writeFile(io, .{ .sub_path = "sample", .data = "fixture" });
    try trees.symLink(io, "../../sample", &hex, .{});
    var reader = try directory.Reader.open(io, root, .{});
    defer reader.deinit();
    try testing.expectError(error.UnsafePath, reader.read(allocator, .file, id));
    try testing.expectError(error.UnsafePath, reader.read(allocator, .tree, id));
    try trees.deleteFile(io, &hex);
    try root.hardLink("sample", trees, &hex, io, .{});
    try testing.expectError(error.UnsafePath, reader.read(allocator, .tree, id));
    try trees.deleteFile(io, &hex);
    if (comptime builtin.os.tag == .linux) {
        const name = hex ++ .{0};
        const linux = std.os.linux;
        const made = linux.mknodat(trees.handle, name[0..hex.len :0].ptr, linux.S.IFIFO | 0o600, 0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(made));
        try testing.expectError(error.NonRegularObject, reader.read(allocator, .tree, id));
    }
}

test "SimpleBackend keeps pinned stores and enforces the exact byte budget" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.createDirPath(io, "store/files");
    const folder = try root.openDir(io, "store/files", .{});
    defer folder.close(io);
    try folder.writeFile(io, .{ .sub_path = &hex, .data = "three" });
    var reader = try directory.Reader.open(io, root, .{ .max_object_bytes = 5 });
    defer reader.deinit();
    try root.rename("store", root, "original", io);
    try root.createDirPath(io, "store/files");
    const replacement = try root.openDir(io, "store/files", .{});
    defer replacement.close(io);
    try replacement.writeFile(io, .{ .sub_path = &hex, .data = "later" });
    const bytes = try reader.read(allocator, .file, id);
    defer allocator.free(bytes);
    try testing.expectEqualStrings("three", bytes);
    try folder.writeFile(io, .{ .sub_path = &hex, .data = "longer" });
    try testing.expectError(error.ObjectTooLarge, reader.read(allocator, .file, id));
}

test "SimpleBackend leaves cancellation and allocation failures typed" {
    const FixtureOpener = struct {
        fn leaf(_: ?*anyopaque, operation_io: std.Io, parent: std.Io.Dir, name: []const u8) directory.Error!std.Io.File {
            if (name.len == hex.len) return error.Canceled;
            const standard: directory.Openers = .{};
            return standard.leaf(standard.context, operation_io, parent, name);
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.createDirPath(io, "store/files");
    const folder = try root.openDir(io, "store/files", .{});
    defer folder.close(io);
    try folder.writeFile(io, .{ .sub_path = &hex, .data = "fixture" });
    var canceled = try directory.Reader.open(io, root, .{ .openers = .{ .leaf = FixtureOpener.leaf } });
    defer canceled.deinit();
    try testing.expectError(error.Canceled, canceled.read(allocator, .file, id));
    var standard = try directory.Reader.open(io, root, .{});
    defer standard.deinit();
    var failing = testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, standard.read(failing.allocator(), .file, id));
    const recovered = try standard.read(allocator, .file, id);
    defer allocator.free(recovered);
    try testing.expectEqualStrings("fixture", recovered);
}
