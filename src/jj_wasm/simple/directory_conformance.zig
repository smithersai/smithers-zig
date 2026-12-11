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

test "SimpleOpHeadsStore lists sorted typed IDs and the explicit virtual root from names alone" {
    const IgnoreHeadLeaves = struct {
        fn leaf(_: ?*anyopaque, operation_io: std.Io, folder: std.Io.Dir, name: []const u8) directory.Error!std.Io.File {
            if (!std.mem.eql(u8, name, "type")) return error.ReadFailed;
            const standard: directory.Openers = .{};
            return standard.leaf(standard.context, operation_io, folder, name);
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.createDirPath(io, "op_heads/heads");
    try root.writeFile(io, .{ .sub_path = "op_heads/type", .data = "simple_op_heads_store" });
    const heads_dir = try root.openDir(io, "op_heads/heads", .{});
    defer heads_dir.close(io);
    try heads_dir.writeFile(io, .{ .sub_path = "lock", .data = "unrelated fixture" });
    const older: directory.Id = @splat(0x11);
    const newer: directory.Id = @splat(0x33);
    const virtual_root: directory.Id = @splat(0);
    // Content and entry kind do not participate in the upstream head list.
    try heads_dir.writeFile(io, .{ .sub_path = &object.hex(newer), .data = "ignored" });
    try heads_dir.writeFile(io, .{ .sub_path = &object.hex(virtual_root), .data = "" });
    try heads_dir.symLink(io, "unused", &object.hex(older), .{});
    const repo = try root.openDir(io, ".", .{});
    const opened = directory.Reader.open(io, repo, .{ .openers = .{ .leaf = IgnoreHeadLeaves.leaf } });
    repo.close(io);
    var reader = try opened;
    defer reader.deinit();
    const heads = try reader.readOperationHeads(allocator);
    defer allocator.free(heads);
    try testing.expectEqualSlices(directory.Id, &.{ virtual_root, older, newer }, heads);
}

test "SimpleOpHeadsStore validates its marker and refuses corrupt or empty head results" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.createDirPath(io, "op_heads/heads");
    try root.writeFile(io, .{ .sub_path = "op_heads/type", .data = "wrong" });
    var reader = try directory.Reader.open(io, root, .{ .max_head_entries = 2 });
    defer reader.deinit();
    try testing.expectError(error.UnsupportedStore, reader.readOperationHeads(allocator));
    try root.writeFile(io, .{ .sub_path = "op_heads/type", .data = "simple_op_heads_store" });
    try root.writeFile(io, .{ .sub_path = "op_heads/heads/lock", .data = "" });
    try testing.expectError(error.NoOperationHeads, reader.readOperationHeads(allocator));
    try root.writeFile(io, .{ .sub_path = "op_heads/heads/aa", .data = "" });
    try testing.expectError(error.InvalidOperationHead, reader.readOperationHeads(allocator));
    try root.deleteFile(io, "op_heads/heads/aa");
    try root.writeFile(io, .{ .sub_path = "op_heads/heads/fixture", .data = "" });
    try root.writeFile(io, .{ .sub_path = "op_heads/heads/ignored", .data = "" });
    try testing.expectError(error.OperationHeadsLimit, reader.readOperationHeads(allocator));
    try root.rename("op_heads/heads", root, "op_heads/alternate", io);
    try root.symLink(io, "alternate", "op_heads/heads", .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, reader.readOperationHeads(allocator));
}

test "DefaultIndexStore reads typed op links and commit segments with independent byte limits" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.createDirPath(io, "index/op_links");
    try root.createDirPath(io, "index/segments");
    try root.writeFile(io, .{ .sub_path = "index/type", .data = "default" });
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    try links.writeFile(io, .{ .sub_path = &hex, .data = "link" });
    try segments.writeFile(io, .{ .sub_path = &hex, .data = "segment" });
    var reader = try directory.Reader.open(io, root, .{ .max_object_bytes = 4, .max_segment_bytes = 7 });
    defer reader.deinit();
    const link = try reader.readIndexLink(allocator, id);
    defer allocator.free(link);
    try testing.expectEqualStrings("link", link);
    const segment = try reader.readIndexSegment(allocator, id);
    defer allocator.free(segment);
    try testing.expectEqualStrings("segment", segment);
    try testing.expectError(error.ObjectNotFound, reader.readIndexSegment(allocator, @splat(0xcc)));
    try links.writeFile(io, .{ .sub_path = &hex, .data = "longer" });
    try testing.expectError(error.ObjectTooLarge, reader.readIndexLink(allocator, id));
    try segments.writeFile(io, .{ .sub_path = &hex, .data = "too long" });
    try testing.expectError(error.ObjectTooLarge, reader.readIndexSegment(allocator, id));
    try root.writeFile(io, .{ .sub_path = "index/type", .data = "default\n" });
    try testing.expectError(error.UnsupportedStore, reader.readIndexLink(allocator, id));
    try testing.expectError(error.UnsupportedStore, reader.readIndexSegment(allocator, id));
}

test "SimpleOpStore bounds operation prefixes and includes the virtual root" {
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try root.createDirPath(io, "op_store/operations");
    const ops = try root.openDir(io, "op_store/operations", .{});
    defer ops.close(io);
    const first: object.Id = @splat(0x9a);
    const second: object.Id = @splat(0x9b);
    const first_name = object.hex(first);
    const second_name = object.hex(second);
    const zero_name = object.hex(object.root_commit);
    try ops.writeFile(io, .{ .sub_path = &first_name, .data = "sample" });
    try ops.writeFile(io, .{ .sub_path = &second_name, .data = "sample" });

    var reader = try directory.Reader.open(io, root, .{});
    defer reader.deinit();
    try testing.expectEqual(object.root_commit, (try reader.resolveOperationPrefix(&zero_name, 0)).found);
    try testing.expectEqual(object.root_commit, (try reader.resolveOperationPrefix("0", 100)).found);
    try testing.expectEqual(first, (try reader.resolveOperationPrefix(&first_name, 0)).found);
    try testing.expectEqual(first, (try reader.resolveOperationPrefix("9a", 100)).found);
    try testing.expect((try reader.resolveOperationPrefix("9", 100)) == .ambiguous);
    try testing.expect((try reader.resolveOperationPrefix("f", 100)) == .no_match);
    try testing.expectError(error.OperationLookupLimit, reader.resolveOperationPrefix("9a", 0));
    try testing.expectError(error.InvalidOperationPrefix, reader.resolveOperationPrefix("9A", 100));
}
