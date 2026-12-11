// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const directory = @import("directory.zig");
const golden = @import("repository_golden.zig");
const object = @import("object.zig");
const op_store = @import("op_store.zig");
const publication = @import("publication.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;

const folders = [_][]const u8{
    "store/files",    "store/trees",         "store/commits",
    "store/symlinks", "op_store/operations", "op_store/views",
};

fn makeStore(root: Dir) !void {
    for (folders) |path| try root.createDirPath(io, path);
    try root.writeFile(io, .{ .sub_path = "store/type", .data = "Simple" });
    try root.writeFile(io, .{ .sub_path = "op_store/type", .data = "simple_op_store" });
}

fn countObjects(root: Dir, path: []const u8, count: usize) !void {
    const dir = try root.openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    var found: usize = 0;
    while (try it.next(io)) |entry| {
        try testing.expectEqual(Io.File.Kind.file, entry.kind);
        _ = try object.parseId(entry.name);
        found += 1;
    }
    try testing.expectEqual(count, found);
}

test "SimpleBackend publication accepts every pinned object kind and reuses the identical bytes" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    var reader = try directory.Reader.open(io, root, .{});
    defer reader.deinit();
    for (golden.rows) |row| {
        var scratch: [512]u8 = undefined;
        const wire = try std.fmt.hexToBytes(&scratch, row.wire);
        const id = try object.parseId(row.id);
        try testing.expectEqual(.created, try publication.publish(allocator, io, root, row.kind, id, wire, .{}));
        try testing.expectEqual(.reused, try publication.publish(allocator, io, root, row.kind, id, wire, .{}));
        const bytes = try reader.read(allocator, row.kind, id);
        defer allocator.free(bytes);
        try testing.expectEqualSlices(u8, wire, bytes);
    }
    const target = "relative-dir/example.txt";
    const id = object.blobId(target);
    try testing.expectEqual(.created, try publication.publish(allocator, io, root, .symlink, id, target, .{}));
    const bytes = try reader.read(allocator, .symlink, id);
    defer allocator.free(bytes);
    try testing.expectEqualStrings(target, bytes);
    for (folders) |path| try countObjects(root, path, 1);
}

test "SimpleBackend publication refuses an invalid identity and retains the first exact encoding" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    try testing.expectError(error.ObjectIdentityMismatch, publication.publish(
        allocator,
        io,
        root,
        .file,
        object.blobId("different"),
        "sample",
        .{},
    ));
    try testing.expectError(error.InvalidObject, publication.publish(
        allocator,
        io,
        root,
        .symlink,
        object.blobId("\xff"),
        "\xff",
        .{},
    ));
    try testing.expectError(error.VirtualObject, publication.publish(allocator, io, root, .commit, object.root_commit, "", .{}));
    try testing.expectError(error.VirtualObject, publication.publish(allocator, io, root, .operation, op_store.root_operation_id, "", .{}));
    try testing.expectError(error.VirtualObject, publication.publish(allocator, io, root, .view, op_store.root_view_id, "", .{}));
    for (folders) |path| try countObjects(root, path, 0);
    // The decoded empty tree and its content hash are the same with unknown field 3.
    var tree = try object.readTree(allocator, object.empty_tree, "\x18\x00");
    defer tree.deinit();
    try testing.expectEqual(.created, try publication.publish(allocator, io, root, .tree, object.empty_tree, "", .{}));
    try testing.expectError(error.ObjectCollision, publication.publish(allocator, io, root, .tree, object.empty_tree, "\x18\x00", .{}));
    try testing.expectEqual(.reused, try publication.publish(allocator, io, root, .tree, object.empty_tree, "", .{}));
    try countObjects(root, "store/trees", 1);
}

test "SimpleBackend publication refuses linked and nonregular leaves and directories" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    const contents = "sample";
    const id = object.blobId(contents);
    const hex = object.hex(id);
    try root.writeFile(io, .{ .sub_path = "outside", .data = contents });
    const files = try root.openDir(io, "store/files", .{});
    defer files.close(io);
    try files.symLink(io, "../../outside", &hex, .{});
    try testing.expectError(error.UnsafePath, publication.publish(allocator, io, root, .file, id, contents, .{}));
    try files.deleteFile(io, &hex);
    try root.hardLink("outside", files, &hex, io, .{});
    try testing.expectError(error.UnsafePath, publication.publish(allocator, io, root, .file, id, contents, .{}));
    try files.deleteFile(io, &hex);
    try files.createDir(io, &hex, .default_dir);
    try testing.expectError(error.NonRegularObject, publication.publish(allocator, io, root, .file, id, contents, .{}));
    try files.deleteDir(io, &hex);
    if (comptime builtin.os.tag == .linux) {
        const name = hex ++ .{0};
        const linux = std.os.linux;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(files.handle, name[0..hex.len :0].ptr, linux.S.IFIFO | 0o600, 0)));
        try testing.expectError(error.NonRegularObject, publication.publish(allocator, io, root, .file, id, contents, .{}));
        try files.deleteFile(io, &hex);
    }
    try root.rename("store/files", root, "other-files", io);
    try root.symLink(io, "../other-files", "store/files", .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, publication.publish(allocator, io, root, .file, id, contents, .{}));
    try countObjects(root, "other-files", 0);
    const retained = try root.readFileAlloc(io, "outside", allocator, .limited(contents.len + 1));
    defer allocator.free(retained);
    try testing.expectEqualStrings(contents, retained);
}

test "SimpleBackend publication handles two concurrent winners and losers without clobbering" {
    if (comptime !native) return error.SkipZigTest;
    const Gate = struct {
        count: std.atomic.Value(u8) = .init(0),
        first: Io.Event = .unset,
        both: Io.Event = .unset,

        fn next(ctx: ?*anyopaque, operation_io: Io) Io.RandomSecureError![16]u8 {
            const gate: *@This() = @ptrCast(@alignCast(ctx.?));
            const order = gate.count.fetchAdd(1, .acq_rel);
            if (order == 0) {
                gate.first.set(operation_io);
                try gate.both.wait(operation_io);
            } else {
                gate.both.set(operation_io);
            }
            return @splat(order);
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    var gate: Gate = .{};
    const contents = "simultaneous";
    const id = object.blobId(contents);
    const options: publication.Options = .{ .names = .{ .context = &gate, .next = Gate.next } };
    var left = try io.concurrent(publication.publish, .{ allocator, io, root, .file, id, contents, options });
    defer if (left.any_future != null) {
        if (left.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.warn("concurrent publication ended with {s}", .{@errorName(err)});
        }
    };
    try gate.first.wait(io);
    const right_result = try publication.publish(allocator, io, root, .file, id, contents, options);
    const left_result = try left.await(io);
    try testing.expect(left_result != right_result);
    try testing.expectEqual(@as(u8, 2), gate.count.load(.acquire));
    try countObjects(root, "store/files", 1);
}

test "SimpleBackend publication exposes unsupported atomic rename and recoverable directory sync failure" {
    if (comptime !native) return error.SkipZigTest;
    const Failures = struct {
        fn rename(_: ?*anyopaque, _: Io, _: Dir, _: Dir, _: *const [128]u8) Dir.RenamePreserveError!void {
            return error.OperationUnsupported;
        }

        fn sync(_: ?*anyopaque, _: Io, _: Dir) publication.Error!void {
            return error.DirectorySyncFailed;
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root);
    const contents = "durable";
    const id = object.blobId(contents);
    try testing.expectError(error.OperationUnsupported, publication.publish(allocator, io, root, .file, id, contents, .{
        .rename_exclusive = .{ .rename = Failures.rename },
    }));
    try countObjects(root, "store/files", 0);
    try testing.expectError(error.DirectorySyncFailed, publication.publish(allocator, io, root, .file, id, contents, .{
        .directory_sync = .{ .sync = Failures.sync },
    }));
    try testing.expectEqual(.reused, try publication.publish(allocator, io, root, .file, id, contents, .{}));
    try countObjects(root, "store/files", 1);
}
