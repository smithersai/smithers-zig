// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const directory = @import("directory.zig");
const history = @import("reader_index.zig");
const object = @import("object.zig");

test "native index resolves the pinned operation by visible change, hidden commit, or exact workspace" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const association = @embedFile("commit_index/fixtures/wasi-snapshot.association");
    const segment = @embedFile("commit_index/fixtures/wasi-snapshot.segment");
    const operation: object.Id = @splat(7);
    const operation_name = object.hex(operation);
    const segment_name = object.hex(object.blobId(segment));
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const root = temp.dir;
    try root.createDirPath(io, "store");
    try root.createDirPath(io, "op_store");
    try root.createDirPath(io, "index/op_links");
    try root.createDirPath(io, "index/segments");
    try root.writeFile(io, .{ .sub_path = "store/type", .data = "Simple" });
    try root.writeFile(io, .{ .sub_path = "op_store/type", .data = "simple_op_store" });
    try root.writeFile(io, .{ .sub_path = "index/type", .data = "default" });
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    try links.writeFile(io, .{ .sub_path = &operation_name, .data = association });
    try segments.writeFile(io, .{ .sub_path = &segment_name, .data = segment });

    var reader = try directory.Reader.open(io, root, .{});
    defer reader.deinit();
    var indexed = try history.Index.open(allocator, &reader, operation);
    defer indexed.deinit();
    const prior = indexed.segment.entryByPosition(1).?.commit_id;
    const current = indexed.segment.entryByPosition(2).?.commit_id;
    const name = object.hex(prior);
    try std.testing.expectEqual(current, (try indexed.resolve(allocator, io, "@", current, &.{&current})).found);
    try std.testing.expectEqual(current, (try indexed.resolve(allocator, io, "PVKLSTLUNZPP", current, &.{&current})).found);
    try std.testing.expectEqual(prior, (try indexed.resolve(allocator, io, &name, current, &.{&current})).found);
    try std.testing.expectEqual(.hidden, try indexed.resolve(allocator, io, "pvklstlun", current, &.{&object.root_commit}));
    try std.testing.expectEqual(.divergent, try indexed.resolve(allocator, io, "PVKLSTLUNZPP", current, &.{ &prior, &current }));
    try std.testing.expectEqual(.no_match, try indexed.resolve(allocator, io, "nonsense!", current, &.{&current}));

    var changed = segment[0..segment.len].*;
    changed[changed.len - 1] ^= 1;
    try segments.writeFile(io, .{ .sub_path = &segment_name, .data = &changed });
    try std.testing.expectError(error.IndexIdentityMismatch, history.Index.open(allocator, &reader, operation));
}
