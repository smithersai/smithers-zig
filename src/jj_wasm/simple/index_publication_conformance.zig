// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const index = @import("commit_index.zig");
const index_append = @import("index_append.zig");
const publication = @import("publication.zig");
const object = @import("object.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;
const base_wire = @embedFile("commit_index/fixtures/wasi-snapshot.segment");
const operation_id: object.Id = @splat(0x72);
const operation_name = object.hex(operation_id);
const commit_id: object.Id = @splat(0x56);
const change_id: object.ChangeId = @splat(0x51);

fn makeStore(root: Dir, base_id: object.Id, bytes: []const u8) !void {
    try root.createDirPath(io, "index/segments");
    try root.createDirPath(io, "index/op_links");
    try root.writeFile(io, .{ .sub_path = "index/type", .data = "default" });
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    try segments.writeFile(io, .{ .sub_path = &object.hex(base_id), .data = bytes });
}

test "DefaultIndexStore publication syncs the proven segment before exposing its operation link" {
    if (comptime !native) return error.SkipZigTest;
    const SyncOrder = struct {
        segments: Dir,
        links: Dir,
        segment_name: [128]u8,
        count: u8 = 0,

        fn sync(context: ?*anyopaque, operation_io: Io, folder: Dir) publication.Error!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            const publishing = try folder.stat(operation_io);
            const segments = try state.segments.stat(operation_io);
            const links = try state.links.stat(operation_io);
            _ = try state.segments.statFile(operation_io, &state.segment_name, .{});
            switch (state.count) {
                0 => {
                    if (publishing.inode != segments.inode) return error.DirectorySyncFailed;
                    if (state.links.statFile(operation_io, &operation_name, .{})) |_| {
                        return error.DirectorySyncFailed;
                    } else |err| switch (err) {
                        error.FileNotFound => {},
                        else => |other| return other,
                    }
                },
                1 => {
                    if (publishing.inode != links.inode) return error.DirectorySyncFailed;
                    _ = try state.links.statFile(operation_io, &operation_name, .{});
                },
                else => return error.DirectorySyncFailed,
            }
            state.count += 1;
            const standard: publication.SyncDirectory = .{};
            try standard.sync(standard.context, operation_io, folder);
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    const base = try index.decode(base_wire, null, null);
    try makeStore(root, base.id, base_wire);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);
    var prepared = try index_append.build(allocator, &base, commit_id, change_id, &.{0});
    defer prepared.deinit();
    var order: SyncOrder = .{ .segments = segments, .links = links, .segment_name = object.hex(prepared.segment_id) };
    try testing.expectEqual(
        publication.IndexResult{ .segment = .created, .link = .created },
        try publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{
            .directory_sync = .{ .context = &order, .sync = SyncOrder.sync },
        }),
    );
    try testing.expectEqual(@as(u8, 2), order.count);
    try testing.expectEqual(
        publication.IndexResult{ .segment = .reused, .link = .reused },
        try publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}),
    );
    const persisted_link = try links.readFileAlloc(io, &operation_name, allocator, .limited(67));
    defer allocator.free(persisted_link);
    var link = try index.decodeAssociation(allocator, persisted_link);
    defer link.deinit(allocator);
    const persisted_segment = try segments.readFileAlloc(io, &object.hex(link.commit_segment_id), allocator, .limited(index.max_segment_bytes));
    defer allocator.free(persisted_segment);
    const current = try index.decode(persisted_segment, &base, link.commit_segment_id);
    try testing.expectEqualSlices(u8, prepared.segment_bytes.?, persisted_segment);
    try testing.expectEqual(prepared.position, current.entryById(commit_id).?.position);
    var already_indexed = try index_append.build(allocator, &current, commit_id, change_id, &.{0});
    defer already_indexed.deinit();
    try testing.expectEqual(null, already_indexed.segment_bytes);
    try testing.expectEqual(
        publication.IndexResult{ .segment = .reused, .link = .created },
        try publication.publishIndex(allocator, io, root, &current, @splat(0x74), &already_indexed, .{}),
    );
}

test "DefaultIndexStore publication recovers after an interrupted segment directory sync" {
    if (comptime !native) return error.SkipZigTest;
    const Failure = struct {
        fn sync(_: ?*anyopaque, _: Io, _: Dir) publication.Error!void {
            return error.DirectorySyncFailed;
        }
    };
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    const base = try index.decode(base_wire, null, null);
    try makeStore(root, base.id, base_wire);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);
    var prepared = try index_append.build(allocator, &base, commit_id, change_id, &.{0});
    defer prepared.deinit();
    try testing.expectError(error.DirectorySyncFailed, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{
        .directory_sync = .{ .sync = Failure.sync },
    }));
    const persisted = try segments.statFile(io, &object.hex(prepared.segment_id), .{});
    try testing.expectEqual(prepared.segment_bytes.?.len, persisted.size);
    try testing.expectError(error.FileNotFound, links.statFile(io, &operation_name, .{}));
    try testing.expectEqual(
        publication.IndexResult{ .segment = .reused, .link = .created },
        try publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}),
    );
}

test "DefaultIndexStore publication refuses incomplete or corrupted persisted ancestry" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    const base = try index.decode(base_wire, null, null);
    try makeStore(root, base.id, base_wire);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);
    var first = try index_append.build(allocator, &base, commit_id, change_id, &.{0});
    defer first.deinit();
    const current = try index.decode(first.segment_bytes.?, &base, first.segment_id);
    try segments.writeFile(io, .{ .sub_path = &object.hex(first.segment_id), .data = first.segment_bytes.? });
    var prepared = try index_append.build(allocator, &current, @splat(0x93), change_id, &.{first.position});
    defer prepared.deinit();
    try segments.deleteFile(io, &object.hex(base.id));
    try testing.expectError(error.ObjectNotFound, publication.publishIndex(allocator, io, root, &current, operation_id, &prepared, .{}));
    var corrupt = base_wire.*;
    corrupt[8] ^= 1;
    try segments.writeFile(io, .{ .sub_path = &object.hex(base.id), .data = &corrupt });
    try testing.expectError(error.IndexIdentityMismatch, publication.publishIndex(allocator, io, root, &current, operation_id, &prepared, .{}));
    const sparse = try segments.openFile(io, &object.hex(base.id), .{ .mode = .write_only });
    defer sparse.close(io);
    try sparse.setLength(io, index.max_segment_bytes - 1);
    try testing.expectError(error.IndexLimit, publication.publishIndex(allocator, io, root, &current, operation_id, &prepared, .{}));
    try testing.expectError(error.FileNotFound, segments.statFile(io, &object.hex(prepared.segment_id), .{}));
    try testing.expectError(error.FileNotFound, links.statFile(io, &operation_name, .{}));
}

test "DefaultIndexStore publication rejects mismatching associations and linked paths before writing" {
    if (comptime !native) return error.SkipZigTest;
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    const base = try index.decode(base_wire, null, null);
    try makeStore(root, base.id, base_wire);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);
    var prepared = try index_append.build(allocator, &base, commit_id, change_id, &.{0});
    defer prepared.deinit();
    prepared.association_bytes[2] ^= 1;
    try testing.expectError(error.IndexIdentityMismatch, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}));
    prepared.association_bytes[2] ^= 1;
    prepared.position += 1;
    try testing.expectError(error.InvalidIndex, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}));
    prepared.position -= 1;
    try links.writeFile(io, .{ .sub_path = &operation_name, .data = "existing association" });
    try testing.expectError(error.ObjectCollision, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}));
    const original = try links.readFileAlloc(io, &operation_name, allocator, .limited(24));
    defer allocator.free(original);
    try testing.expectEqualStrings("existing association", original);
    try links.deleteFile(io, &operation_name);
    try links.symLink(io, "../type", &operation_name, .{});
    try testing.expectError(error.UnsafePath, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}));
    try links.deleteFile(io, &operation_name);
    try root.writeFile(io, .{ .sub_path = "index/type", .data = "other" });
    try testing.expectError(error.UnsupportedStore, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}));
    try root.writeFile(io, .{ .sub_path = "index/type", .data = "default" });
    try root.rename("index/op_links", root, "outside-links", io);
    try root.symLink(io, "../outside-links", "index/op_links", .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}));
    try testing.expectError(error.FileNotFound, links.statFile(io, &operation_name, .{}));
    try testing.expectError(error.FileNotFound, segments.statFile(io, &object.hex(prepared.segment_id), .{}));
}

test "DefaultIndexStore publication verifies every prior row in a full compacted append" {
    if (comptime !native) return error.SkipZigTest;
    const missing = std.math.maxInt(u32);
    const branch: object.Id = @splat(0x11);
    const merge: object.Id = @splat(0x22);
    const branch_change: object.ChangeId = @splat(0x31);
    const merge_change: object.ChangeId = @splat(0x42);
    const old_graph = words(&.{ 0, missing, missing, 0 }) ++ object.root_commit ++
        words(&.{ 1, 0, missing, 1 }) ++ branch ++
        words(&.{ 2, 1, 0, 2 }) ++ merge;
    const old_changes = @as(object.ChangeId, @splat(0)) ++ branch_change ++ merge_change;
    const old = words(&.{ index.version, 0, 3, 3, 0, 0 }) ++ old_graph ++ words(&.{ 0, 1, 2 }) ++
        old_changes ++ words(&.{ 0, 1, 2 });
    const full = words(&.{ index.version, 0, 4, 4, 0, 0 }) ++ old_graph ++ words(&.{ 3, 2, missing, 3 }) ++
        commit_id ++ words(&.{ 0, 1, 2, 3 }) ++ old_changes ++ change_id ++ words(&.{ 0, 1, 2, 3 });
    const base = try index.decode(&old, null, null);
    var fixture = testing.tmpDir(.{});
    defer fixture.cleanup();
    const root = fixture.dir;
    try makeStore(root, base.id, &old);
    const segments = try root.openDir(io, "index/segments", .{});
    defer segments.close(io);
    const links = try root.openDir(io, "index/op_links", .{});
    defer links.close(io);

    const bytes = try allocator.dupe(u8, &full);
    const valid_id = object.blobId(bytes);
    var prepared: index_append.OwnedAppend = .{
        .allocator = allocator,
        .segment_id = valid_id,
        .segment_bytes = bytes,
        .association_bytes = [2]u8{ 0x0a, 64 } ++ valid_id,
        .position = 3,
    };
    defer prepared.deinit();
    // Reverse the merge's parents in a structurally valid compaction.
    @memcpy(bytes[188..196], &words(&.{ 0, 1 }));
    const wrong_id = object.blobId(bytes);
    const wrong = try index.decode(bytes, null, wrong_id);
    try testing.expectEqual(@as(?u32, 0), wrong.entryById(merge).?.parents.at(0));
    prepared.segment_id = wrong_id;
    prepared.association_bytes = [2]u8{ 0x0a, 64 } ++ wrong_id;
    try testing.expectError(error.InvalidIndex, publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}));
    try testing.expectError(error.FileNotFound, segments.statFile(io, &object.hex(wrong_id), .{}));
    try testing.expectError(error.FileNotFound, links.statFile(io, &operation_name, .{}));

    @memcpy(bytes, &full);
    prepared.segment_id = valid_id;
    prepared.association_bytes = [2]u8{ 0x0a, 64 } ++ valid_id;
    try testing.expectEqual(
        publication.IndexResult{ .segment = .created, .link = .created },
        try publication.publishIndex(allocator, io, root, &base, operation_id, &prepared, .{}),
    );
    const persisted = try segments.readFileAlloc(io, &object.hex(valid_id), allocator, .limited(index.max_segment_bytes));
    defer allocator.free(persisted);
    const compacted = try index.decode(persisted, null, valid_id);
    try testing.expectEqual(@as(u32, 4), compacted.numCommits());
    try testing.expectEqual(@as(?u32, 1), compacted.entryById(merge).?.parents.at(0));
    try testing.expectEqual(@as(u32, 3), compacted.entryById(commit_id).?.generation);
}

fn words(comptime values: []const u32) [4 * values.len]u8 {
    var bytes: [4 * values.len]u8 = undefined;
    for (values, 0..) |value, offset| std.mem.writeInt(u32, bytes[4 * offset ..][0..4], value, .little);
    return bytes;
}
