// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const checkout = @import("checkout_plan.zig");
const object = @import("object.zig");
const storage = @import("store.zig");
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Id = object.Id;

const Memory = struct {
    arena: std.heap.ArenaAllocator,
    objects: std.ArrayList(Row) = .empty,
    reads: usize = 0,

    const Row = struct { kind: object.Kind, id: Id, bytes: []const u8 };

    fn init() Memory {
        return .{ .arena = .init(allocator) };
    }

    fn deinit(memory: *Memory) void {
        memory.arena.deinit();
    }

    fn tree(memory: *Memory, entries: []const object.Entry) !Id {
        const value: object.Tree = .{ .entries = entries };
        const id = try value.contentHash();
        const bytes = try object.encodeTree(memory.arena.allocator(), value);
        try memory.objects.append(memory.arena.allocator(), .{ .kind = .tree, .id = id, .bytes = bytes });
        return id;
    }

    fn objectValue(memory: *Memory, kind: object.Kind, bytes: []const u8) !object.TreeValue {
        const id = object.blobId(bytes);
        try memory.objects.append(memory.arena.allocator(), .{ .kind = kind, .id = id, .bytes = bytes });
        return switch (kind) {
            .file => .{ .file = .{ .id = id } },
            .symlink => .{ .symlink = id },
            else => error.InvalidObject,
        };
    }

    fn provider(memory: *Memory) storage.Store {
        return .{ .source = .{ .context = memory, .read = read } };
    }

    fn read(context: ?*anyopaque, owner: Allocator, _: Io, kind: object.Kind, id: Id) storage.ReadError![]u8 {
        const memory: *Memory = @ptrCast(@alignCast(context.?));
        memory.reads += 1;
        for (memory.objects.items) |entry| {
            if (entry.kind == kind and std.mem.eql(u8, &entry.id, &id)) return owner.dupe(u8, entry.bytes);
        }
        return error.ObjectNotFound;
    }
};

test "checkout removes descendant files and directories before replacement and emits the next sibling afterward" {
    var backing = Memory.init();
    defer backing.deinit();
    const old = try backing.objectValue(.file, "old\n");
    const new = try backing.objectValue(.file, "new\n");
    const dir_2 = try backing.tree(&.{.{ .name = "z", .value = old }});
    const dir_1 = try backing.tree(&.{
        .{ .name = "f", .value = old },
        .{ .name = "sub", .value = .{ .tree = dir_2 } },
    });
    const dir_added = try backing.tree(&.{.{ .name = "leaf", .value = new }});
    const unchanged: object.TreeValue = .{ .tree = @splat(39) };
    const before = try backing.tree(&.{
        .{ .name = "a", .value = .{ .tree = dir_1 } },
        .{ .name = "b", .value = old },
        .{ .name = "z-unevaluated", .value = unchanged },
    });
    const after = try backing.tree(&.{
        .{ .name = "a", .value = new },
        .{ .name = "a-", .value = new },
        .{ .name = "b", .value = .{ .tree = dir_added } },
        .{ .name = "z-unevaluated", .value = unchanged },
    });
    var planned = try checkout.plan(allocator, io, backing.provider(), &.{before}, &.{after});
    defer planned.deinit();
    const expected = [_]struct { path: []const u8, operation: std.meta.Tag(checkout.Operation) }{
        .{ .path = "a/f", .operation = .delete },
        .{ .path = "a/sub/z", .operation = .delete },
        .{ .path = "a/sub", .operation = .delete_directory },
        .{ .path = "a", .operation = .delete_directory },
        .{ .path = "a", .operation = .create },
        .{ .path = "a-", .operation = .create },
        .{ .path = "b", .operation = .delete },
        .{ .path = "b", .operation = .create_directory },
        .{ .path = "b/leaf", .operation = .create },
    };
    try testing.expectEqual(expected.len, planned.actions.len);
    for (expected, planned.actions) |wanted, got| {
        try testing.expectEqualStrings(wanted.path, got.path);
        try testing.expectEqualStrings(wanted.path, got.posix_path);
        try testing.expectEqual(wanted.operation, std.meta.activeTag(got.operation));
    }
    try testing.expectEqual(checkout.Stats{ .added_files = 3, .removed_files = 3 }, planned.stats);
    try testing.expectEqual(dir_2, planned.actions[2].operation.delete_directory);
    try testing.expectEqual(dir_1, planned.actions[3].operation.delete_directory);
    try testing.expectEqual(dir_added, planned.actions[7].operation.create_directory);
    try testing.expectEqual(old.file.id, planned.actions[0].operation.delete.id);
    try testing.expectEqualStrings("new\n", planned.actions[8].operation.create.value.file.bytes);
}

test "checkout exposes raw POSIX byte names and preserves modes, copy identity and literal symlink targets" {
    var backing = Memory.init();
    defer backing.deinit();
    const bytes = "#!/bin/sh\n";
    const file = try backing.objectValue(.file, bytes);
    var executable = file;
    executable.file.executable = true;
    executable.file.copy_id = "file history";
    const symlink = try backing.objectValue(.symlink, "../relative-target");
    const target = try backing.objectValue(.symlink, "/absolute-target");
    const before = try backing.tree(&.{
        .{ .name = "docs\x00FF", .value = file },
        .{ .name = "link", .value = symlink },
    });
    const after = try backing.tree(&.{
        .{ .name = "docs\x00FF", .value = executable },
        .{ .name = "link", .value = target },
        .{ .name = "posix\\name", .value = file },
    });
    var planned = try checkout.plan(allocator, io, backing.provider(), &.{before}, &.{after});
    defer planned.deinit();
    try testing.expectEqual(checkout.Stats{ .added_files = 1, .updated_files = 2 }, planned.stats);
    try testing.expectEqual(@as(usize, 3), planned.actions.len);
    const mode = planned.actions[0];
    try testing.expectEqualSlices(u8, "docs\x00FF", mode.path);
    try testing.expectEqualSlices(u8, "docs\xff", mode.posix_path);
    try testing.expectEqual(file.file.id, mode.operation.replace.before.id);
    try testing.expectEqual(file.file.id, mode.operation.replace.after.id);
    try testing.expect(!mode.operation.replace.before.value.file.executable);
    try testing.expect(mode.operation.replace.after.value.file.executable);
    try testing.expectEqualStrings(bytes, mode.operation.replace.after.value.file.bytes);
    try testing.expectEqualStrings("file history", mode.operation.replace.after.value.file.copy_id);
    try testing.expectEqualStrings("../relative-target", planned.actions[1].operation.replace.before.value.symlink);
    try testing.expectEqualStrings("/absolute-target", planned.actions[1].operation.replace.after.value.symlink);
    try testing.expectEqualStrings("posix\\name", planned.actions[2].posix_path);
}

test "virtual empty directory entries do not produce physical directory actions" {
    var backing = Memory.init();
    defer backing.deinit();
    const file = try backing.objectValue(.file, "data");
    const nested_empty = try backing.tree(&.{.{ .name = "y", .value = .{ .tree = object.empty_tree } }});
    const before = try backing.tree(&.{.{ .name = "a", .value = .{ .tree = object.empty_tree } }});
    const filled = try backing.tree(&.{.{ .name = "file", .value = file }});
    const after = try backing.tree(&.{
        .{ .name = "a", .value = .{ .tree = filled } },
        .{ .name = "b", .value = .{ .tree = nested_empty } },
    });
    var create = try checkout.plan(allocator, io, backing.provider(), &.{before}, &.{after});
    defer create.deinit();
    try testing.expectEqual(@as(usize, 2), create.actions.len);
    try testing.expectEqual(filled, create.actions[0].operation.create_directory);
    try testing.expectEqualStrings("a/file", create.actions[1].path);
    var remove = try checkout.plan(allocator, io, backing.provider(), &.{after}, &.{before});
    defer remove.deinit();
    try testing.expectEqual(@as(usize, 2), remove.actions.len);
    try testing.expectEqualStrings("a/file", remove.actions[0].path);
    try testing.expectEqual(filled, remove.actions[1].operation.delete_directory);
}

test "checkout rejects reserved components even inside nested trees and disallows invalid names" {
    var backing = Memory.init();
    defer backing.deinit();
    const file = try backing.objectValue(.file, "data");
    const malicious = try backing.tree(&.{.{ .name = ".GiT", .value = file }});
    const nested = try backing.tree(&.{.{ .name = "ordinary", .value = .{ .tree = malicious } }});
    try testing.expectError(error.ReservedPathComponent, checkout.plan(allocator, io, backing.provider(), &.{object.empty_tree}, &.{nested}));
    const reserved = try backing.tree(&.{.{ .name = ".JJ", .value = file }});
    try testing.expectError(error.ReservedPathComponent, checkout.plan(allocator, io, backing.provider(), &.{reserved}, &.{object.empty_tree}));
    for ([_][]const u8{ ".", "..", &@as([256]u8, @splat('a')) }) |name| {
        const root = try backing.tree(&.{.{ .name = name, .value = file }});
        try testing.expectError(error.InvalidRepoPath, checkout.plan(allocator, io, backing.provider(), &.{object.empty_tree}, &.{root}));
    }
}

test "checkout verifies resolved tree IDs, blob identities and symlink material" {
    var backing = Memory.init();
    defer backing.deinit();
    const directory = try backing.tree(&.{});
    try testing.expectError(error.UnresolvedTree, checkout.plan(allocator, io, backing.provider(), &.{ directory, directory, directory }, &.{directory}));
    try testing.expectEqual(@as(usize, 0), backing.reads);
    try testing.expectError(error.ObjectNotFound, checkout.plan(allocator, io, backing.provider(), &.{@splat(19)}, &.{@splat(19)}));
    const bad_file = try backing.objectValue(.file, "before corruption");
    backing.objects.items[backing.objects.items.len - 1].bytes = "corrupted by fixture";
    const bad = try backing.tree(&.{.{ .name = "f", .value = bad_file }});
    try testing.expectError(error.ObjectIdentityMismatch, checkout.plan(allocator, io, backing.provider(), &.{bad}, &.{directory}));
    for ([_][]const u8{ "", "a\x00b", "\xff", &@as([4096]u8, @splat('x')) }) |invalid| {
        const symlink = try backing.objectValue(.symlink, invalid);
        const root = try backing.tree(&.{.{ .name = "link", .value = symlink }});
        try testing.expectError(error.InvalidSymlinkTarget, checkout.plan(allocator, io, backing.provider(), &.{directory}, &.{root}));
    }
}

test "checkout limits shared work, paths and bytes with typed errors and releases failed allocations" {
    var backing = Memory.init();
    defer backing.deinit();
    const file = try backing.objectValue(.file, "compared bytes");
    const child = try backing.tree(&.{.{ .name = "leaf", .value = file }});
    const root = try backing.tree(&.{.{ .name = "folder", .value = .{ .tree = child } }});
    var limited = backing.provider();
    limited.limits.entries = 1;
    try testing.expectError(error.TraversalLimit, checkout.plan(allocator, io, limited, &.{root}, &.{object.empty_tree}));
    limited = backing.provider();
    limited.limits.path_bytes = 10;
    try testing.expectError(error.TraversalLimit, checkout.plan(allocator, io, limited, &.{root}, &.{object.empty_tree}));
    limited = backing.provider();
    limited.limits.bytes = 10;
    try testing.expectError(error.TraversalLimit, checkout.plan(allocator, io, limited, &.{root}, &.{object.empty_tree}));
    const fault = struct {
        fn run(owner: Allocator, store: storage.Store, id: Id) !void {
            var planned = try checkout.plan(owner, io, store, &.{object.empty_tree}, &.{id});
            defer planned.deinit();
            try testing.expectEqual(@as(usize, 2), planned.actions.len);
        }
    };
    try testing.checkAllAllocationFailures(allocator, fault.run, .{ backing.provider(), root });
}
