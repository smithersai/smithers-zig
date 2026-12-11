// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const link = @import("../linked_workspace_publish.zig");
const object = @import("../object.zig");
const working = @import("../working_copy.zig");
const encode = @import("../working_copy_encode.zig");
const Io = std.Io;
const Dir = Io.Dir;
const testing = std.testing;
const io = testing.io;
const allocator = testing.allocator;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

const operation: object.Id = @splat(0x12);
const tree: object.Id = @splat(0x21);

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    prepared: link.Prepared,

    fn init() !Fixture {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        const name: working.WorkspaceName = .{ .value = "lane" };
        const checkout = try encode.encodeCheckout(owner, .{ .operation_id = operation, .workspace_name = name });
        const state = try encode.encodeTreeState(owner, .{
            .root = .{ .tree_ids = &.{tree}, .conflict_labels = &.{} },
            .file_states = &.{.{
                .path = .{ .value = "notes" },
                .state = .{ .mtime_millis_since_epoch = -7, .size = 4, .file_type = .{ .normal = .{ .executable = true } } },
            }},
            .sparse_patterns = &.{.root},
            .watchman_clock = null,
        });
        return .{ .arena = arena, .prepared = .{
            .repo_pointer = "../../unavailable/.jj/repo",
            .checkout = checkout,
            .tree_state = state,
            .workspace_name = name,
            .operation_id = operation,
            .tree_id = tree,
        } };
    }

    fn deinit(fixture: *Fixture) void {
        fixture.arena.deinit();
    }
};

test "linked publication stages exact metadata and replays from pinned files" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const root = temporary.dir;
    try root.writeFile(io, .{ .sub_path = "notes", .data = "user" });
    try root.writeFile(io, .{ .sub_path = "another", .data = "untracked" });

    const Order = struct {
        files: usize = 0,
        directories: usize = 0,
        renames: usize = 0,

        fn file(context: ?*anyopaque, run_io: Io, fd: Io.File) Io.File.SyncError!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.files += 1;
            try fd.sync(run_io);
        }

        fn syncDir(context: ?*anyopaque, run_io: Io, dir: Dir) link.SyncDirectoryError!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.directories += 1;
            const standard: link.SyncDirectory = .{};
            return standard.sync(null, run_io, dir);
        }

        fn rename(context: ?*anyopaque, run_io: Io, from: Dir, to: Dir) Dir.RenamePreserveError!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (state.files != 4 or state.directories != 4) return error.HardwareFailure;
            state.renames += 1;
            const standard: link.RenameExclusive = .{};
            return standard.rename(null, run_io, from, to);
        }
    };
    var state: Order = .{};
    const options: link.Options = .{
        .file_sync = .{ .context = &state, .sync = Order.file },
        .directory_sync = .{ .context = &state, .sync = Order.syncDir },
        .rename_exclusive = .{ .context = &state, .rename = Order.rename },
    };
    try testing.expect(!try link.verify(allocator, io, root, fixture.prepared, options));
    try testing.expectEqual(.published, try link.publish(allocator, io, root, fixture.prepared, options));
    try testing.expectEqual(@as(usize, 4), state.files);
    try testing.expectEqual(@as(usize, 1), state.renames);
    try testing.expectEqual(@as(usize, 7), state.directories);
    try testing.expect(try link.verify(allocator, io, root, fixture.prepared, options));
    try testing.expectEqual(@as(usize, 7), state.directories);
    try testing.expectEqual(.already_published, try link.publish(allocator, io, root, fixture.prepared, options));
    try testing.expectEqual(@as(usize, 4), state.files);
    try testing.expectEqual(@as(usize, 1), state.renames);

    try fileEquals(root, ".jj/repo", fixture.prepared.repo_pointer);
    try fileEquals(root, ".jj/working_copy/type", "local");
    try fileEquals(root, ".jj/working_copy/checkout", fixture.prepared.checkout);
    try fileEquals(root, ".jj/working_copy/tree_state", fixture.prepared.tree_state);
    try fileEquals(root, "notes", "user");
    try fileEquals(root, "another", "untracked");
    try testing.expectEqual(Io.File.Kind.file, (try root.statFile(io, ".jj/repo", .{ .follow_symlinks = false })).kind);
    try testing.expectEqual(@as(std.posix.mode_t, 0o700), (try root.statFile(io, ".jj", .{})).permissions.toMode() & 0o777);
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), (try root.statFile(io, ".jj/repo", .{})).permissions.toMode() & 0o777);
    try noPrivateStages(root);
}

test "linked publication refuses prepared mismatches and preserves occupied destinations" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const root = temporary.dir;
    var invalid = fixture.prepared;
    invalid.repo_pointer = "broken\x00pointer";
    try testing.expectError(error.InvalidLinkedWorkspace, link.publish(allocator, io, root, invalid, .{}));
    invalid = fixture.prepared;
    invalid.operation_id = @splat(0);
    try testing.expectError(error.InvalidLinkedWorkspace, link.publish(allocator, io, root, invalid, .{}));
    invalid = fixture.prepared;
    invalid.tree_id = object.empty_tree;
    try testing.expectError(error.InvalidLinkedWorkspace, link.publish(allocator, io, root, invalid, .{}));
    invalid = fixture.prepared;
    invalid.workspace_name = .{ .value = "other" };
    try testing.expectError(error.WorkspaceMismatch, link.publish(allocator, io, root, invalid, .{}));
    try testing.expectError(error.FileNotFound, root.statFile(io, ".jj", .{ .follow_symlinks = false }));
    try noPrivateStages(root);

    try root.createDirPath(io, "guard");
    try root.writeFile(io, .{ .sub_path = "guard/data", .data = "untracked" });
    try root.symLink(io, "guard", ".jj", .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, link.publish(allocator, io, root, fixture.prepared, .{}));
    try fileEquals(root, "guard/data", "untracked");
    try testing.expectEqual(Io.File.Kind.sym_link, (try root.statFile(io, ".jj", .{ .follow_symlinks = false })).kind);
    try root.deleteFile(io, ".jj");

    try root.createDirPath(io, ".jj/working_copy");
    try root.writeFile(io, .{ .sub_path = ".jj/repo", .data = fixture.prepared.repo_pointer });
    try root.writeFile(io, .{ .sub_path = ".jj/working_copy/type", .data = "foreign" });
    try testing.expectError(error.ExistingMetadataUnverified, link.publish(allocator, io, root, fixture.prepared, .{}));
    try fileEquals(root, ".jj/working_copy/type", "foreign");

    try root.writeFile(io, .{ .sub_path = ".jj/working_copy/type", .data = "local" });
    try root.writeFile(io, .{ .sub_path = ".jj/working_copy/checkout", .data = fixture.prepared.checkout });
    try root.writeFile(io, .{ .sub_path = ".jj/working_copy/tree_state", .data = fixture.prepared.tree_state });
    try root.deleteFile(io, ".jj/repo");
    try root.writeFile(io, .{ .sub_path = "guard/pointer", .data = fixture.prepared.repo_pointer });
    try root.symLink(io, "../guard/pointer", ".jj/repo", .{});
    try testing.expectError(error.UnsafePath, link.publish(allocator, io, root, fixture.prepared, .{}));
    try testing.expectEqual(Io.File.Kind.sym_link, (try root.statFile(io, ".jj/repo", .{ .follow_symlinks = false })).kind);
    try root.deleteFile(io, ".jj/repo");
    try root.hardLink("guard/pointer", root, ".jj/repo", io, .{});
    try testing.expectError(error.UnsafePath, link.publish(allocator, io, root, fixture.prepared, .{}));
    try fileEquals(root, "guard/pointer", fixture.prepared.repo_pointer);
    try noPrivateStages(root);
}

test "linked publication accepts an exact concurrent winner and cleans only its own stage" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const root = temporary.dir;
    try root.writeFile(io, .{ .sub_path = "untracked", .data = "keep" });
    const Winner = struct {
        prepared: link.Prepared,

        fn race(context: ?*anyopaque, run_io: Io, _: Dir, to: Dir) Dir.RenamePreserveError!void {
            const winner: *@This() = @ptrCast(@alignCast(context.?));
            const outcome = link.publish(allocator, run_io, to, winner.prepared, .{}) catch return error.HardwareFailure;
            if (outcome != .published) return error.HardwareFailure;
            return error.PathAlreadyExists;
        }
    };
    var winner: Winner = .{ .prepared = fixture.prepared };
    try testing.expectEqual(.already_published, try link.publish(allocator, io, root, fixture.prepared, .{
        .rename_exclusive = .{ .context = &winner, .rename = Winner.race },
    }));
    try fileEquals(root, ".jj/repo", fixture.prepared.repo_pointer);
    try fileEquals(root, "untracked", "keep");
    try noPrivateStages(root);
}

test "linked publication skips occupied generated stage names" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const root = temporary.dir;
    const occupied = ".jj.link.tmp-11111111111111111111111111111111";
    const available = ".jj.link.tmp-22222222222222222222222222222222";
    try root.createDirPath(io, occupied);
    try root.writeFile(io, .{ .sub_path = occupied ++ "/data", .data = "existing" });
    const Sequence = struct {
        count: usize = 0,

        fn next(context: ?*anyopaque, _: Io) Io.RandomSecureError![16]u8 {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.count += 1;
            return if (state.count == 1) @splat(0x11) else @splat(0x22);
        }
    };
    var sequence: Sequence = .{};
    try testing.expectEqual(.published, try link.publish(allocator, io, root, fixture.prepared, .{
        .names = .{ .context = &sequence, .next = Sequence.next },
    }));
    try testing.expectEqual(@as(usize, 2), sequence.count);
    try testing.expectError(error.FileNotFound, root.statFile(io, available, .{ .follow_symlinks = false }));
    try fileEquals(root, occupied ++ "/data", "existing");
}

test "linked publication triages durable replay after the rename crossed" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const root = temporary.dir;
    const Interrupted = struct {
        renamed: bool = false,
        observed: ?link.Phase = null,

        fn rename(context: ?*anyopaque, run_io: Io, from: Dir, to: Dir) Dir.RenamePreserveError!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            const standard: link.RenameExclusive = .{};
            try standard.rename(null, run_io, from, to);
            state.renamed = true;
        }

        fn sync(context: ?*anyopaque, run_io: Io, dir: Dir) link.SyncDirectoryError!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (state.renamed) return error.InputOutput;
            const standard: link.SyncDirectory = .{};
            try standard.sync(null, run_io, dir);
        }

        fn observe(context: ?*anyopaque, phase: link.Phase, _: link.Error) void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.observed = phase;
        }
    };
    var state: Interrupted = .{};
    try testing.expectError(error.PublishUncertain, link.publish(allocator, io, root, fixture.prepared, .{
        .rename_exclusive = .{ .context = &state, .rename = Interrupted.rename },
        .directory_sync = .{ .context = &state, .sync = Interrupted.sync },
        .observer = .{ .context = &state, .fault = Interrupted.observe },
    }));
    try testing.expectEqual(link.Phase.publication_confirmation, state.observed.?);
    try fileEquals(root, ".jj/working_copy/checkout", fixture.prepared.checkout);
    try testing.expectEqual(.already_published, try link.publish(allocator, io, root, fixture.prepared, .{}));
}

test "linked publication refuses tampered staging bytes before rename" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const root = temporary.dir;
    const Tamper = struct {
        synced: usize = 0,
        fn sync(context: ?*anyopaque, run_io: Io, file: Io.File) Io.File.SyncError!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.synced += 1;
            if (state.synced == 4) {
                const n = file.writePositional(run_io, &.{"!"}, 0) catch return error.InputOutput;
                if (n != 1) return error.InputOutput;
            }
            try file.sync(run_io);
        }
    };
    var state: Tamper = .{};
    try testing.expectError(error.ExistingMetadataUnverified, link.publish(allocator, io, root, fixture.prepared, .{
        .file_sync = .{ .context = &state, .sync = Tamper.sync },
    }));
    try testing.expectError(error.FileNotFound, root.statFile(io, ".jj", .{ .follow_symlinks = false }));
    try testing.expectEqual(.published, try link.publish(allocator, io, root, fixture.prepared, .{}));
    try fileEquals(root, ".jj/working_copy/tree_state", fixture.prepared.tree_state);
}

fn fileEquals(root: Dir, path: []const u8, expected: []const u8) !void {
    const bytes = try root.readFileAlloc(io, path, allocator, .limited(expected.len + 1));
    defer allocator.free(bytes);
    try testing.expectEqualSlices(u8, expected, bytes);
}

fn noPrivateStages(root: Dir) !void {
    const cursor = try root.openDir(io, ".", .{ .iterate = true });
    defer cursor.close(io);
    var iterator = cursor.iterate();
    while (try iterator.next(io)) |entry| {
        try testing.expect(!std.mem.startsWith(u8, entry.name, ".jj.link.tmp-"));
    }
}
