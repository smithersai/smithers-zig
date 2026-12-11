// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const add = @import("../workspace_add_engine.zig");
const apply = @import("../checkout_apply.zig");
const commits = @import("../commit.zig");
const compact = @import("../index_compact.zig");
const directory = @import("../directory.zig");
const index = @import("../commit_index.zig");
const init = @import("../init_plan.zig");
const install = @import("../init_publish.zig");
const journal = @import("../workspace_add_intent.zig");
const object = @import("../object.zig");
const operations = @import("../op_store.zig");
const publication = @import("../publication.zig");
const tree = @import("../snapshot_tree.zig");
const working = @import("../working_copy.zig");
const encode = @import("../working_copy_encode.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Id = object.Id;
const testing = std.testing;
const io = testing.io;
const allocator = testing.allocator;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;
const actor: commits.Signature = .{ .name = "Flows", .email = "flows@localhost", .timestamp = .{ .millis = 89 } };

const Fixture = struct {
    temp: testing.TmpDir,
    source: Dir,
    destination: Dir,
    repo: Dir,
    working_dir: Dir,
    reader: directory.Reader,
    arena: std.heap.ArenaAllocator,
    base: Id,
    source_commit: Id,

    fn initFixture() !Fixture {
        var temp = testing.tmpDir(.{});
        errdefer temp.cleanup();
        try temp.dir.createDirPath(io, "source");
        try temp.dir.createDirPath(io, "dest");
        const source = try temp.dir.openDir(io, "source", .{});
        errdefer source.close(io);
        const dest = try temp.dir.openDir(io, "dest", .{});
        errdefer dest.close(io);
        var planned = try init.plan(allocator, .{
            .change_id = @splat(3),
            .signature = actor,
            .operation = seeds(4).initial.timing,
        });
        defer planned.deinit();
        var virtual = try compact.root(allocator);
        defer virtual.deinit();
        var active = try compact.initial(allocator, planned.commit.id, @splat(3));
        defer active.deinit();
        _ = try install.publish(allocator, io, source, &planned, .{
            .root = .{ .segment_id = virtual.segment_id, .segment_bytes = virtual.segment_bytes.?, .association_bytes = &virtual.association_bytes },
            .initial = .{ .segment_id = active.segment_id, .segment_bytes = active.segment_bytes.?, .association_bytes = &active.association_bytes },
        }, .{});
        const repo = try source.openDir(io, ".jj/repo", .{});
        errdefer repo.close(io);
        const work = try source.openDir(io, ".jj/working_copy", .{});
        errdefer work.close(io);
        const reader = try directory.Reader.open(io, repo, .{});
        return .{
            .temp = temp,
            .source = source,
            .destination = dest,
            .repo = repo,
            .working_dir = work,
            .reader = reader,
            .arena = .init(allocator),
            .base = planned.operation.id,
            .source_commit = planned.commit.id,
        };
    }

    fn deinit(fixture: *Fixture) void {
        fixture.reader.deinit();
        fixture.working_dir.close(io);
        fixture.repo.close(io);
        fixture.destination.close(io);
        fixture.source.close(io);
        fixture.arena.deinit();
        fixture.temp.cleanup();
    }

    fn engine(fixture: *Fixture, target: Dir) !add.Engine {
        const owner = fixture.arena.allocator();
        return .{
            .reader = &fixture.reader,
            .working = fixture.working_dir,
            .destination = .{ .dir = target, .path = try path(owner, target) },
            .repo_path = try path(owner, fixture.repo),
        };
    }

    fn seedNonemptyParent(fixture: *Fixture) !void {
        const owner = fixture.arena.allocator();
        var staged = try tree.build(allocator, io, &.{
            .{ .path = "dir/notes", .data = "fixture\n", .mtime_ms = 0, .kind = .{ .file = .{ .executable = true } } },
            .{ .path = "link", .data = "dir/notes", .mtime_ms = 0, .kind = .{ .symlink = .{ .stat_size = 9 } } },
        }, .{});
        defer staged.deinit();
        for (staged.objects) |entry| {
            _ = try publication.publish(allocator, io, fixture.repo, entry.kind, entry.id, entry.bytes, .{});
        }
        const parent: commits.Commit = .{
            .parents = &.{object.root_commit},
            .root_trees = staged.state.root.tree_ids,
            .change_id = @splat(31),
            .author = actor,
            .committer = actor,
        };
        const parent_id = try parent.contentHash(allocator);
        const parent_bytes = try commits.encode(owner, parent, true);
        _ = try publication.publish(allocator, io, fixture.repo, .commit, parent_id, parent_bytes, .{});
        var source = parent;
        source.parents = &.{parent_id};
        source.change_id = @splat(32);
        const source_id = try source.contentHash(allocator);
        const source_bytes = try commits.encode(owner, source, true);
        _ = try publication.publish(allocator, io, fixture.repo, .commit, source_id, source_bytes, .{});

        const view: operations.View = .{
            .head_ids = &.{&source_id},
            .wc_commit_ids = &.{.{ .name = "default", .value = &source_id }},
        };
        const view_id = view.contentHash();
        const view_bytes = try operations.encodeView(owner, view);
        _ = try publication.publish(allocator, io, fixture.repo, .view, view_id, view_bytes, .{});
        const op: operations.Operation = .{ .view_id = view_id, .parents = &.{fixture.base}, .commit_predecessors = &.{} };
        const op_id = op.contentHash();
        const op_bytes = try operations.encodeOperation(owner, op);
        _ = try publication.publish(allocator, io, fixture.repo, .operation, op_id, op_bytes, .{});

        var initial = try compact.initial(allocator, fixture.source_commit, @splat(3));
        defer initial.deinit();
        const start = try index.decode(initial.segment_bytes.?, null, initial.segment_id);
        var parent_index = try compact.compactAppend(allocator, &start, parent_id, parent.change_id, &.{0});
        defer parent_index.deinit();
        const parent_view = try index.decode(parent_index.segment_bytes.?, null, parent_index.segment_id);
        var source_index = try compact.compactAppend(allocator, &parent_view, source_id, source.change_id, &.{2});
        defer source_index.deinit();
        const segment = object.hex(source_index.segment_id);
        const op_hex = object.hex(op_id);
        const old_hex = object.hex(fixture.base);
        try fixture.repo.writeFile(io, .{ .sub_path = "index/segments/" ++ segment, .data = source_index.segment_bytes.? });
        try fixture.repo.writeFile(io, .{ .sub_path = "index/op_links/" ++ op_hex, .data = &source_index.association_bytes });
        try fixture.repo.writeFile(io, .{ .sub_path = "op_heads/heads/" ++ op_hex, .data = "" });
        try fixture.repo.deleteFile(io, "op_heads/heads/" ++ old_hex);

        try fixture.source.createDirPath(io, "dir");
        try fixture.source.writeFile(io, .{ .sub_path = "dir/notes", .data = "fixture\n" });
        try fixture.source.symLink(io, "dir/notes", "link", .{});
        try fixture.working_dir.writeFile(io, .{
            .sub_path = "checkout",
            .data = try encode.encodeCheckout(owner, .{ .operation_id = op_id, .workspace_name = .default }),
        });
        try fixture.working_dir.writeFile(io, .{ .sub_path = "tree_state", .data = try encode.encodeTreeState(owner, staged.state) });
        fixture.base = op_id;
        fixture.source_commit = source_id;
    }
};

test "native workspace-add publishes both indexed boundaries and advances a same-tree ancestor checkout" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.initFixture();
    defer fixture.deinit();
    const engine = try fixture.engine(fixture.destination);
    const result = try engine.add(allocator, .{ .value = "lane" }, seeds(10));
    try expectFinal(&fixture, fixture.destination, "lane", result);
    const original = try fixture.working_dir.readFileAlloc(io, "checkout", allocator, .limited(2048));
    defer allocator.free(original);
    var original_checkout = try working.decodeCheckout(allocator, original);
    defer original_checkout.deinit();
    try testing.expectEqual(fixture.base, original_checkout.value.operation_id);

    try fixture.temp.dir.createDirPath(io, "next");
    const next = try fixture.temp.dir.openDir(io, "next", .{});
    defer next.close(io);
    const second = try (try fixture.engine(next)).add(allocator, .{ .value = "next" }, seeds(12));
    try expectFinal(&fixture, next, "next", second);
    try testing.expectError(error.WorkspaceAlreadyExists, engine.add(allocator, .{ .value = "lane" }, seeds(14)));
}

test "native workspace-add replays per-action materialization in the granted destination" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.initFixture();
    defer fixture.deinit();
    try fixture.seedNonemptyParent();
    var engine = try fixture.engine(fixture.destination);
    const Failure = struct {
        inode: Io.File.INode,
        fired: bool = false,
        fn sync(context: ?*anyopaque, run_io: Io, folder: Dir) apply.Error!void {
            const fail: *@This() = @ptrCast(@alignCast(context.?));
            const current = folder.stat(run_io) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return error.StatFailed,
            };
            if (current.inode == fail.inode and !fail.fired) {
                if (folder.statFile(run_io, "dir", .{ .follow_symlinks = false })) |_| {
                    fail.fired = true;
                    return error.DirectorySyncUnsupported;
                } else |err| switch (err) {
                    error.FileNotFound => {},
                    else => return error.ConcurrentCheckout,
                }
            }
            const standard: apply.SyncDirectory = .{};
            try standard.sync(null, run_io, folder);
        }
    };
    var failure: Failure = .{ .inode = (try fixture.destination.stat(io)).inode };
    engine.options.checkout_sync = .{ .context = &failure, .sync = Failure.sync };
    try testing.expectError(error.RecoveryRequired, engine.add(allocator, .{ .value = "lane" }, seeds(10)));
    try testing.expect(failure.fired);
    const bytes = try fixture.repo.readFileAlloc(io, journal.filename, allocator, .limited(journal.max_bytes));
    defer allocator.free(bytes);
    const pending = try journal.Intent.decode(bytes);
    try testing.expectEqual(@as(u32, 0), pending.cursor);
    try testing.expectEqual(@as(u32, 3), pending.actions);

    try fixture.temp.dir.createDirPath(io, "wrong");
    const wrong = try fixture.temp.dir.openDir(io, "wrong", .{});
    defer wrong.close(io);
    try testing.expectError(error.WorkspaceAddDiverged, (try fixture.engine(wrong)).recover(allocator));
    try testing.expectError(error.FileNotFound, wrong.statFile(io, ".jj", .{ .follow_symlinks = false }));

    const result = (try (try fixture.engine(fixture.destination)).recover(allocator)).?;
    try expectFinal(&fixture, fixture.destination, "lane", result);
    const content = try fixture.destination.readFileAlloc(io, "dir/notes", allocator, .limited(32));
    defer allocator.free(content);
    try testing.expectEqualStrings("fixture\n", content);
    try testing.expect((try fixture.destination.statFile(io, "dir/notes", .{})).permissions.toMode() & 0o111 != 0);
    var target: [32]u8 = undefined;
    const length = try fixture.destination.readLink(io, "link", &target);
    try testing.expectEqualStrings("dir/notes", target[0..length]);
    const cursor = try fixture.destination.openDir(io, ".", .{ .iterate = true });
    defer cursor.close(io);
    var iterator = cursor.iterate();
    while (try iterator.next(io)) |entry| {
        try testing.expect(!std.mem.startsWith(u8, entry.name, ".smithers-workspace-add-"));
    }
}

test "native workspace-add recovers a persisted registration head and rejects other pending writers" {
    if (!supported) return error.SkipZigTest;
    var fixture = try Fixture.initFixture();
    defer fixture.deinit();
    var engine = try fixture.engine(fixture.destination);
    try fixture.working_dir.writeFile(io, .{ .sub_path = "smithers-snapshot-intent.v1", .data = "pending" });
    try testing.expectError(error.OtherWorkspaceRecoveryRequired, engine.add(allocator, .{ .value = "lane" }, seeds(20)));
    try fixture.working_dir.deleteFile(io, "smithers-snapshot-intent.v1");
    try fixture.working_dir.writeFile(io, .{ .sub_path = "smithers-checkout-intent.v1", .data = "pending" });
    try testing.expectError(error.OtherWorkspaceRecoveryRequired, engine.add(allocator, .{ .value = "lane" }, seeds(20)));
    try fixture.working_dir.deleteFile(io, "smithers-checkout-intent.v1");
    try fixture.repo.writeFile(io, .{ .sub_path = "smithers-workspace-forget-intent.v1", .data = "pending" });
    try testing.expectError(error.OtherWorkspaceRecoveryRequired, engine.add(allocator, .{ .value = "lane" }, seeds(20)));
    try fixture.repo.deleteFile(io, "smithers-workspace-forget-intent.v1");

    const Failure = struct {
        heads_inode: Io.File.INode,
        tripped: bool = false,
        fn sync(context: ?*anyopaque, run_io: Io, dir: Dir) Io.File.SyncError!void {
            const failure: *@This() = @ptrCast(@alignCast(context.?));
            const stat = dir.stat(run_io) catch return error.InputOutput;
            if (stat.inode == failure.heads_inode and !failure.tripped) {
                failure.tripped = true;
                return error.InputOutput;
            }
            const file: Io.File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
            return file.sync(run_io);
        }
    };
    var failure: Failure = .{ .heads_inode = (try fixture.repo.statFile(io, "op_heads/heads", .{})).inode };
    engine.options.sync = .{ .context = &failure, .directory = Failure.sync };
    try testing.expectError(error.WorkspaceAddCommitUncertain, engine.add(allocator, .{ .value = "lane" }, seeds(20)));
    const heads = try fixture.reader.readOperationHeads(allocator);
    defer allocator.free(heads);
    try testing.expectEqual(@as(usize, 2), heads.len);
    const result = (try (try fixture.engine(fixture.destination)).recover(allocator)).?;
    try expectFinal(&fixture, fixture.destination, "lane", result);
}

fn expectFinal(fixture: *Fixture, dest: Dir, name: []const u8, result: add.Result) !void {
    const heads = try fixture.reader.readOperationHeads(allocator);
    defer allocator.free(heads);
    try testing.expectEqualSlices(Id, &.{result.operation_id}, heads);
    try testing.expectError(error.FileNotFound, fixture.repo.statFile(io, journal.filename, .{ .follow_symlinks = false }));
    const bytes = try dest.readFileAlloc(io, ".jj/working_copy/checkout", allocator, .limited(2048));
    defer allocator.free(bytes);
    var selected = try working.decodeCheckout(allocator, bytes);
    defer selected.deinit();
    try testing.expectEqual(result.operation_id, selected.value.operation_id);
    try testing.expectEqualStrings(name, selected.value.workspace_name.value);
    const registry_bytes = try fixture.repo.readFileAlloc(io, "workspace_store/index", allocator, .limited(2048));
    defer allocator.free(registry_bytes);
    var registered = try working.decodeWorkspaceIndex(allocator, registry_bytes);
    defer registered.deinit();
    try testing.expect(registered.value.find(.{ .value = name }) != null);
    const index_link = try fixture.reader.readIndexLink(allocator, result.operation_id);
    defer allocator.free(index_link);
    try testing.expectEqual(@as(usize, 66), index_link.len);
    const before_link = try fixture.reader.readIndexLink(allocator, result.registration_id);
    defer allocator.free(before_link);
    try testing.expectEqual(@as(usize, 66), before_link.len);
}

fn path(owner: Allocator, dir: Dir) ![]const u8 {
    var buffer: [Dir.max_path_bytes]u8 = undefined;
    const len = try dir.realPath(io, &buffer);
    return owner.dupe(u8, buffer[0..len]);
}

fn seeds(marker: u8) add.Seeds {
    const timing: init.OperationTiming = .{ .start_time = .{ .millis_since_epoch = 50, .tz_offset = 0 }, .end_time = .{ .millis_since_epoch = 80, .tz_offset = 0 }, .hostname = "flows", .username = "flows" };
    return .{
        .registration = .{ .change_id = @splat(marker), .signature = actor, .timing = timing },
        .initial = .{ .change_id = @splat(marker + 1), .signature = actor, .timing = timing },
    };
}
