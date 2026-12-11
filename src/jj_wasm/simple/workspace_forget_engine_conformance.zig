// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const builtin = @import("builtin");
const engine = @import("workspace_forget_engine.zig");
const crypto = @import("../../crypto.zig");
const object = @import("object.zig");
const commit = @import("commit.zig");
const op_store = @import("op_store.zig");
const directory = @import("directory.zig");
const publication = @import("publication.zig");
const index = @import("commit_index.zig");
const index_append = @import("index_append.zig");
const working = @import("working_copy.zig");
const working_encode = @import("working_copy_encode.zig");
const journal = @import("workspace_forget_engine_intent.zig");

const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;
const Io = std.Io;
const Dir = Io.Dir;
const native = builtin.os.tag == .linux or builtin.os.tag == .macos;
const Id = object.Id;
const west: working.WorkspaceName = .{ .value = "west" };
const absent = std.math.maxInt(u32);
const root_index = words(&.{ index.version, 0, 1, 1, 0, 0, 0, absent, absent, 0 }) ++
    object.root_commit ++ words(&.{0}) ++ @as(object.ChangeId, @splat(0)) ++ words(&.{0});
const default_row = "\x0a\x10\x0a\x07default\x12\x05../..";
const west_row = "\x0a\x0a\x0a\x04west\x12\x02..";
const before_registry = west_row ++ default_row;

fn words(comptime values: []const u32) [4 * values.len]u8 {
    var bytes: [values.len * 4]u8 = undefined;
    for (values, 0..) |value, offset| std.mem.writeInt(u32, bytes[4 * offset ..][0..4], value, .little);
    return bytes;
}

const Fixture = struct {
    reader: directory.Reader,
    repo: Dir,
    work: Dir,
    before: Id,
    segment: Id,

    fn init(root: Dir) !Fixture {
        try root.createDirPath(io, "repo");
        try root.createDirPath(io, "working");
        const repo = try root.openDir(io, "repo", .{});
        errdefer repo.close(io);
        const work = try root.openDir(io, "working", .{});
        errdefer work.close(io);
        for ([_][]const u8{
            "store/commits",  "op_store/views",  "op_store/operations",
            "op_heads/heads", "workspace_store", "index/segments",
            "index/op_links",
        }) |path| try repo.createDirPath(io, path);
        for ([_]struct { path: []const u8, mark: []const u8 }{
            .{ .path = "store/type", .mark = "Simple" },
            .{ .path = "op_store/type", .mark = "simple_op_store" },
            .{ .path = "op_heads/type", .mark = "simple_op_heads_store" },
            .{ .path = "workspace_store/type", .mark = "simple_workspace_store" },
            .{ .path = "index/type", .mark = "default" },
        }) |item| try repo.writeFile(io, .{ .sub_path = item.path, .data = item.mark });
        try repo.writeFile(io, .{ .sub_path = "workspace_store/index", .data = before_registry });

        const selected_commit: commit.Commit = .{
            .parents = &.{object.root_commit},
            .root_trees = &.{object.empty_tree},
            .change_id = @splat(1),
            .description = "selected draft",
        };
        var forgotten = selected_commit;
        forgotten.description = "";
        forgotten.change_id = @splat(2);
        const root_segment = try index.decode(&root_index, null, null);
        const selected_id = try publishCommit(repo, selected_commit);
        const forgotten_id = try publishCommit(repo, forgotten);
        var first = try index_append.build(allocator, &root_segment, selected_id, selected_commit.change_id, &.{0});
        defer first.deinit();
        const middle = try index.decode(first.segment_bytes.?, &root_segment, first.segment_id);
        var second = try index_append.build(allocator, &middle, forgotten_id, forgotten.change_id, &.{0});
        defer second.deinit();
        const segments = try repo.openDir(io, "index/segments", .{});
        defer segments.close(io);
        try segments.writeFile(io, .{ .sub_path = &object.hex(root_segment.id), .data = &root_index });
        try segments.writeFile(io, .{ .sub_path = &object.hex(first.segment_id), .data = first.segment_bytes.? });
        try segments.writeFile(io, .{ .sub_path = &object.hex(second.segment_id), .data = second.segment_bytes.? });

        const visible: [2][]const u8 = if (std.mem.order(u8, &selected_id, &forgotten_id) == .lt)
            .{ &selected_id, &forgotten_id }
        else
            .{ &forgotten_id, &selected_id };
        const view: op_store.View = .{ .head_ids = &visible, .wc_commit_ids = &.{
            .{ .name = "default", .value = &selected_id },
            .{ .name = "west", .value = &forgotten_id },
        } };
        const view_wire = try op_store.encodeView(allocator, view);
        defer allocator.free(view_wire);
        const view_id = view.contentHash();
        _ = try publication.publish(allocator, io, repo, .view, view_id, view_wire, .{});
        const operation: op_store.Operation = .{ .view_id = view_id, .parents = &.{op_store.root_operation_id}, .commit_predecessors = &.{} };
        const op_wire = try op_store.encodeOperation(allocator, operation);
        defer allocator.free(op_wire);
        const operation_id = operation.contentHash();
        _ = try publication.publish(allocator, io, repo, .operation, operation_id, op_wire, .{});
        const links = try repo.openDir(io, "index/op_links", .{});
        defer links.close(io);
        try links.writeFile(io, .{ .sub_path = &object.hex(operation_id), .data = &second.association_bytes });
        const heads = try repo.openDir(io, "op_heads/heads", .{});
        defer heads.close(io);
        try heads.writeFile(io, .{ .sub_path = &object.hex(operation_id), .data = "" });
        const checkout = try working_encode.encodeCheckout(allocator, .{ .operation_id = operation_id, .workspace_name = .default });
        defer allocator.free(checkout);
        try work.writeFile(io, .{ .sub_path = "checkout", .data = checkout });
        try work.writeFile(io, .{ .sub_path = "tree_state", .data = "preserved working metadata" });
        return .{ .reader = try directory.Reader.open(io, repo, .{}), .repo = repo, .work = work, .before = operation_id, .segment = second.segment_id };
    }

    fn deinit(self: *Fixture) void {
        self.reader.deinit();
        self.repo.close(io);
        self.work.close(io);
    }

    fn expectHead(self: *const Fixture, head: Id) !void {
        const observed = try self.reader.readOperationHeads(allocator);
        defer allocator.free(observed);
        try testing.expectEqualSlices(Id, &.{head}, observed);
    }

    fn expectRegistry(self: *const Fixture, expected: []const u8) !void {
        const observed = try self.repo.readFileAlloc(io, "workspace_store/index", allocator, .limited(128));
        defer allocator.free(observed);
        try testing.expectEqualStrings(expected, observed);
    }
};

fn publishCommit(repo: Dir, value: commit.Commit) !Id {
    const id = try value.contentHash(allocator);
    const bytes = try commit.encode(allocator, value, true);
    defer allocator.free(bytes);
    _ = try publication.publish(allocator, io, repo, .commit, id, bytes, .{});
    return id;
}

test "workspace forget engine publishes registry and operation while preserving checkout and retained index" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.deinit();
    const forgetter: engine.Engine = .{ .reader = &fixture.reader, .working = fixture.work };
    try testing.expectError(error.CannotForgetCurrentWorkspace, forgetter.forget(allocator, .default, .{}));
    try testing.expect((try forgetter.forget(allocator, .{ .value = "absent" }, .{})) == .unchanged);
    try fixture.expectHead(fixture.before);
    try fixture.expectRegistry(before_registry);
    const before_checkout = try fixture.work.readFileAlloc(io, "checkout", allocator, .limited(4096));
    defer allocator.free(before_checkout);
    const after = (try forgetter.forget(allocator, west, .{ .hostname = "test-host" })).changed;
    try fixture.expectHead(after);
    try fixture.expectRegistry(default_row);
    const bytes = try fixture.reader.read(allocator, .operation, after);
    defer allocator.free(bytes);
    var operation = try op_store.decodeOperation(allocator, bytes);
    defer operation.deinit();
    try testing.expectEqualStrings("forget workspace west", operation.value.metadata.description);
    try testing.expectEqualSlices(Id, &.{fixture.before}, operation.value.parents);
    const link = try fixture.reader.readIndexLink(allocator, after);
    defer allocator.free(link);
    try testing.expectEqualSlices(u8, &([2]u8{ 0x0a, 64 } ++ fixture.segment), link);
    const checkout = try fixture.work.readFileAlloc(io, "checkout", allocator, .limited(4096));
    defer allocator.free(checkout);
    try testing.expectEqualSlices(u8, before_checkout, checkout);
    const tree = try fixture.work.readFileAlloc(io, "tree_state", allocator, .limited(128));
    defer allocator.free(tree);
    try testing.expectEqualStrings("preserved working metadata", tree);
    try testing.expectError(error.FileNotFound, fixture.repo.statFile(io, engine.intent_name, .{}));
    try testing.expect((try forgetter.forget(allocator, west, .{})) == .unchanged);
    try testing.expectEqual(null, try forgetter.recover(allocator));
}

test "workspace forget engine recovers registry uncertainty and refuses divergent preimages" {
    if (comptime !native) return error.SkipZigTest;
    const Fault = struct {
        fn sync(_: ?*anyopaque, _: Io, _: Dir) Io.File.SyncError!void {
            return error.InputOutput;
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.deinit();
    var forgetter: engine.Engine = .{
        .reader = &fixture.reader,
        .working = fixture.work,
        .options = .{ .registry_sync = .{ .directory = Fault.sync } },
    };
    try testing.expectError(error.WorkspaceIndexCommitUncertain, forgetter.forget(allocator, west, .{}));
    try fixture.expectHead(fixture.before);
    try fixture.expectRegistry(default_row);
    const intent_bytes = try fixture.repo.readFileAlloc(io, engine.intent_name, allocator, .limited(4096));
    defer allocator.free(intent_bytes);
    const intent = try journal.Intent.decode(intent_bytes, .standard);
    try testing.expectEqual(fixture.before, intent.before_head);
    try testing.expectEqualStrings(before_registry, intent.registry_before);
    forgetter.options = .{};
    try fixture.repo.writeFile(io, .{ .sub_path = "workspace_store/index", .data = west_row });
    try testing.expectError(error.WorkspaceForgetDiverged, forgetter.recover(allocator));
    try fixture.expectHead(fixture.before);
    try fixture.expectRegistry(west_row);
    _ = try fixture.repo.statFile(io, engine.intent_name, .{});
    try fixture.repo.writeFile(io, .{ .sub_path = "workspace_store/index", .data = default_row });
    const heads = try fixture.repo.openDir(io, "op_heads/heads", .{});
    defer heads.close(io);
    try heads.deleteFile(io, &object.hex(fixture.before));
    try testing.expectError(error.WorkspaceForgetDiverged, forgetter.recover(allocator));
    try fixture.expectRegistry(default_row);
    try heads.writeFile(io, .{ .sub_path = &object.hex(fixture.before), .data = "" });
    try testing.expectEqual(@as(?Id, intent.after_head), try forgetter.recover(allocator));
    try fixture.expectHead(intent.after_head);
    try fixture.expectRegistry(default_row);
}

test "workspace forget engine recovers head sync uncertainty after exposing both operation heads" {
    if (comptime !native) return error.SkipZigTest;
    const Fault = struct {
        inode: Io.File.INode,
        fn sync(context: ?*anyopaque, operation_io: Io, folder: Dir) Io.File.SyncError!void {
            const fault: *const @This() = @ptrCast(@alignCast(context.?));
            const stat = folder.stat(operation_io) catch return error.InputOutput;
            if (stat.inode == fault.inode) return error.InputOutput;
            const file: Io.File = .{ .handle = folder.handle, .flags = .{ .nonblocking = false } };
            try file.sync(operation_io);
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.deinit();
    const heads = try fixture.repo.openDir(io, "op_heads/heads", .{});
    defer heads.close(io);
    var fault: Fault = .{ .inode = (try heads.stat(io)).inode };
    var forgetter: engine.Engine = .{
        .reader = &fixture.reader,
        .working = fixture.work,
        .options = .{ .sync = .{ .context = &fault, .directory = Fault.sync } },
    };
    try testing.expectError(error.WorkspaceForgetCommitUncertain, forgetter.forget(allocator, west, .{}));
    try fixture.expectRegistry(default_row);
    const old_heads = try fixture.reader.readOperationHeads(allocator);
    defer allocator.free(old_heads);
    try testing.expectEqual(@as(usize, 2), old_heads.len);
    const after = if (std.mem.eql(u8, &old_heads[0], &fixture.before)) old_heads[1] else old_heads[0];
    forgetter.options = .{};
    try testing.expectEqual(@as(?Id, after), try forgetter.recover(allocator));
    try fixture.expectHead(after);
    try testing.expectError(error.FileNotFound, fixture.repo.statFile(io, engine.intent_name, .{}));
}

test "workspace forget engine refuses incompatible pending work and changed-path indexes" {
    if (comptime !native) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fixture = try Fixture.init(tmp.dir);
    defer fixture.deinit();
    const forgetter: engine.Engine = .{ .reader = &fixture.reader, .working = fixture.work };
    try fixture.work.writeFile(io, .{ .sub_path = "smithers-checkout-intent.v1", .data = "" });
    try testing.expectError(error.OtherWorkspaceRecoveryRequired, forgetter.forget(allocator, west, .{}));
    try fixture.work.deleteFile(io, "smithers-checkout-intent.v1");
    const links = try fixture.repo.openDir(io, "index/op_links", .{});
    defer links.close(io);
    const link = [2]u8{ 0x0a, 64 } ++ fixture.segment ++ [2]u8{ 0x10, 0 };
    try links.writeFile(io, .{ .sub_path = &object.hex(fixture.before), .data = &link });
    try testing.expectError(error.UnsupportedIndexAssociation, forgetter.forget(allocator, west, .{}));
    try fixture.expectHead(fixture.before);
    try fixture.expectRegistry(before_registry);
    try testing.expectError(error.FileNotFound, fixture.repo.statFile(io, engine.intent_name, .{}));
}

test "workspace forget engine intent has bounded framing and detects corrupted preimages" {
    const value: journal.Intent = .{
        .before_head = @splat(0x11),
        .after_head = @splat(0x12),
        .checkout_hash = @splat(0x13),
        .target = west.value,
        .registry_before = before_registry,
    };
    const digest = crypto.Digest.standard;
    const encoded = try value.encode(allocator, digest);
    defer allocator.free(encoded);
    const decoded = try journal.Intent.decode(encoded, digest);
    try testing.expectEqualStrings(value.target, decoded.target);
    try testing.expectEqualStrings(value.registry_before, decoded.registry_before);
    try testing.expectError(error.InvalidWorkspaceForgetIntent, journal.Intent.decode(encoded[0 .. encoded.len - 1], digest));
    encoded[encoded.len - 33] ^= 1;
    try testing.expectError(error.InvalidWorkspaceForgetIntent, journal.Intent.decode(encoded, digest));
}
