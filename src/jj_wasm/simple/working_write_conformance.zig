// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const directory = @import("directory.zig");
const object = @import("object.zig");
const snapshot = @import("snapshot_intent.zig");
const working = @import("working_write.zig");
const wc = @import("working_copy.zig");
const encode = @import("working_copy_encode.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const before: object.Id = @splat(11);
const after: object.Id = @splat(12);

const Fault = struct {
    writes: usize = 0,
    verification: usize = 0,
    at: usize,

    fn sync(context: ?*anyopaque, io: Io, dir: Io.Dir) working.Error!void {
        const fault: *Fault = @ptrCast(@alignCast(context orelse return error.SnapshotCommitUncertain));
        fault.writes += 1;
        if (fault.writes == fault.at) return error.SnapshotCommitUncertain;
        const flush: working.Sync = .{};
        return flush.directorySync(null, io, dir);
    }

    fn verify(context: ?*anyopaque, _: Allocator, _: Io, intent: snapshot.Intent) working.Error!void {
        const fault: *Fault = @ptrCast(@alignCast(context orelse return error.InvalidSnapshotTarget));
        fault.verification += 1;
        if (!std.mem.eql(u8, &intent.before_head, &before) or !std.mem.eql(u8, &intent.after_head, &after))
            return error.InvalidSnapshotTarget;
    }
};

test "native snapshot publication recovers a directory sync failure at every durable boundary" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const old = try encode.encodeCheckout(allocator, .{ .operation_id = before, .workspace_name = .default });
    defer allocator.free(old);
    const new = try encode.encodeCheckout(allocator, .{ .operation_id = after, .workspace_name = .default });
    defer allocator.free(new);
    var state: wc.TreeState = .{
        .root = .{ .tree_ids = &.{object.empty_tree}, .conflict_labels = &.{} },
        .file_states = &.{},
        .sparse_patterns = &.{.root},
        .watchman_clock = null,
    };
    const initial_bytes = try encode.encodeTreeState(allocator, state);
    defer allocator.free(initial_bytes);
    state.root.tree_ids = &.{@splat(13)};
    const target_bytes = try encode.encodeTreeState(allocator, state);
    defer allocator.free(target_bytes);
    const base: snapshot.Base = .{ .head = before, .metadata = .{ .tree = initial_bytes, .checkout = old } };
    const target: snapshot.Target = .{ .head = after, .metadata = .{ .tree = target_bytes, .checkout = new } };

    for (1..13) |at| {
        var fixture = std.testing.tmpDir(.{});
        defer fixture.cleanup();
        const repo = fixture.dir;
        try repo.createDirPath(io, "store");
        try repo.createDirPath(io, "op_store");
        try repo.createDirPath(io, "op_heads/heads");
        try repo.createDirPath(io, "working_copy");
        try repo.writeFile(io, .{ .sub_path = "store/type", .data = "Simple" });
        try repo.writeFile(io, .{ .sub_path = "op_store/type", .data = "simple_op_store" });
        try repo.writeFile(io, .{ .sub_path = "op_heads/type", .data = "simple_op_heads_store" });
        const heads = try repo.openDir(io, "op_heads/heads", .{});
        defer heads.close(io);
        try heads.writeFile(io, .{ .sub_path = &object.hex(before), .data = "" });
        const workspace = try repo.openDir(io, "working_copy", .{});
        defer workspace.close(io);
        try workspace.writeFile(io, .{ .sub_path = "tree_state", .data = base.metadata.tree });
        try workspace.writeFile(io, .{ .sub_path = "checkout", .data = base.metadata.checkout });

        var reader = try directory.Reader.open(io, repo, .{});
        defer reader.deinit();
        var fault: Fault = .{ .at = at };
        const options: working.Options = .{
            .digest = .standard,
            .sync = .{ .context = &fault, .directorySync = Fault.sync },
            .verify = .{ .context = &fault, .target = Fault.verify },
        };
        {
            var session = try working.Session.acquire(allocator, &reader, workspace, options);
            defer session.deinit();
            try std.testing.expectError(error.RepositoryBusy, working.Session.acquire(allocator, &reader, workspace, options));
            try std.testing.expectError(error.SnapshotCommitUncertain, session.publish(allocator, base, target));
            if (at < 12) try std.testing.expectError(error.SnapshotRecoveryRequired, session.publish(allocator, base, target));
        }
        fault.at = 0;
        var reopened = try working.Session.acquire(allocator, &reader, workspace, options);
        defer reopened.deinit();
        const recovered = try reopened.recover(allocator);
        if (at < 12) try std.testing.expectEqual(after, recovered.?) else try std.testing.expect(recovered == null);
        const actual = try reopened.readMetadata(allocator);
        defer working.freeMetadata(allocator, actual);
        try std.testing.expectEqualStrings(new, actual.checkout);
        try std.testing.expectEqualStrings(target_bytes, actual.tree);
        const active = try reopened.readHeads(allocator);
        defer allocator.free(active);
        try std.testing.expectEqualSlices(object.Id, &.{after}, active);
        try std.testing.expect((try reopened.recover(allocator)) == null);
        try std.testing.expectEqual(@as(usize, if (at < 12) 2 else 1), fault.verification);
    }
}
