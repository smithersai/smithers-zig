const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const filesystem = @import("filesystem.zig");
const kernel = @import("../kernel.zig");

const saved = node.mutation_checkpoint;
const evidence = bun.mutation_reconcile;
const batch = node.mutation_batch;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const temporary_scope: saved.Scope = .{
    .root = .{ .device = 9, .inode = 52 },
    .audience = @splat(1),
    .operation = @splat(2),
};

fn base(bytes: []const u8) !batch.Base {
    return .{ .sha256 = try crypto.Digest.standard.digest(bytes) };
}

test "mutation checkpoint validates a daemon prefix and binds evidence to exact intent" {
    const next_a = try base("new a");
    const raced = try base("raced a");
    var expected = [_]saved.Expected{
        .{ .path = "a", .before = try base("old a"), .after = next_a },
        .{ .path = "b", .before = try base("old b"), .after = .absent },
    };
    const intent: saved.Intent = .{ .scope = temporary_scope, .changes = &expected };
    const reply = try std.fmt.allocPrint(
        allocator,
        "{{\"writes\":[{{\"path\":\"a\",\"post_digest\":\"{s}\",\"raced\":\"{s}\"}}],\"failure\":{{\"index\":1,\"preflight\":false,\"code\":4}}}}",
        .{ &next_a.sha256, &raced.sha256 },
    );
    defer allocator.free(reply);
    var receipt = try saved.Checkpoint.fromDaemon(allocator, intent, 1, reply);
    defer receipt.deinit();
    try std.testing.expectEqual(.uncertain, receipt.state);
    try std.testing.expectEqual(1, receipt.writes.len);
    try std.testing.expectEqual(raced.sha256, receipt.writes[0].raced.?);
    try std.testing.expectEqual(1, receipt.failure.?.index);
    try std.testing.expectError(error.InvalidReceipt, saved.Checkpoint.fromDaemon(allocator, intent, 0, reply));

    const raw = try receipt.encode(allocator, intent);
    defer allocator.free(raw);
    try std.testing.expect(std.mem.indexOf(u8, raw, "new a") == null);
    var reconstructed = try saved.Checkpoint.decode(allocator, intent, raw);
    defer reconstructed.deinit();
    try std.testing.expectEqualDeep(receipt.writes, reconstructed.writes);
    try std.testing.expectEqualDeep(receipt.failure, reconstructed.failure);

    var other = intent;
    other.scope.audience = @splat(3);
    try std.testing.expectError(error.IntentMismatch, saved.Checkpoint.decode(allocator, other, raw));
    expected[1].before = try base("different b");
    try std.testing.expectError(error.IntentMismatch, saved.Checkpoint.decode(allocator, intent, raw));
}

test "mutation checkpoint distinguishes proved preflight, deletion, and malformed outcomes" {
    const expected = [_]saved.Expected{.{ .path = "a", .before = try base("old"), .after = .absent }};
    const intent: saved.Intent = .{ .scope = temporary_scope, .changes = &expected };
    var stale = try saved.Checkpoint.fromDaemon(allocator, intent, 1, "{\"writes\":[],\"failure\":{\"index\":0,\"preflight\":true,\"code\":4}}");
    defer stale.deinit();
    try std.testing.expectEqual(.stale_preflight, stale.state);
    try std.testing.expectEqual(.absent, stale.failure.?.current.?);
    var done = try saved.Checkpoint.fromDaemon(allocator, intent, 0, "{\"writes\":[{\"path\":\"a\",\"post_digest\":\"absent\"}]}");
    defer done.deinit();
    try std.testing.expectEqual(.complete, done.state);
    try std.testing.expectEqual(.absent, done.writes[0].post);
    for ([_][]const u8{
        "{\"writes\":[{\"path\":\"b\",\"post_digest\":\"absent\"}]}",
        "{\"writes\":[{\"path\":\"a\",\"post_digest\":\"absent\",\"raced\":\"absent\"}]}",
        "{\"writes\":[],\"failure\":{\"index\":0,\"preflight\":false,\"code\":13}}",
        "{\"writes\":[],\"failure\":{\"index\":1,\"preflight\":false,\"code\":4}}",
        "{\"writes\":[],\"failure\":{\"index\":0,\"preflight\":true,\"code\":4,\"current_digest\":null}}",
    }) |invalid| try std.testing.expectError(error.InvalidReceipt, saved.Checkpoint.fromDaemon(allocator, intent, 1, invalid));
    for ([_][]const u8{
        "{\"writes\":[{\"path\":\"a\",\"post_digest\":\"absent\",\"raced\":null}]}",
        "{\"writes\":[{\"path\":\"a\",\"post_digest\":\"absent\"}],\"failure\":null}",
    }) |invalid| try std.testing.expectError(error.InvalidReceipt, saved.Checkpoint.fromDaemon(allocator, intent, 0, invalid));
    var lost = try saved.Checkpoint.unknown(allocator, intent);
    defer lost.deinit();
    try std.testing.expectEqual(.unknown, lost.state);
}

test "mutation reconciliation keeps actual postimages separate from durably confirmed writes" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Authority = struct {
        allow: bool = true,
        syncs: usize = 0,

        fn grant(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
            if (!self.allow or (claim.action != .@"fs:read" and claim.action != .@"fs:write")) return error.PermissionDenied;
        }

        fn attest(_: ?*anyopaque, _: Allocator, _: Io, _: []const u8, _: Io.Dir, _: node.FileIdentity) kernel.HostError!void {}

        fn sync(context: ?*anyopaque, run_io: Io, dir: Io.Dir) kernel.HostError!void {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            self.syncs += 1;
            if (self.syncs == 2) return error.HostUnavailable;
            try node.DirectorySync.native.run(run_io, dir);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "a", "b", "c" }) |name| try tmp.dir.writeFile(io, .{ .sub_path = name, .data = "old" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    const probe = node.MetadataProbe.native;
    const info = (try probe.stat(probe.context, io, tmp.dir, ".")) orelse return error.TestUnexpectedResult;
    var scope = temporary_scope;
    scope.root = info.identity;
    const before = try base("old");
    const after = try base("new");
    const expected = [_]saved.Expected{
        .{ .path = "a", .before = before, .after = after },
        .{ .path = "b", .before = before, .after = after },
        .{ .path = "c", .before = before, .after = after },
    };
    const intent: saved.Intent = .{ .scope = scope, .changes = &expected };
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var authority: Authority = .{};
    const host: node.GuardedFileSystem = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = &authority, .check = Authority.grant },
        .directory_sync = .{ .context = &authority, .sync = Authority.sync },
    };
    const mutation: batch.Service = .{ .host = host, .attestation = .{ .context = null, .check = Authority.attest } };
    const changes = [_]batch.Change{
        .{ .path = "a", .base = before, .content = "new" },
        .{ .path = "b", .base = before, .content = "new" },
        .{ .path = "c", .base = before, .content = "new" },
    };
    var receipt = try mutation.commit(allocator, io, &changes);
    defer receipt.deinit();
    var checkpoint = try saved.Checkpoint.fromNative(allocator, intent, receipt);
    defer checkpoint.deinit();
    const encoded = try checkpoint.encode(allocator, intent);
    defer allocator.free(encoded);
    var storage = std.testing.tmpDir(.{});
    defer storage.cleanup();
    const storage_dir = try storage.dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer storage_dir.close(io);
    {
        const file = try storage_dir.createFile(io, "receipt.json", .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(io);
        var buffer: [1024]u8 = undefined;
        var output = file.writerStreaming(io, &buffer);
        try output.interface.writeAll(encoded);
        try output.interface.flush();
        try file.sync(io);
        try node.DirectorySync.native.run(io, storage_dir);
    }
    var stored: [4096]u8 = undefined;
    const reloaded = try storage_dir.readFile(io, "receipt.json", &stored);
    var loaded = try saved.Checkpoint.decode(allocator, intent, reloaded);
    defer loaded.deinit();

    var reader: evidence.LocalReader = .{ .host = host, .scope = scope };
    var report = try evidence.observe(allocator, io, intent, loaded, reader.reader());
    defer report.deinit();
    try std.testing.expectEqual(.durable_prefix, report.entries[0].recorded);
    try std.testing.expectEqual(.postimage, report.entries[0].live);
    try std.testing.expectEqual(.unresolved, report.entries[1].recorded);
    try std.testing.expectEqual(.postimage, report.entries[1].live);
    try std.testing.expectEqual(.unresolved, report.entries[2].recorded);
    try std.testing.expectEqual(.preimage, report.entries[2].live);
    try std.testing.expectEqual(2, authority.syncs);
    var unknown = try saved.Checkpoint.unknown(allocator, intent);
    defer unknown.deinit();
    var unconfirmed = try evidence.observe(allocator, io, intent, unknown, reader.reader());
    defer unconfirmed.deinit();
    try std.testing.expectEqual(.unresolved, unconfirmed.entries[0].recorded);
    try std.testing.expectEqual(.postimage, unconfirmed.entries[0].live);

    authority.allow = false;
    try std.testing.expectError(error.PermissionDenied, evidence.observe(allocator, io, intent, loaded, reader.reader()));
    authority.allow = true;
    try tmp.dir.writeFile(io, .{ .sub_path = "a", .data = "different" });
    var changed = try evidence.observe(allocator, io, intent, loaded, reader.reader());
    defer changed.deinit();
    try std.testing.expectEqual(.durable_prefix, changed.entries[0].recorded);
    try std.testing.expectEqual(.other, changed.entries[0].live);
    try std.testing.expectEqual(2, authority.syncs);
}
