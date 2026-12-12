const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const filesystem = @import("filesystem.zig");
const kernel = @import("../kernel.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const allocator = std.testing.allocator;
const io = std.testing.io;
const batch = bun.mutation_batch;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

const Authority = struct {
    root: []const u8,
    deny: ?[]const u8 = null,

    fn grant(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const self: *const Authority = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (filesystem.relative(self.root, claim.resource) == null) return error.PermissionDenied;
        if (self.deny) |name| {
            if (claim.action == .@"fs:write" and std.mem.eql(u8, std.fs.path.basename(claim.resource), name))
                return error.PermissionDenied;
        }
    }

    fn attest(context: ?*anyopaque, _: Allocator, _: Io, name: []const u8, _: Dir, _: node.FileIdentity) kernel.HostError!void {
        const self: *const Authority = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!std.mem.eql(u8, self.root, name)) return error.PermissionDenied;
    }

    fn service(self: *Authority, root: *const node.LocalFileSystem, ceiling: *const capability.CapabilitySet) batch.Service {
        return .{
            .host = .{ .root = root, .ceiling = ceiling, .grants = .{ .context = self, .check = grant } },
            .attestation = .{ .context = self, .check = attest },
            .lock_wait_ms = 0,
        };
    }
};

fn base(bytes: []const u8) !batch.Base {
    return .{ .sha256 = try crypto.Digest.standard.digest(bytes) };
}

fn fileEquals(dir: Dir, path: []const u8, expected: []const u8) !void {
    const file = try dir.openFile(io, path, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    var bytes: [64]u8 = undefined;
    const length = try file.readPositional(io, &.{&bytes}, 0);
    try std.testing.expectEqualStrings(expected, bytes[0..length]);
}

fn noStaging(dir: Dir) !void {
    const readable = try dir.openDir(io, ".", .{ .iterate = true });
    defer readable.close(io);
    var scan = readable.iterateAssumeFirstIteration();
    while (try scan.next(io)) |entry| try std.testing.expect(!std.mem.startsWith(u8, entry.name, ".smithers-"));
}

test "guarded mutation batch compares every base and grant before any publication" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "first", .data = "one" });
    try tmp.dir.writeFile(io, .{ .sub_path = "second", .data = "two" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .root = path };
    const service = auth.service(&root, &ceiling);
    var changes = [_]batch.Change{
        .{ .path = "first", .base = try base("one"), .content = "planned" },
        .{ .path = "second", .base = try base("old"), .content = "planned" },
    };
    var stale = try service.commit(allocator, io, &changes);
    defer stale.deinit();
    try std.testing.expectEqual(0, stale.writes.len);
    try std.testing.expectEqual(1, stale.stopped.?.index);
    try std.testing.expectEqual(.preflight, stale.stopped.?.phase);
    try std.testing.expect(stale.stopped.?.reason.stale.current.matches(try base("two")));
    changes[1].base = try base("two");
    auth.deny = "second";
    var denied = try service.commit(allocator, io, &changes);
    defer denied.deinit();
    try std.testing.expectEqual(0, denied.writes.len);
    try std.testing.expectEqual(error.PermissionDenied, denied.stopped.?.reason.failed);
    try fileEquals(tmp.dir, "first", "one");
    try fileEquals(tmp.dir, "second", "two");
    try noStaging(tmp.dir);
}

test "guarded mutation batch returns ordered postimages for create replace and remove" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "nested/old", .data = "before" });
    try tmp.dir.writeFile(io, .{ .sub_path = "removed", .data = "gone" });
    const executable = try tmp.dir.openFile(io, "nested/old", .{ .allow_directory = false });
    defer executable.close(io);
    try executable.setPermissions(io, .fromMode(0o751));

    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .root = path };
    const service = auth.service(&root, &ceiling);

    const changes = [_]batch.Change{
        .{ .path = "created", .base = .absent, .content = "new" },
        .{ .path = "nested/old", .base = try base("before"), .content = "after" },
        .{ .path = "removed", .base = try base("gone"), .content = null },
    };
    var receipt = try service.commit(allocator, io, &changes);
    defer receipt.deinit();
    try std.testing.expectEqual(3, receipt.writes.len);
    try std.testing.expectEqual(null, receipt.stopped);
    for (changes, receipt.writes) |change, written| {
        try std.testing.expectEqualStrings(change.path, written.path);
        try std.testing.expect(written.post_digest.matches(if (change.content) |content| try base(content) else .absent));
    }
    try fileEquals(tmp.dir, "created", "new");
    try fileEquals(tmp.dir, "nested/old", "after");
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "removed", .{}));
    const actual = try tmp.dir.statFile(io, "nested/old", .{ .follow_symlinks = false });
    try std.testing.expectEqual(0o751, actual.permissions.toMode() & 0o777);
    const created = try tmp.dir.statFile(io, "created", .{ .follow_symlinks = false });
    try std.testing.expectEqual(0o600, created.permissions.toMode() & 0o777);
}

test "guarded mutation batch distinguishes durable prefix and uncertain current publication" {
    if (comptime !supported) return error.SkipZigTest;
    const Fault = struct {
        calls: usize = 0,

        fn flush(context: ?*anyopaque, run_io: Io, dir: Dir) kernel.HostError!void {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            self.calls += 1;
            if (self.calls == 2) return error.HostUnavailable;
            try node.DirectorySync.native.run(run_io, dir);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "first", "second", "third" }) |name| try tmp.dir.writeFile(io, .{ .sub_path = name, .data = "old" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .root = path };
    var service = auth.service(&root, &ceiling);
    var fault: Fault = .{};
    service.host.directory_sync = .{ .context = &fault, .sync = Fault.flush };

    const preimage = try base("old");
    const changes = [_]batch.Change{
        .{ .path = "first", .base = preimage, .content = "new first" },
        .{ .path = "second", .base = preimage, .content = "new second" },
        .{ .path = "third", .base = preimage, .content = "new third" },
    };
    var receipt = try service.commit(allocator, io, &changes);
    defer receipt.deinit();
    try std.testing.expectEqual(1, receipt.writes.len);
    try std.testing.expectEqualStrings("first", receipt.writes[0].path);
    try std.testing.expectEqual(1, receipt.stopped.?.index);
    try std.testing.expectEqual(.publication, receipt.stopped.?.phase);
    try std.testing.expectEqual(error.PublicationUncertain, receipt.stopped.?.reason.uncertain);
    try std.testing.expectEqual(null, receipt.cleanup_error);
    try fileEquals(tmp.dir, "first", "new first");
    try fileEquals(tmp.dir, "second", "new second");
    try fileEquals(tmp.dir, "third", "old");
    try noStaging(tmp.dir);
}

test "guarded mutation batch refuses a held workspace lock and a stale post-stage base" {
    if (comptime !supported) return error.SkipZigTest;
    const Rival = struct {
        dir: Dir,
        calls: usize = 0,
        fn supply(context: ?*anyopaque, run_io: Io, entropy: *[16]u8) (Io.Cancelable || error{RandomFailed})!void {
            const rival: *@This() = @ptrCast(@alignCast(context orelse return error.RandomFailed));
            rival.calls += 1;
            if (rival.calls == 1) {
                rival.dir.writeFile(run_io, .{ .sub_path = "second", .data = "changed" }) catch return error.RandomFailed;
            }
            entropy.* = @splat(@intCast(rival.calls));
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "first", "second" }) |name| try tmp.dir.writeFile(io, .{ .sub_path = name, .data = "old" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .root = path };
    var service = auth.service(&root, &ceiling);
    var rival: Rival = .{ .dir = tmp.dir };
    service.entropy = .{ .context = &rival, .fill = Rival.supply };
    const preimage = try base("old");
    const changes = [_]batch.Change{
        .{ .path = "first", .base = preimage, .content = "new first" },
        .{ .path = "second", .base = preimage, .content = "new second" },
    };
    {
        const locked = try tmp.dir.openDir(io, ".", .{ .iterate = true });
        defer locked.close(io);
        const file: Io.File = .{ .handle = locked.handle, .flags = .{ .nonblocking = false } };
        try std.testing.expect(try file.tryLock(io, .exclusive));
        try std.testing.expectError(error.BatchBusy, service.commit(allocator, io, &changes));
    }
    var receipt = try service.commit(allocator, io, &changes);
    defer receipt.deinit();
    try std.testing.expectEqual(0, receipt.writes.len);
    try std.testing.expectEqual(1, receipt.stopped.?.index);
    try std.testing.expectEqual(.preflight, receipt.stopped.?.phase);
    try std.testing.expect(receipt.stopped.?.reason.stale.current.matches(try base("changed")));
    try fileEquals(tmp.dir, "first", "old");
    try fileEquals(tmp.dir, "second", "changed");
    try noStaging(tmp.dir);
}

test "guarded mutation batch refuses metadata paths and symlink escapes without a prefix" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "volume");
    try tmp.dir.writeFile(io, .{ .sub_path = "external", .data = "unchanged" });
    const workspace = try tmp.dir.openDir(io, "volume", .{ .follow_symlinks = false });
    defer workspace.close(io);
    try workspace.writeFile(io, .{ .sub_path = "first", .data = "old" });
    try workspace.symLink(io, "../external", "link", .{});
    const path = try filesystem.realDirectory(allocator, io, workspace);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .root = path };
    const service = auth.service(&root, &ceiling);
    var changes = [_]batch.Change{
        .{ .path = "first", .base = try base("old"), .content = "planned" },
        .{ .path = ".jj/config.toml", .base = .absent, .content = "refused" },
    };
    try std.testing.expectError(error.PermissionDenied, service.commit(allocator, io, &changes));
    changes[1] = .{ .path = "link", .base = try base("unchanged"), .content = "refused" };
    var receipt = try service.commit(allocator, io, &changes);
    defer receipt.deinit();
    try std.testing.expectEqual(0, receipt.writes.len);
    try std.testing.expectEqual(error.PermissionDenied, receipt.stopped.?.reason.failed);
    try fileEquals(workspace, "first", "old");
    try fileEquals(tmp.dir, "external", "unchanged");
    try noStaging(workspace);
}
