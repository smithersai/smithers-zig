const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const kernel = @import("../kernel.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const Dir = std.Io.Dir;
const File = std.Io.File;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

test "Node private append retains the inode, bounds each write, and leaves parent permissions intact" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "state", .fromMode(0o755));
    const parent = try tmp.dir.statFile(io, "state", .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{ .max_file_bytes = 6 });
    defer root.deinit();
    const owner: node.OwnerPrivate = .{ .root = &root, .entropy = .system };
    try owner.append(allocator, io, "state/turns", "one\n");
    const opened = try tmp.dir.openFile(io, "state/turns", .{});
    defer opened.close(io);
    const first = try opened.stat(io);
    try owner.append(allocator, io, "state/turns", "twó\n");
    const after = try tmp.dir.statFile(io, "state/turns", .{});
    try std.testing.expectEqual(first.inode, after.inode);
    try std.testing.expectEqual(@as(u32, 0o600), after.permissions.toMode() & 0o777);
    try std.testing.expectEqual(parent.permissions.toMode(), (try tmp.dir.statFile(io, "state", .{})).permissions.toMode());
    try std.testing.expectError(error.ResourceLimit, owner.append(allocator, io, "state/turns", "too long"));
    try std.testing.expectError(error.InvalidResource, owner.append(allocator, io, "state/turns", &.{0xff}));
    try std.testing.expectError(error.InvalidResource, owner.append(allocator, io, "missing/turns", "no"));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "missing", .{}));
    var bytes: [32]u8 = undefined;
    const count = try opened.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("one\ntwó\n", bytes[0..count]);
}

test "Node private append denies broad modes, aliases, and a file rejected by the ownership port" {
    if (comptime !supported) return error.SkipZigTest;
    const Ownership = struct {
        fn reject(_: ?*anyopaque, _: std.Io, _: File) kernel.HostError!void {
            return error.PermissionDenied;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var owner: node.OwnerPrivate = .{ .root = &root, .entropy = .system };
    try owner.append(allocator, io, "turns", "retained\n");
    const opened = try tmp.dir.openFile(io, "turns", .{});
    defer opened.close(io);
    try opened.setPermissions(io, .fromMode(0o644));
    try std.testing.expectError(error.PermissionDenied, owner.append(allocator, io, "turns", "private"));
    try opened.setPermissions(io, .fromMode(0o600));
    try tmp.dir.symLink(io, "turns", "alias", .{});
    try std.testing.expectError(error.PermissionDenied, owner.append(allocator, io, "alias", "private"));
    try tmp.dir.hardLink("turns", tmp.dir, "hard", io, .{});
    try std.testing.expectError(error.PermissionDenied, owner.append(allocator, io, "turns", "private"));
    try tmp.dir.deleteFile(io, "hard");
    owner.append_options.ownership = .{ .context = null, .check = Ownership.reject };
    try std.testing.expectError(error.PermissionDenied, owner.appendLocked(allocator, io, "turns", "private"));
    var bytes: [32]u8 = undefined;
    const count = try opened.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("retained\n", bytes[0..count]);
}

test "Node locked append rejects contention and retains the inode lock through the directory flush" {
    if (comptime !supported) return error.SkipZigTest;
    const Sync = struct {
        calls: usize = 0,

        fn sync(context: ?*anyopaque, run_io: std.Io, dir: Dir) kernel.HostError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            const opened = dir.openFile(run_io, "turns", .{}) catch return error.HostUnavailable;
            defer opened.close(run_io);
            if (opened.tryLock(run_io, .exclusive) catch return error.HostUnavailable) {
                opened.unlock(run_io);
                return error.InvalidResource;
            }
            fixture.calls += 1;
            try node.DirectorySync.native.run(run_io, dir);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var owner: node.OwnerPrivate = .{ .root = &root, .entropy = .system };
    try owner.append(allocator, io, "turns", "before\n");
    var sync: Sync = .{};
    owner.directory_sync = .{ .context = &sync, .sync = Sync.sync };
    const held = try tmp.dir.openFile(io, "turns", .{ .mode = .read_write });
    defer held.close(io);
    {
        try std.testing.expect(try held.tryLock(io, .exclusive));
        defer held.unlock(io);
        try std.testing.expectError(error.AppendBusy, owner.appendLocked(allocator, io, "turns", "contended\n"));
    }
    try owner.appendLocked(allocator, io, "turns", "after\n");
    try std.testing.expect(try held.tryLock(io, .exclusive));
    defer held.unlock(io);
    try std.testing.expectEqual(@as(usize, 1), sync.calls);
    var bytes: [32]u8 = undefined;
    const count = try held.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("before\nafter\n", bytes[0..count]);
}

test "Node locked append refuses a substituted destination while holding the old inode" {
    if (comptime !supported) return error.SkipZigTest;
    const Swap = struct {
        dir: Dir,

        fn check(context: ?*anyopaque, run_io: std.Io, file: File) kernel.HostError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            const native = node.FileOwnership.native;
            try native.check(native.context, run_io, file);
            fixture.dir.rename("turns", fixture.dir, "previous", run_io) catch return error.HostUnavailable;
            fixture.dir.writeFile(run_io, .{ .sub_path = "turns", .data = "replacement", .flags = .{ .permissions = .fromMode(0o600) } }) catch
                return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var owner: node.OwnerPrivate = .{ .root = &root, .entropy = .system };
    try owner.append(allocator, io, "turns", "prior");
    var swap: Swap = .{ .dir = tmp.dir };
    owner.append_options.ownership = .{ .context = &swap, .check = Swap.check };
    try std.testing.expectError(error.PermissionDenied, owner.appendLocked(allocator, io, "turns", "refused"));
    for ([_][]const u8{ "previous", "turns" }, [_][]const u8{ "prior", "replacement" }) |leaf, expected| {
        const file = try tmp.dir.openFile(io, leaf, .{});
        defer file.close(io);
        var bytes: [32]u8 = undefined;
        const count = try file.readPositionalAll(io, &bytes, 0);
        try std.testing.expectEqualStrings(expected, bytes[0..count]);
    }
}

test "Node private append exposes an uncertain short write or directory flush failure" {
    if (comptime !supported) return error.SkipZigTest;
    const Failure = struct {
        attempts: usize = 0,

        fn write(context: ?*anyopaque, run_io: std.Io, file: File, bytes: []const u8) kernel.HostError!usize {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            fixture.attempts += 1;
            if (fixture.attempts != 1) return error.HostUnavailable;
            const native = node.AppendWrite.native;
            return native.chunk(native.context, run_io, file, bytes[0..2]);
        }

        fn sync(_: ?*anyopaque, _: std.Io, _: Dir) kernel.HostError!void {
            return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var failure: Failure = .{};
    var owner: node.OwnerPrivate = .{ .root = &root, .entropy = .system, .append_options = .{
        .write = .{ .context = &failure, .chunk = Failure.write },
    } };
    try std.testing.expectError(error.PublicationUncertain, owner.appendLocked(allocator, io, "short", "line\n"));
    try std.testing.expectEqual(@as(usize, 2), failure.attempts);
    owner.append_options.write = .native;
    owner.directory_sync = .{ .context = null, .sync = Failure.sync };
    try std.testing.expectError(error.PublicationUncertain, owner.appendLocked(allocator, io, "flush", "line\n"));
    for ([_][]const u8{ "short", "flush" }, [_][]const u8{ "li", "line\n" }) |leaf, expected| {
        const file = try tmp.dir.openFile(io, leaf, .{});
        defer file.close(io);
        try std.testing.expect(try file.tryLock(io, .exclusive));
        defer file.unlock(io);
        var bytes: [32]u8 = undefined;
        const count = try file.readPositionalAll(io, &bytes, 0);
        try std.testing.expectEqualStrings(expected, bytes[0..count]);
    }
}
