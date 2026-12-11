const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const kernel = @import("../kernel.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const Dir = std.Io.Dir;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

test "Node private publication creates owner-only ancestors and replaces the final inode atomically" {
    if (comptime !supported) return error.SkipZigTest;
    const Entropy = struct {
        fn fill(_: ?*anyopaque, _: std.Io, value: *[16]u8) (std.Io.Cancelable || error{RandomFailed})!void {
            @memset(value, 0x12);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "work", .fromMode(0o755));
    try tmp.dir.createDir(io, "work/state", .fromMode(0o755));
    var path_buffer: [Dir.max_path_bytes]u8 = undefined;
    const root = try tmp.dir.realPathFile(io, "work", &path_buffer);
    var fs = try node.LocalFileSystem.init(allocator, io, path_buffer[0..root], .{ .max_file_bytes = 32 });
    defer fs.deinit();
    const service: node.OwnerPrivate = .{ .root = &fs, .entropy = .{ .context = null, .fill = Entropy.fill } };
    try service.write(allocator, io, "state/snapshots/receipt", "original");
    const expected_path = try std.fs.path.join(allocator, &.{ fs.rootPath(), "state/snapshots" });
    defer allocator.free(expected_path);
    const prepared = try service.directory(allocator, io, "state/snapshots");
    defer allocator.free(prepared);
    try std.testing.expectEqualStrings(expected_path, prepared);
    for ([_][]const u8{ "work/state", "work/state/snapshots" }) |name| {
        const stat = try tmp.dir.statFile(io, name, .{});
        try std.testing.expectEqual(@as(u32, 0o700), stat.permissions.toMode() & 0o777);
    }
    const prior = try tmp.dir.openFile(io, "work/state/snapshots/receipt", .{});
    defer prior.close(io);
    const prior_stat = try prior.stat(io);
    try std.testing.expectEqual(@as(u32, 0o600), prior_stat.permissions.toMode() & 0o777);
    try service.write(allocator, io, "state/snapshots/receipt", "replacement");
    const current = try tmp.dir.openFile(io, "work/state/snapshots/receipt", .{});
    defer current.close(io);
    const current_stat = try current.stat(io);
    try std.testing.expect(prior_stat.inode != current_stat.inode);
    try std.testing.expectEqual(@as(u32, 0o600), current_stat.permissions.toMode() & 0o777);
    var bytes: [32]u8 = undefined;
    const old_len = try prior.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("original", bytes[0..old_len]);
    const new_len = try current.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("replacement", bytes[0..new_len]);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "work/state/snapshots/.smithers-12121212121212121212121212121212.tmp", .{}));
}

test "Node private publication refuses paths outside the root, aliases, and an unowned directory" {
    if (comptime !supported) return error.SkipZigTest;
    const Refusal = struct {
        stages: usize = 0,

        fn owned(_: ?*anyopaque, _: std.Io, _: Dir) kernel.HostError!void {
            return error.PermissionDenied;
        }

        fn entropy(context: ?*anyopaque, _: std.Io, bytes: *[16]u8) (std.Io.Cancelable || error{RandomFailed})!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.RandomFailed));
            fixture.stages += 1;
            @memset(bytes, 0x11);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "work", .default_dir);
    try tmp.dir.createDir(io, "work/unowned", .default_dir);
    try tmp.dir.createDir(io, "external", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "external/text", .data = "original" });
    try tmp.dir.symLink(io, "../external", "work/alias-dir", .{ .is_directory = true });
    try tmp.dir.symLink(io, "../external/text", "work/alias", .{});
    try tmp.dir.hardLink("external/text", tmp.dir, "work/hard", io, .{});
    var path_buffer: [Dir.max_path_bytes]u8 = undefined;
    const root = try tmp.dir.realPathFile(io, "work", &path_buffer);
    var fs = try node.LocalFileSystem.init(allocator, io, path_buffer[0..root], .{ .max_file_bytes = 8 });
    defer fs.deinit();
    var fixture: Refusal = .{};
    var service: node.OwnerPrivate = .{ .root = &fs, .entropy = .{ .context = &fixture, .fill = Refusal.entropy } };
    for ([_][]const u8{ "../external/text", ".", "alias-dir/text", "alias", "hard" }) |name| {
        try std.testing.expectError(error.PermissionDenied, service.write(allocator, io, name, "changed"));
    }
    try std.testing.expectError(error.ResourceLimit, service.write(allocator, io, "new", "too large"));
    const unowned_before = try tmp.dir.statFile(io, "work/unowned", .{});
    service.ownership = .{ .context = null, .check = Refusal.owned };
    try std.testing.expectError(error.PermissionDenied, service.write(allocator, io, "unowned/receipt", "changed"));
    const unowned_after = try tmp.dir.statFile(io, "work/unowned", .{});
    try std.testing.expectEqual(unowned_before.permissions.toMode(), unowned_after.permissions.toMode());
    try std.testing.expectEqual(@as(usize, 0), fixture.stages);
    const outside = try tmp.dir.openFile(io, "external/text", .{});
    defer outside.close(io);
    var bytes: [32]u8 = undefined;
    const length = try outside.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("original", bytes[0..length]);
}

test "Node directory sync uses the resolved descriptor and rejects substitution and sync failure" {
    if (comptime !supported) return error.SkipZigTest;
    const Sync = struct {
        inode: std.Io.File.INode,
        total: usize = 0,
        refuse: bool = false,

        fn sync(context: ?*anyopaque, run_io: std.Io, dir: Dir) kernel.HostError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            const stat = dir.stat(run_io) catch return error.HostUnavailable;
            if (fixture.inode != stat.inode) return error.InvalidResource;
            fixture.total += 1;
            if (fixture.refuse) return error.HostUnavailable;
            try node.DirectorySync.native.run(run_io, dir);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "child", .default_dir);
    var path_buffer: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path_buffer);
    var fs = try node.LocalFileSystem.init(allocator, io, path_buffer[0..length], .{});
    defer fs.deinit();
    const absolute = try std.fs.path.join(allocator, &.{ fs.rootPath(), "child" });
    defer allocator.free(absolute);
    const local = fs.service();
    const target = try local.resolve(local.context, allocator, io, fs.rootPath(), absolute, .read);
    defer target.release(target.context, io);
    const stat = try tmp.dir.statFile(io, "child", .{});
    var fixture: Sync = .{ .inode = stat.inode };
    const service: node.OwnerPrivate = .{
        .root = &fs,
        .entropy = .system,
        .directory_sync = .{ .context = &fixture, .sync = Sync.sync },
    };
    try service.syncDirectory(allocator, io, target);
    fixture.refuse = true;
    try std.testing.expectError(error.HostUnavailable, service.syncDirectory(allocator, io, target));
    try tmp.dir.rename("child", tmp.dir, "moved", io);
    try tmp.dir.createDir(io, "child", .default_dir);
    try std.testing.expectError(error.PermissionDenied, service.syncDirectory(allocator, io, target));
    try std.testing.expectEqual(@as(usize, 2), fixture.total);
}

test "Node publication distinguishes committed bytes from failed directory durability" {
    if (comptime !supported) return error.SkipZigTest;
    const Host = struct {
        refused: bool = true,
        observed: bool = false,

        fn sync(context: ?*anyopaque, run_io: std.Io, dir: Dir) kernel.HostError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            if (fixture.refused) return error.HostUnavailable;
            try node.DirectorySync.native.run(run_io, dir);
        }

        fn report(context: ?*anyopaque, stage: node.PublicationObserver.Stage, reason: node.PublicationError) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.observed = stage == .flush and reason == error.PublicationUncertain;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path_buffer);
    var fs = try node.LocalFileSystem.init(allocator, io, path_buffer[0..length], .{});
    defer fs.deinit();
    var fixture: Host = .{};
    const service: node.OwnerPrivate = .{
        .root = &fs,
        .entropy = .system,
        .directory_sync = .{ .context = &fixture, .sync = Host.sync },
        .observer = .{ .context = &fixture, .failed = Host.report },
    };
    try std.testing.expectError(error.PublicationUncertain, service.write(allocator, io, "receipt", "durable body"));
    try std.testing.expect(fixture.observed);
    const file = try tmp.dir.openFile(io, "receipt", .{});
    defer file.close(io);
    var bytes: [32]u8 = undefined;
    const amount = try file.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("durable body", bytes[0..amount]);
    fixture.refused = false;
    try service.write(allocator, io, "receipt", "durable body");
}

test "Node publication skips a staging name that matches the destination" {
    if (comptime !supported) return error.SkipZigTest;
    const Entropy = struct {
        attempts: u8 = 0,

        fn fill(context: ?*anyopaque, _: std.Io, value: *[16]u8) (std.Io.Cancelable || error{RandomFailed})!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.RandomFailed));
            @memset(value, 0x11 + fixture.attempts);
            fixture.attempts += 1;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path_buffer);
    var fs = try node.LocalFileSystem.init(allocator, io, path_buffer[0..length], .{});
    defer fs.deinit();
    var fixture: Entropy = .{};
    const service: node.OwnerPrivate = .{ .root = &fs, .entropy = .{ .context = &fixture, .fill = Entropy.fill } };
    const leaf = ".SMITHERS-11111111111111111111111111111111.TMP";
    try service.write(allocator, io, leaf, "sealed");
    try std.testing.expectEqual(@as(u8, 2), fixture.attempts);
    const file = try tmp.dir.openFile(io, leaf, .{});
    defer file.close(io);
    var bytes: [32]u8 = undefined;
    const length_read = try file.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("sealed", bytes[0..length_read]);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, ".smithers-12121212121212121212121212121212.tmp", .{}));
}
