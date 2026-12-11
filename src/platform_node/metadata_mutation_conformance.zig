const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const allocator = std.testing.allocator;
const io = std.testing.io;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

extern "c" fn mkfifo(path: [*:0]const u8, mode: std.posix.mode_t) c_int;

test "guarded chmod and chown need only a write grant and use platform metadata access" {
    if (comptime !supported) return error.SkipZigTest;
    const Grant = struct {
        exact: []const u8,
        denied: bool = true,
        checked: usize = 0,

        fn check(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const grant: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (claim.action != .@"fs:write" or !std.mem.eql(u8, grant.exact, claim.resource)) return error.InvalidResource;
            grant.checked += 1;
            if (grant.denied) return error.PermissionDenied;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested/inner");
    const file = try tmp.dir.createFile(io, "nested/inner/Guarded", .{});
    defer file.close(io);
    try file.writeStreamingAll(io, "retained");
    try file.setPermissions(io, .fromMode(0));
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    const absolute = try std.fs.path.join(allocator, &.{ root.rootPath(), "nested/inner/Guarded" });
    defer allocator.free(absolute);
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", absolute)});
    defer ceiling.deinit();
    var grant: Grant = .{ .exact = absolute };
    const service: bun.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = &grant, .check = Grant.check } };
    const alias_exists = if (tmp.dir.statFile(io, "nested/inner/guarded", .{})) |_| true else |err| switch (err) {
        error.FileNotFound => false,
        else => return err,
    };
    const name = if (alias_exists) "nested/inner/guarded" else "nested/inner/Guarded";
    try std.testing.expectError(error.PermissionDenied, service.chmod(allocator, io, name, 0o640));
    try std.testing.expectError(error.PermissionDenied, service.chown(allocator, io, name, -1, -1));
    try std.testing.expectEqual(@as(u32, 0), (try file.stat(io)).permissions.toMode() & 0o7777);
    try std.testing.expectEqual(@as(usize, 2), grant.checked);
    grant.denied = false;
    try std.testing.expectError(error.InvalidResource, service.chmod(allocator, io, name, -1));
    try std.testing.expectError(error.InvalidResource, service.chmod(allocator, io, name, 0o10000));
    try std.testing.expectError(error.InvalidResource, service.chown(allocator, io, name, -2, -1));
    try std.testing.expectError(error.InvalidResource, service.chown(allocator, io, name, -1, std.math.maxInt(u32)));
    try std.testing.expectEqual(@as(usize, 2), grant.checked);

    const inspect = node.FileMetadataMutator.native.stat;
    const original = try inspect(null, io, file);
    if (comptime builtin.os.tag == .macos) {
        try std.testing.expectError(error.PermissionDenied, service.chmod(allocator, io, name, 0o640));
        const refused = try inspect(null, io, file);
        try std.testing.expectEqual(@as(u16, 0), refused.mode & 0o7777);
        try file.setPermissions(io, .fromMode(0o200));
    }
    // Set only IDs the test process already owns. No privileged change is needed.
    try service.chown(allocator, io, name, original.uid, -1);
    try service.chown(allocator, io, name, -1, original.gid);
    try service.chmod(allocator, io, name, 0o640);
    const current = try inspect(null, io, file);
    try std.testing.expectEqual(original.identity, current.identity);
    try std.testing.expectEqual(original.uid, current.uid);
    try std.testing.expectEqual(original.gid, current.gid);
    try std.testing.expectEqual(@as(u16, 0o640), current.mode & 0o7777);
    try std.testing.expectEqual(original.size, current.size);
    try std.testing.expectEqual(@as(usize, if (builtin.os.tag == .macos) 6 else 5), grant.checked);
}

test "guarded metadata mutations refuse root, symlink, hard link, special file, and directory" {
    if (comptime !supported) return error.SkipZigTest;
    const Grant = struct {
        fn check(_: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            if (claim.action != .@"fs:write") return error.PermissionDenied;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "inner/dir");
    try tmp.dir.writeFile(io, .{ .sub_path = "inner/target", .data = "retained", .flags = .{ .permissions = .fromMode(0o640) } });
    const original = try tmp.dir.statFile(io, "inner/target", .{});
    try tmp.dir.symLink(io, "target", "inner/link", .{});
    try tmp.dir.hardLink("inner/target", tmp.dir, "inner/hard", io, .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    if (comptime builtin.os.tag == .linux) {
        const rc = std.os.linux.mknodat(tmp.dir.handle, "inner/pipe", std.os.linux.S.IFIFO | 0o600, 0);
        try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
    } else {
        const absolute = try std.fmt.allocPrintSentinel(allocator, "{s}/inner/pipe", .{root.rootPath()}, 0);
        defer allocator.free(absolute);
        try std.testing.expectEqual(@as(c_int, 0), mkfifo(absolute, 0o600));
    }
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", "**")});
    defer ceiling.deinit();
    const service: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = null, .check = Grant.check } };
    for ([_][]const u8{ ".", "inner/dir", "inner/link", "inner/hard", "inner/pipe" }) |name| {
        try std.testing.expectError(error.PermissionDenied, service.chmod(allocator, io, name, 0));
        try std.testing.expectError(error.PermissionDenied, service.chown(allocator, io, name, -1, -1));
    }
    try std.testing.expectError(error.NotFound, service.chmod(allocator, io, "inner/missing", 0));
    const stat = try tmp.dir.statFile(io, "inner/target", .{});
    try std.testing.expectEqual(original.permissions.toMode(), stat.permissions.toMode());
    try std.testing.expectEqual(@as(u64, 8), stat.size);
}

test "guarded metadata refuses nested parent substitution at grant and leaf substitution at open" {
    if (comptime !supported) return error.SkipZigTest;
    const Host = struct {
        dir: Dir,
        swap_on_grant: bool = true,
        opened: usize = 0,
        new_mode: u32 = 0,

        fn check(context: ?*anyopaque, _: Allocator, run_io: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const host: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (!host.swap_on_grant) return;
            host.dir.rename("nested", host.dir, "parked", run_io) catch return error.HostUnavailable;
            host.dir.createDirPath(run_io, "nested/inner") catch return error.HostUnavailable;
            host.dir.writeFile(run_io, .{ .sub_path = "nested/inner/file", .data = "replacement", .flags = .{ .permissions = .fromMode(0o400) } }) catch
                return error.HostUnavailable;
        }

        fn open(context: ?*anyopaque, run_io: Io, parent: Dir, leaf: [:0]const u8) kernel.HostError!File {
            const host: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            host.opened += 1;
            const port = node.FileMetadataMutator.native;
            const held = try port.open(port.context, run_io, parent, leaf);
            errdefer held.close(run_io);
            parent.rename(leaf, parent, "displaced", run_io) catch return error.HostUnavailable;
            parent.writeFile(run_io, .{ .sub_path = leaf, .data = "new inode", .flags = .{ .permissions = .fromMode(0o440) } }) catch
                return error.HostUnavailable;
            const replaced = parent.statFile(run_io, leaf, .{}) catch return error.HostUnavailable;
            host.new_mode = replaced.permissions.toMode();
            return held;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested/inner");
    try tmp.dir.writeFile(io, .{ .sub_path = "nested/inner/file", .data = "original", .flags = .{ .permissions = .fromMode(0o640) } });
    const original = try tmp.dir.statFile(io, "nested/inner/file", .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", "**")});
    defer ceiling.deinit();
    var host: Host = .{ .dir = tmp.dir };
    var service: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = &host, .check = Host.check } };
    service.mutator.context = &host;
    service.mutator.open = Host.open;
    try std.testing.expectError(error.PermissionDenied, service.chmod(allocator, io, "nested/inner/file", 0));
    try std.testing.expectEqual(@as(usize, 0), host.opened);
    const after_grant = try tmp.dir.statFile(io, "nested/inner/file", .{});
    host.swap_on_grant = false;
    try std.testing.expectError(error.PermissionDenied, service.chmod(allocator, io, "nested/inner/file", 0));
    try std.testing.expectEqual(@as(usize, 1), host.opened);
    const modes = [_]u32{ original.permissions.toMode(), after_grant.permissions.toMode(), host.new_mode };
    for ([_][]const u8{ "parked/inner/file", "nested/inner/displaced", "nested/inner/file" }, modes) |leaf, mode| {
        const current = try tmp.dir.statFile(io, leaf, .{});
        try std.testing.expectEqual(mode, current.permissions.toMode());
    }
}

test "guarded mode mutation reports an uncertain metadata flush after the inode changed" {
    if (comptime !supported) return error.SkipZigTest;
    const Host = struct {
        flushed: bool = false,

        fn check(_: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {}

        fn sync(context: ?*anyopaque, run_io: Io, _: Dir, file: File) kernel.HostError!void {
            const host: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            const port = node.FileMetadataMutator.native;
            const info = try port.stat(port.context, run_io, file);
            host.flushed = info.mode & 0o777 == 0o600;
            return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "file", .data = "retained", .flags = .{ .permissions = .fromMode(0o640) } });
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", "**")});
    defer ceiling.deinit();
    var host: Host = .{};
    var service: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = null, .check = Host.check } };
    service.mutator.context = &host;
    service.mutator.sync = Host.sync;
    try std.testing.expectError(error.PublicationUncertain, service.chmod(allocator, io, "file", 0o600));
    try std.testing.expect(host.flushed);
    try std.testing.expectEqual(@as(u32, 0o600), (try tmp.dir.statFile(io, "file", .{})).permissions.toMode() & 0o777);
}
