const std = @import("std");

test {
    _ = @import("directory_rename_conformance.zig");
    _ = @import("directory_create_conformance.zig");
    _ = @import("file_copy_conformance.zig");
    _ = @import("recursive_removal_conformance.zig");
}
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const allocator = std.testing.allocator;
const io = std.testing.io;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

fn allow(_: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {}

test "guarded stat checks the actual spelling and reports metadata without opening file contents" {
    if (comptime !supported) return error.SkipZigTest;
    const Grant = struct {
        expected: []const u8,
        seen: usize = 0,

        fn check(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const grant: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (claim.action != .@"fs:read" or !std.mem.eql(u8, grant.expected, claim.resource)) return error.PermissionDenied;
            grant.seen += 1;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "outer/inner");
    const file = try tmp.dir.createFile(io, "outer/inner/Mixed", .{});
    defer file.close(io);
    try file.writeStreamingAll(io, "known bytes");
    try file.setPermissions(io, .fromMode(0));
    const expected_stat = try file.stat(io);
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    const absolute = try std.fs.path.join(allocator, &.{ root.rootPath(), "outer/inner/Mixed" });
    defer allocator.free(absolute);
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:read", absolute)});
    defer ceiling.deinit();
    var grant: Grant = .{ .expected = absolute };
    const fs: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = &grant, .check = Grant.check } };
    const alias_exists = if (tmp.dir.statFile(io, "outer/inner/mixed", .{})) |_| true else |err| switch (err) {
        error.FileNotFound => false,
        else => return err,
    };
    const info = try fs.stat(allocator, io, if (alias_exists) "outer/inner/mixed" else "outer/inner/Mixed");
    try std.testing.expectEqual(.file, info.kind);
    try std.testing.expectEqual(@as(u64, expected_stat.inode), info.identity.inode);
    try std.testing.expectEqual(expected_stat.size, info.size);
    try std.testing.expectEqual(expected_stat.block_size, info.block_size);
    try std.testing.expectEqual(expected_stat.mtime.nanoseconds, info.mtime_ns);
    try std.testing.expectEqual(@as(u16, 0), info.mode & 0o777);
    try std.testing.expectEqual(@as(usize, 1), grant.seen);
    try tmp.dir.symLink(io, "Mixed", "outer/inner/link", .{});
    try std.testing.expectError(error.PermissionDenied, fs.stat(allocator, io, "outer/inner/link"));
    try tmp.dir.hardLink("outer/inner/Mixed", tmp.dir, "outer/inner/hard", io, .{});
    try std.testing.expectError(error.PermissionDenied, fs.stat(allocator, io, "outer/inner/Mixed"));
}

test "guarded rename checks both source grants and the destination grant before descriptor-relative publication" {
    if (comptime !supported) return error.SkipZigTest;
    const Grants = struct {
        source: []const u8,
        destination: []const u8,
        expected_syncs: [2]u64,
        synced: usize = 0,
        visited: usize = 0,
        refuse: ?usize = null,

        fn check(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const grants: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            const index = grants.visited;
            if (index >= 3) return error.InvalidResource;
            grants.visited += 1;
            const expected = if (index == 2) grants.destination else grants.source;
            if (claim.action != (if (index == 0) capability.Action.@"fs:read" else .@"fs:write") or
                !std.mem.eql(u8, expected, claim.resource)) return error.InvalidResource;
            if (grants.refuse == index) return error.PermissionDenied;
        }

        fn sync(context: ?*anyopaque, run_io: Io, dir: Dir) kernel.HostError!void {
            const grants: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            const info = dir.stat(run_io) catch return error.HostUnavailable;
            if (grants.synced >= grants.expected_syncs.len or info.inode != grants.expected_syncs[grants.synced]) return error.InvalidResource;
            grants.synced += 1;
            try node.DirectorySync.native.run(run_io, dir);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "source/nested");
    try tmp.dir.createDirPath(io, "target/nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "source/nested/from", .data = "move this" });
    try tmp.dir.writeFile(io, .{ .sub_path = "target/nested/to", .data = "replace this" });
    const source_stat = try tmp.dir.statFile(io, "source/nested/from", .{});
    const target_stat = try tmp.dir.statFile(io, "target/nested/to", .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    const source = try std.fs.path.join(allocator, &.{ root.rootPath(), "source/nested/from" });
    defer allocator.free(source);
    const target = try std.fs.path.join(allocator, &.{ root.rootPath(), "target/nested/to" });
    defer allocator.free(target);
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.CapabilityPattern.init(.@"fs:read", source),
        try capability.CapabilityPattern.init(.@"fs:write", source),
        try capability.CapabilityPattern.init(.@"fs:write", target),
    });
    defer ceiling.deinit();
    var grants: Grants = .{ .source = source, .destination = target, .expected_syncs = .{
        (try tmp.dir.statFile(io, "source/nested", .{})).inode,
        (try tmp.dir.statFile(io, "target/nested", .{})).inode,
    } };
    const fs: bun.GuardedFileSystem = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = &grants, .check = Grants.check },
        .directory_sync = .{ .context = &grants, .sync = Grants.sync },
    };
    for (0..3) |refuse| {
        grants.visited = 0;
        grants.refuse = refuse;
        try std.testing.expectError(error.PermissionDenied, fs.rename(allocator, io, source, target));
        try std.testing.expectEqual(refuse + 1, grants.visited);
        try std.testing.expectEqual(@as(usize, 0), grants.synced);
        try std.testing.expectEqual(source_stat.inode, (try tmp.dir.statFile(io, "source/nested/from", .{})).inode);
        try std.testing.expectEqual(target_stat.inode, (try tmp.dir.statFile(io, "target/nested/to", .{})).inode);
    }
    grants.refuse = null;
    grants.visited = 0;
    try fs.rename(allocator, io, source, target);
    try std.testing.expectEqual(@as(usize, 3), grants.visited);
    try std.testing.expectEqual(@as(usize, 2), grants.synced);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "source/nested/from", .{}));
    try std.testing.expectEqual(source_stat.inode, (try tmp.dir.statFile(io, "target/nested/to", .{})).inode);
}

test "a pending rename grant cannot substitute a nested destination parent" {
    if (comptime !supported) return error.SkipZigTest;
    const Swap = struct {
        dir: Dir,
        checks: usize = 0,

        fn check(context: ?*anyopaque, _: Allocator, run_io: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            fixture.checks += 1;
            if (fixture.checks != 3) return;
            fixture.dir.rename("target", fixture.dir, "parked", run_io) catch return error.HostUnavailable;
            fixture.dir.createDirPath(run_io, "target/a/b") catch return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "source/a/b");
    try tmp.dir.createDirPath(io, "target/a/b");
    try tmp.dir.writeFile(io, .{ .sub_path = "source/a/b/value", .data = "original" });
    const original = try tmp.dir.statFile(io, "source/a/b/value", .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"*", "**")});
    defer ceiling.deinit();
    var swap: Swap = .{ .dir = tmp.dir };
    const fs: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = &swap, .check = Swap.check } };
    try std.testing.expectError(error.PermissionDenied, fs.rename(allocator, io, "source/a/b/value", "target/a/b/value"));
    try std.testing.expectEqual(@as(usize, 3), swap.checks);
    try std.testing.expectEqual(original.inode, (try tmp.dir.statFile(io, "source/a/b/value", .{})).inode);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "target/a/b/value", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "parked/a/b/value", .{}));
}

test "guarded rename uses atomic no-replace for the authorized absent destination and refuses directories" {
    if (comptime !supported) return error.SkipZigTest;
    const Race = struct {
        enabled: bool = true,
        calls: usize = 0,

        fn move(context: ?*anyopaque, run_io: Io, from: Dir, old_name: [:0]const u8, to: Dir, new_name: [:0]const u8, mode: node.Rename.Mode) node.FileSystemError!void {
            const race: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (mode != .exclusive) return error.InvalidResource;
            race.calls += 1;
            if (race.enabled) to.writeFile(run_io, .{ .sub_path = new_name, .data = "winner" }) catch return error.HostUnavailable;
            const native = node.Rename.native;
            return native.move(native.context, run_io, from, old_name, to, new_name, mode);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "from/nested");
    try tmp.dir.createDirPath(io, "to/nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "from/nested/file", .data = "original" });
    const original = try tmp.dir.statFile(io, "from/nested/file", .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"*", "**")});
    defer ceiling.deinit();
    var race: Race = .{};
    const fs: node.GuardedFileSystem = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = allow },
        .renamer = .{ .context = &race, .move = Race.move },
    };
    try std.testing.expectError(error.PermissionDenied, fs.rename(allocator, io, "from/nested", "to/nested/new"));
    try std.testing.expectError(error.PermissionDenied, fs.rename(allocator, io, "from/nested/file", "../outside"));
    try std.testing.expectEqual(@as(usize, 0), race.calls);
    try std.testing.expectError(error.AlreadyExists, fs.rename(allocator, io, "from/nested/file", "to/nested/file"));
    try std.testing.expectEqual(original.inode, (try tmp.dir.statFile(io, "from/nested/file", .{})).inode);
    try std.testing.expect(original.inode != (try tmp.dir.statFile(io, "to/nested/file", .{})).inode);
    race.enabled = false;
    try fs.rename(allocator, io, "from/nested/file", "to/nested/available");
    try std.testing.expectEqual(original.inode, (try tmp.dir.statFile(io, "to/nested/available", .{})).inode);
}
