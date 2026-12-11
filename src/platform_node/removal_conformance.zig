const std = @import("std");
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

fn grantWrite(_: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
    if (claim.action != .@"fs:write") return error.PermissionDenied;
}

test "guarded removal checks the canonical write grant and syncs the parent after unlink" {
    if (comptime !supported) return error.SkipZigTest;
    const Host = struct {
        expected: []const u8,
        parent: std.Io.File.INode,
        allow: bool = false,
        checked: usize = 0,
        synced: usize = 0,

        fn check(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const host: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (claim.action != .@"fs:write" or !std.mem.eql(u8, host.expected, claim.resource)) return error.InvalidResource;
            host.checked += 1;
            if (!host.allow) return error.PermissionDenied;
        }

        fn sync(context: ?*anyopaque, run_io: Io, parent: Dir) kernel.HostError!void {
            const host: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            const held = parent.stat(run_io) catch return error.HostUnavailable;
            if (held.inode != host.parent) return error.InvalidResource;
            if (parent.statFile(run_io, "Mixed", .{ .follow_symlinks = false })) |_| {
                return error.InvalidResource;
            } else |err| if (err != error.FileNotFound) return error.HostUnavailable;
            host.synced += 1;
            try node.DirectorySync.native.run(run_io, parent);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested/inner");
    try tmp.dir.writeFile(io, .{ .sub_path = "nested/inner/Mixed", .data = "retained until permitted" });
    const parent = try tmp.dir.statFile(io, "nested/inner", .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    const resource = try std.fs.path.join(allocator, &.{ root.rootPath(), "nested/inner/Mixed" });
    defer allocator.free(resource);
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", resource)});
    defer ceiling.deinit();
    var host: Host = .{ .expected = resource, .parent = parent.inode };
    const fs: bun.GuardedFileSystem = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = &host, .check = Host.check },
        .directory_sync = .{ .context = &host, .sync = Host.sync },
    };
    const alias_exists = if (tmp.dir.statFile(io, "nested/inner/mixed", .{})) |_| true else |err| switch (err) {
        error.FileNotFound => false,
        else => return err,
    };
    const name = if (alias_exists) "nested/inner/mixed" else "nested/inner/Mixed";
    try std.testing.expectError(error.PermissionDenied, fs.remove(allocator, io, name, .{ .force = true }));
    _ = try tmp.dir.statFile(io, "nested/inner/Mixed", .{});
    try std.testing.expectEqual(@as(usize, 0), host.synced);
    host.allow = true;
    try fs.remove(allocator, io, name, .{ .recursive = true });
    try std.testing.expectEqual(@as(usize, 1), host.synced);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "nested/inner/Mixed", .{}));
    try std.testing.expectError(error.NotFound, fs.remove(allocator, io, "nested/inner/Mixed", .{}));
    try fs.remove(allocator, io, "nested/inner/Mixed", .{ .force = true });
    try std.testing.expectEqual(@as(usize, 4), host.checked);
    try std.testing.expectEqual(@as(usize, 1), host.synced);
}

test "guarded removal only deletes empty directories and force only admits stable absence" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "root/empty");
    try tmp.dir.createDirPath(io, "root/filled");
    try tmp.dir.writeFile(io, .{ .sub_path = "root/filled/content", .data = "keep" });
    try tmp.dir.symLink(io, "filled", "root/link-dir", .{ .is_directory = true });
    try tmp.dir.symLink(io, "filled/content", "root/link-file", .{});
    try tmp.dir.hardLink("root/filled/content", tmp.dir, "root/hard", io, .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPathFile(io, "root", &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", "**")});
    defer ceiling.deinit();
    const fs: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = null, .check = grantWrite } };
    try std.testing.expectError(error.PermissionDenied, fs.remove(allocator, io, "empty", .{ .recursive = true }));
    try fs.remove(allocator, io, "empty", .{});
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "root/empty", .{}));
    try std.testing.expectError(error.DirectoryNotEmpty, fs.remove(allocator, io, "filled", .{ .force = true }));
    try std.testing.expectError(error.PermissionDenied, fs.remove(allocator, io, "filled", .{ .recursive = true, .force = true }));
    try std.testing.expectError(error.NotFound, fs.remove(allocator, io, "missing/child/leaf", .{}));
    try fs.remove(allocator, io, "missing/child/leaf", .{ .force = true, .recursive = true });
    for ([_][]const u8{ ".", "../outside", "link-file", "link-dir/child", "hard", "filled/content/child" }) |name| {
        try std.testing.expectError(error.PermissionDenied, fs.remove(allocator, io, name, .{ .force = true }));
    }
    const kept = try tmp.dir.statFile(io, "root/filled/content", .{});
    try std.testing.expectEqual(@as(u64, 4), kept.size);
    try std.testing.expectEqual(.sym_link, (try tmp.dir.statFile(io, "root/link-file", .{ .follow_symlinks = false })).kind);
}

test "forced removal refuses a nested parent substitution and an ancestor created during the grant" {
    if (comptime !supported) return error.SkipZigTest;
    const Host = struct {
        dir: Dir,
        create: bool = false,

        fn check(context: ?*anyopaque, _: Allocator, run_io: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            if (claim.action != .@"fs:write") return error.PermissionDenied;
            const host: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (host.create) {
                host.dir.createDirPath(run_io, "previously-missing/inner") catch return error.HostUnavailable;
                return;
            }
            host.dir.rename("nested", host.dir, "parked", run_io) catch return error.HostUnavailable;
            host.dir.createDirPath(run_io, "nested/inner") catch return error.HostUnavailable;
            host.dir.writeFile(run_io, .{ .sub_path = "nested/inner/file", .data = "replacement" }) catch return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested/inner");
    try tmp.dir.writeFile(io, .{ .sub_path = "nested/inner/file", .data = "original" });
    const original = try tmp.dir.statFile(io, "nested/inner/file", .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", "**")});
    defer ceiling.deinit();
    var host: Host = .{ .dir = tmp.dir };
    const fs: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = &host, .check = Host.check } };
    try std.testing.expectError(error.PermissionDenied, fs.remove(allocator, io, "nested/inner/file", .{ .force = true }));
    try std.testing.expectEqual(original.inode, (try tmp.dir.statFile(io, "parked/inner/file", .{})).inode);
    try std.testing.expectEqual(@as(u64, 11), (try tmp.dir.statFile(io, "nested/inner/file", .{})).size);
    host.create = true;
    try std.testing.expectError(error.PermissionDenied, fs.remove(allocator, io, "previously-missing/inner/file", .{ .force = true }));
    try std.testing.expectEqual(.directory, (try tmp.dir.statFile(io, "previously-missing/inner", .{})).kind);
}

test "guarded removal reports uncertain durability when the unlink succeeded" {
    if (comptime !supported) return error.SkipZigTest;
    const Host = struct {
        fn refused(_: ?*anyopaque, _: Io, _: Dir) kernel.HostError!void {
            return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "receipt", .data = "known fixture" });
    var path: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try node.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", "**")});
    defer ceiling.deinit();
    const fs: node.GuardedFileSystem = .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = grantWrite },
        .directory_sync = .{ .context = null, .sync = Host.refused },
    };
    try std.testing.expectError(error.PublicationUncertain, fs.remove(allocator, io, "receipt", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "receipt", .{}));
}
