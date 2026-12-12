const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const host_io = std.testing.io;
const allocator = std.testing.allocator;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

fn permitRead(_: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
    if (claim.action != .@"fs:read") return error.PermissionDenied;
}

test "guarded listing yields depth-first sibling order and only the names of symlinks" {
    if (comptime !supported) return error.SkipZigTest;
    const Grant = struct {
        resource: []const u8,
        allowed: bool = false,
        checks: usize = 0,

        fn check(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const grant: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (claim.action != .@"fs:read" or !std.mem.eql(u8, claim.resource, grant.resource)) return error.InvalidResource;
            grant.checks += 1;
            if (!grant.allowed) return error.PermissionDenied;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(host_io, "root/Directory/a/nested");
    try tmp.dir.createDirPath(host_io, "outside");
    try tmp.dir.writeFile(host_io, .{ .sub_path = "root/Directory/a/nested/x", .data = "nested bytes" });
    try tmp.dir.writeFile(host_io, .{ .sub_path = "root/Directory/a/z", .data = "other bytes" });
    try tmp.dir.writeFile(host_io, .{ .sub_path = "root/Directory/a-outer", .data = "neighbor" });
    try tmp.dir.writeFile(host_io, .{ .sub_path = "outside/not-listed", .data = "outside" });
    try tmp.dir.symLink(host_io, "../../outside", "root/Directory/link", .{ .is_directory = true });
    try tmp.dir.symLink(host_io, "a/not-found", "root/Directory/dangling", .{});
    try tmp.dir.hardLink("root/Directory/a/z", tmp.dir, "root/Directory/hard", host_io, .{});
    var path: [Dir.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPathFile(host_io, "root", &path);
    var root = try node.LocalFileSystem.init(allocator, host_io, path[0..size], .{});
    defer root.deinit();
    const resource = try std.fs.path.join(allocator, &.{ root.rootPath(), "Directory" });
    defer allocator.free(resource);
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:read", resource)});
    defer ceiling.deinit();
    var grant: Grant = .{ .resource = resource };
    const fs: bun.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = &grant, .check = Grant.check } };
    const case_alias = if (tmp.dir.statFile(host_io, "root/directory", .{})) |_| true else |err| switch (err) {
        error.FileNotFound => false,
        else => return err,
    };
    const name = if (case_alias) "directory" else "Directory";
    try std.testing.expectError(error.PermissionDenied, fs.readDirectory(allocator, host_io, name, .{ .recursive = true }));
    grant.allowed = true;
    var listing = try fs.readDirectory(allocator, host_io, name, .{ .recursive = true });
    defer listing.deinit();
    const expected = [_][]const u8{ "a", "a/nested", "a/nested/x", "a/z", "a-outer", "dangling", "hard", "link" };
    try std.testing.expectEqual(expected.len, listing.paths.len);
    for (expected, listing.paths) |wanted, actual| try std.testing.expectEqualStrings(wanted, actual);

    var entries = try fs.readDirectoryEntries(allocator, host_io, name);
    defer entries.deinit();
    const shallow = [_][]const u8{ "a", "a-outer", "dangling", "hard", "link" };
    try std.testing.expectEqual(shallow.len, entries.items.len);
    for (shallow, entries.items) |wanted, actual| {
        try std.testing.expectEqualStrings(wanted, actual.name);
        try std.testing.expectEqual(.unknown, actual.kind);
    }
    try std.testing.expectEqual(@as(usize, 3), grant.checks);
}

test "guarded listing applies the entry depth and encoded-size limits and admits root and empty directories" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(host_io, "nested/empty");
    try tmp.dir.createDir(host_io, "one", .default_dir);
    try tmp.dir.writeFile(host_io, .{ .sub_path = "one/a", .data = "file" });
    var path: [Dir.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPath(host_io, &path);
    var root = try node.LocalFileSystem.init(allocator, host_io, path[0..size], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:read", "**")});
    defer ceiling.deinit();
    const fs: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = null, .check = permitRead } };
    var root_names = try fs.readDirectory(allocator, host_io, ".", .{});
    defer root_names.deinit();
    try std.testing.expectEqual(@as(usize, 2), root_names.paths.len);
    var exact = try fs.readDirectory(allocator, host_io, "one", .{ .max_entries = 1, .max_bytes = 5 });
    defer exact.deinit();
    try std.testing.expectEqualStrings("a", exact.paths[0]);
    var empty = try fs.readDirectory(allocator, host_io, "nested/empty", .{ .max_entries = 0, .max_bytes = 2 });
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.paths.len);
    try std.testing.expectError(error.ResourceLimit, fs.readDirectory(allocator, host_io, "one", .{ .max_bytes = 4 }));
    try std.testing.expectError(error.ResourceLimit, fs.readDirectory(allocator, host_io, "one", .{ .max_entries = 0 }));
    try std.testing.expectError(error.ResourceLimit, fs.readDirectory(allocator, host_io, "nested", .{ .recursive = true, .max_depth = 0 }));
    try std.testing.expectError(error.NotFound, fs.readDirectory(allocator, host_io, "missing/ancestor/folder", .{}));
    try std.testing.expectError(error.InvalidResource, fs.readDirectory(allocator, host_io, "one/a", .{}));
    if (comptime builtin.os.tag == .linux) {
        const parent = try tmp.dir.openDir(host_io, "one", .{});
        defer parent.close(host_io);
        const file = try parent.createFile(host_io, &.{0xff}, .{});
        file.close(host_io);
        try std.testing.expectError(error.InvalidResource, fs.readDirectory(allocator, host_io, "one", .{}));
    }
}

test "guarded directory read refuses a nested directory substituted during its grant" {
    if (comptime !supported) return error.SkipZigTest;
    const Swap = struct {
        dir: Dir,

        fn check(context: ?*anyopaque, _: Allocator, io: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {
            const swap: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            swap.dir.rename("nested", swap.dir, "parked", io) catch return error.HostUnavailable;
            swap.dir.createDirPath(io, "nested/target") catch return error.HostUnavailable;
            swap.dir.writeFile(io, .{ .sub_path = "nested/target/replacement", .data = "replacement" }) catch return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(host_io, "nested/target");
    try tmp.dir.writeFile(host_io, .{ .sub_path = "nested/target/original", .data = "original" });
    var path: [Dir.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPath(host_io, &path);
    var root = try node.LocalFileSystem.init(allocator, host_io, path[0..size], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:read", "**")});
    defer ceiling.deinit();
    var swap: Swap = .{ .dir = tmp.dir };
    const fs: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = &swap, .check = Swap.check } };
    try std.testing.expectError(error.PermissionDenied, fs.readDirectory(allocator, host_io, "nested/target", .{ .recursive = true }));
}

test "guarded listing returns Busy when a named entry disappears during the walk" {
    if (comptime !supported) return error.SkipZigTest;
    const Change = struct {
        observed: bool = false,

        fn stat(context: ?*anyopaque, io: Io, dir: Dir, leaf: [:0]const u8) kernel.HostError!?node.FileInfo {
            const change: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            if (!change.observed and std.mem.eql(u8, leaf, "item")) {
                change.observed = true;
                dir.rename(leaf, dir, "parked", io) catch return error.HostUnavailable;
            }
            const native = node.MetadataProbe.native;
            return native.stat(native.context, io, dir, leaf);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(host_io, "nested/inner");
    try tmp.dir.writeFile(host_io, .{ .sub_path = "nested/inner/item", .data = "fixture" });
    var path: [Dir.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPath(host_io, &path);
    var root = try node.LocalFileSystem.init(allocator, host_io, path[0..size], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:read", "**")});
    defer ceiling.deinit();
    var change: Change = .{};
    var fs: node.GuardedFileSystem = .{ .root = &root, .ceiling = &ceiling, .grants = .{ .context = null, .check = permitRead } };
    fs.probe.stat = Change.stat;
    fs.probe.context = &change;
    try std.testing.expectError(error.Busy, fs.readDirectory(allocator, host_io, "nested", .{ .recursive = true }));
    try std.testing.expect(change.observed);
}
