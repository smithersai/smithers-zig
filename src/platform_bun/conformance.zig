const builtin = @import("builtin");
const std = @import("std");
const bun = @import("../platform_bun.zig");
const node = @import("../platform_node.zig");
const cap = @import("../capability.zig");
const kernel = @import("../kernel.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

test "replacement requires both grants, preserves mode, and safely replays publication" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    const Host = struct {
        expected: []const u8,
        allowed: bool = false,
        reads: usize = 0,
        writes: usize = 0,
        stages: usize = 0,
        lose_sync: bool = true,
        syncs: usize = 0,

        fn grant(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: cap.Capability, _: std.json.Value) kernel.HostError!void {
            const host: *@This() = @ptrCast(@alignCast(ctx orelse return error.HostUnavailable));
            if (!std.mem.eql(u8, host.expected, request.resource)) return error.InvalidResource;
            switch (request.action) {
                .@"fs:read" => host.reads += 1,
                .@"fs:write" => {
                    host.writes += 1;
                    if (!host.allowed) return error.PermissionDenied;
                },
                else => return error.InvalidResource,
            }
        }

        fn fill(ctx: ?*anyopaque, _: std.Io, bytes: *[16]u8) (std.Io.Cancelable || error{RandomFailed})!void {
            const host: *@This() = @ptrCast(@alignCast(ctx orelse return error.RandomFailed));
            host.stages += 1;
            @memset(bytes, 0x42);
        }

        fn sync(ctx: ?*anyopaque, input: std.Io, parent: std.Io.Dir) kernel.HostError!void {
            const host: *@This() = @ptrCast(@alignCast(ctx orelse return error.HostUnavailable));
            host.syncs += 1;
            if (host.lose_sync) return error.HostUnavailable;
            try node.DirectorySync.native.run(input, parent);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const file = try tmp.dir.createFile(io, "file", .{ .permissions = .fromMode(0o640) });
        defer file.close(io);
        try std.testing.expectEqual(@as(usize, 6), try file.writePositional(io, &.{"before"}, 0));
        try file.setPermissions(io, .fromMode(0o640));
    }
    const original = try tmp.dir.statFile(io, "file", .{});
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buf);
    var native = try node.LocalFileSystem.init(allocator, io, buf[0..len], .{});
    defer native.deinit();
    const path = try std.fs.path.join(allocator, &.{ native.rootPath(), "file" });
    defer allocator.free(path);
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{
        try cap.CapabilityPattern.init(.@"fs:read", path),
        try cap.CapabilityPattern.init(.@"fs:write", path),
    });
    defer ceiling.deinit();
    var host: Host = .{ .expected = path };
    const service: bun.Replacement = .{
        .root = &native,
        .ceiling = &ceiling,
        .grants = .{ .context = &host, .check = Host.grant },
        .entropy = .{ .context = &host, .fill = Host.fill },
        .directory_sync = .{ .context = &host, .sync = Host.sync },
    };
    try std.testing.expectError(error.PermissionDenied, service.replaceFileString(allocator, io, "file", "before", "after"));
    host.allowed = true;
    try std.testing.expectError(error.FileChanged, service.replaceFileString(allocator, io, "file", "wrong", "after"));
    try std.testing.expectEqual(@as(usize, 0), host.stages);
    try std.testing.expectEqual(original.inode, (try tmp.dir.statFile(io, "file", .{})).inode);
    try std.testing.expectError(error.PublicationUncertain, service.replaceFileString(allocator, io, "file", "before", "after"));
    const published = try tmp.dir.statFile(io, "file", .{});
    try std.testing.expect(original.inode != published.inode);
    try std.testing.expectEqual(original.permissions.toMode(), published.permissions.toMode());
    host.lose_sync = false;
    try service.replaceFileString(allocator, io, "file", "before", "after");
    try std.testing.expectEqual(published.inode, (try tmp.dir.statFile(io, "file", .{})).inode);
    try std.testing.expectEqual(@as(usize, 1), host.stages);
    try std.testing.expectEqual(@as(usize, 2), host.syncs);
    try std.testing.expectEqual(@as(usize, 4), host.reads);
    try std.testing.expectEqual(@as(usize, 4), host.writes);
    const file = try tmp.dir.openFile(io, "file", .{});
    defer file.close(io);
    var bytes: [8]u8 = undefined;
    const count = try file.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("after", bytes[0..count]);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, ".smithers-42424242424242424242424242424242.tmp", .{}));
}

test "replacement reports a stale preimage and cleans its unpublished staging file" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    const Host = struct {
        dir: std.Io.Dir,
        observed: ?bun.Observer.Stage = null,

        fn grant(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: cap.Capability, _: std.json.Value) kernel.HostError!void {}

        fn fill(ctx: ?*anyopaque, input: std.Io, bytes: *[16]u8) (std.Io.Cancelable || error{RandomFailed})!void {
            const host: *@This() = @ptrCast(@alignCast(ctx orelse return error.RandomFailed));
            host.dir.writeFile(input, .{ .sub_path = "file", .data = "moved!" }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return error.RandomFailed,
            };
            @memset(bytes, 0x43);
        }

        fn failed(ctx: ?*anyopaque, stage: bun.Observer.Stage, _: bun.ReplacementError) void {
            const host: *@This() = @ptrCast(@alignCast(ctx orelse return));
            host.observed = stage;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "file", .data = "before" });
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buf);
    var native = try node.LocalFileSystem.init(allocator, io, buf[0..len], .{});
    defer native.deinit();
    const path = try std.fs.path.join(allocator, &.{ native.rootPath(), "file" });
    defer allocator.free(path);
    var ceiling = try cap.CapabilitySet.fromPatterns(allocator, &.{
        try cap.CapabilityPattern.init(.@"fs:read", path),
        try cap.CapabilityPattern.init(.@"fs:write", path),
    });
    defer ceiling.deinit();
    var host: Host = .{ .dir = tmp.dir };
    const service: bun.Replacement = .{
        .root = &native,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = Host.grant },
        .entropy = .{ .context = &host, .fill = Host.fill },
        .observer = .{ .context = &host, .failed = Host.failed },
    };
    try std.testing.expectError(error.FileChanged, service.replaceFileString(allocator, io, "file", "before", "after"));
    try std.testing.expectEqual(@as(?bun.Observer.Stage, .validate), host.observed);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, ".smithers-43434343434343434343434343434343.tmp", .{}));
    const file = try tmp.dir.openFile(io, "file", .{});
    defer file.close(io);
    var bytes: [8]u8 = undefined;
    const count = try file.readPositionalAll(io, &bytes, 0);
    try std.testing.expectEqualStrings("moved!", bytes[0..count]);
}
