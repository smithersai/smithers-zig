const std = @import("std");
const builtin = @import("builtin");
const platform = @import("../platform_node.zig");
const kernel = @import("../kernel.zig");
const cap = @import("../capability.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

fn workspacePath(dir: std.Io.Dir, name: []const u8) ![]u8 {
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const length = try dir.realPath(io, &buffer);
    return std.mem.concat(allocator, u8, &.{ buffer[0..length], "/", name });
}

fn contents(dir: std.Io.Dir, path: []const u8, expected: []const u8) !void {
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var buffer: [128]u8 = undefined;
    const count = try file.readPositionalAll(io, &buffer, 0);
    try std.testing.expectEqualStrings(expected, buffer[0..count]);
}

test "local filesystem bounds reads and delays creating a file until the authorized write" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "work", .default_dir);
    try tmp.dir.createDir(io, "work-other", .default_dir);
    const root = try workspacePath(tmp.dir, "work");
    defer allocator.free(root);
    var local = try platform.LocalFileSystem.init(allocator, io, root, .{ .max_file_bytes = 12 });
    defer local.deinit();
    const fs = local.service();
    const path = try workspacePath(tmp.dir, "work/text");
    defer allocator.free(path);
    const new = try fs.resolve(fs.context, allocator, io, local.rootPath(), path, .write);
    defer new.release(new.context, io);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "work/text", .{}));
    try std.testing.expectError(error.ResourceLimit, fs.write(fs.context, io, new, "this is longer"));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "work/text", .{}));
    try fs.write(fs.context, io, new, "hello world");
    try contents(tmp.dir, "work/text", "hello world");
    const read = try fs.resolve(fs.context, allocator, io, local.rootPath(), path, .read);
    defer read.release(read.context, io);
    try std.testing.expectEqualStrings(path, read.resource);
    try std.testing.expectError(error.ResourceLimit, fs.read(fs.context, allocator, io, read, 4));
    const bytes = try fs.read(fs.context, allocator, io, read, 100);
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("hello world", bytes);
    try std.testing.expectError(error.PermissionDenied, fs.write(fs.context, io, read, "blocked"));

    const sibling = try workspacePath(tmp.dir, "work-other/file");
    defer allocator.free(sibling);
    try std.testing.expectError(error.PermissionDenied, fs.resolve(fs.context, allocator, io, local.rootPath(), sibling, .write));
    const parent = try workspacePath(tmp.dir, "work/../work-other/file");
    defer allocator.free(parent);
    try std.testing.expectError(error.PermissionDenied, fs.resolve(fs.context, allocator, io, local.rootPath(), parent, .write));
    try std.testing.expectError(error.PermissionDenied, fs.resolve(fs.context, allocator, io, "/", path, .read));
}

test "local filesystem rejects symlinks and hardlink aliases before content access" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "work", .default_dir);
    try tmp.dir.createDir(io, "external", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "external/file", .data = "original" });
    try tmp.dir.symLink(io, "../external", "work/link-dir", .{ .is_directory = true });
    try tmp.dir.symLink(io, "../external/file", "work/link-file", .{});
    try tmp.dir.hardLink("external/file", tmp.dir, "work/hard", io, .{});
    const root = try workspacePath(tmp.dir, "work");
    defer allocator.free(root);
    var local = try platform.LocalFileSystem.init(allocator, io, root, .{});
    defer local.deinit();
    const fs = local.service();
    for ([_][]const u8{ "work/link-dir/file", "work/link-file", "work/hard" }) |name| {
        const path = try workspacePath(tmp.dir, name);
        defer allocator.free(path);
        try std.testing.expectError(error.PermissionDenied, fs.resolve(fs.context, allocator, io, local.rootPath(), path, .read));
        try std.testing.expectError(error.PermissionDenied, fs.resolve(fs.context, allocator, io, local.rootPath(), path, .write));
    }
    try contents(tmp.dir, "external/file", "original");
    const invalid_root = try workspacePath(tmp.dir, "work/link-dir");
    defer allocator.free(invalid_root);
    try std.testing.expectError(error.PermissionDenied, platform.LocalFileSystem.init(allocator, io, invalid_root, .{}));
}

test "an authorized file keeps its descriptor while an uncreated destination uses exclusive creation" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "work", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "work/file", .data = "original" });
    const root = try workspacePath(tmp.dir, "work");
    defer allocator.free(root);
    var local = try platform.LocalFileSystem.init(allocator, io, root, .{});
    defer local.deinit();
    const fs = local.service();
    const path = try workspacePath(tmp.dir, "work/file");
    defer allocator.free(path);
    const reading = try fs.resolve(fs.context, allocator, io, local.rootPath(), path, .read);
    defer reading.release(reading.context, io);
    const writing = try fs.resolve(fs.context, allocator, io, local.rootPath(), path, .write);
    defer writing.release(writing.context, io);
    try tmp.dir.rename("work/file", tmp.dir, "work/pinned", io);
    try tmp.dir.writeFile(io, .{ .sub_path = "work/file", .data = "replacement" });
    const original = try fs.read(fs.context, allocator, io, reading, 1024);
    defer allocator.free(original);
    try std.testing.expectEqualStrings("original", original);
    try fs.write(fs.context, io, writing, "new");
    try contents(tmp.dir, "work/pinned", "new");
    try contents(tmp.dir, "work/file", "replacement");
    try tmp.dir.hardLink("work/pinned", tmp.dir, "alias", io, .{});
    try std.testing.expectError(error.PermissionDenied, fs.read(fs.context, allocator, io, reading, 1024));
    try std.testing.expectError(error.PermissionDenied, fs.write(fs.context, io, writing, "refused"));
    try contents(tmp.dir, "alias", "new");

    const new_path = try workspacePath(tmp.dir, "work/pending");
    defer allocator.free(new_path);
    const creating = try fs.resolve(fs.context, allocator, io, local.rootPath(), new_path, .write);
    defer creating.release(creating.context, io);
    try tmp.dir.writeFile(io, .{ .sub_path = "work/pending", .data = "racing writer" });
    try std.testing.expectError(error.InvalidResource, fs.write(fs.context, io, creating, "different"));
    try contents(tmp.dir, "work/pending", "racing writer");
}

test "directory descriptors stay pinned and new work refuses a moved workspace root" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "work/nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "work/nested/file", .data = "entry" });
    const root = try workspacePath(tmp.dir, "work");
    defer allocator.free(root);
    var local = try platform.LocalFileSystem.init(allocator, io, root, .{});
    defer local.deinit();
    const fs = local.service();
    const path = try workspacePath(tmp.dir, "work/nested");
    defer allocator.free(path);
    const pinned = try fs.resolve(fs.context, allocator, io, local.rootPath(), path, .read);
    defer pinned.release(pinned.context, io);
    try std.testing.expectError(error.InvalidResource, fs.read(fs.context, allocator, io, pinned, 10));
    const directory = try platform.pinnedDirectory(pinned);
    const create_path = try workspacePath(tmp.dir, "work/nested/new");
    defer allocator.free(create_path);
    const creating = try fs.resolve(fs.context, allocator, io, local.rootPath(), create_path, .write);
    defer creating.release(creating.context, io);
    try tmp.dir.rename("work", tmp.dir, "old-work", io);
    try tmp.dir.createDirPath(io, "work/nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "work/nested/file", .data = "other" });
    try std.testing.expectError(error.PermissionDenied, fs.resolve(fs.context, allocator, io, local.rootPath(), path, .read));
    try std.testing.expectError(error.PermissionDenied, fs.write(fs.context, io, creating, "refused"));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "old-work/nested/new", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "work/nested/new", .{}));
    try contents(directory, "file", "entry");
}

test "existing resources use descriptor-derived case for capability checks" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "work/Nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "work/Nested/Mixed", .data = "synthetic" });
    const root = try workspacePath(tmp.dir, "work");
    defer allocator.free(root);
    var local = try platform.LocalFileSystem.init(allocator, io, root, .{});
    defer local.deinit();
    const fs = local.service();
    const authored = try workspacePath(tmp.dir, "work/Nested/Mixed");
    defer allocator.free(authored);
    const path = try workspacePath(tmp.dir, "work/nested/mixed");
    defer allocator.free(path);
    const matches = if (tmp.dir.statFile(io, "work/nested/mixed", .{})) |_| true else |err| switch (err) {
        error.FileNotFound => false,
        else => return err,
    };
    const target = try fs.resolve(fs.context, allocator, io, local.rootPath(), if (matches) path else authored, .read);
    defer target.release(target.context, io);
    try std.testing.expectEqualStrings(authored, target.resource);
}

extern "c" fn mkfifo(path: [*:0]const u8, mode: std.posix.mode_t) c_int;

test "local filesystem refuses a named pipe without blocking the resolver" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try workspacePath(tmp.dir, "pipe");
    defer allocator.free(path);
    if (comptime builtin.os.tag == .linux) {
        const rc = std.os.linux.mknodat(tmp.dir.handle, "pipe", std.os.linux.S.IFIFO | 0o600, 0);
        try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
    } else {
        const terminated = try allocator.dupeSentinel(u8, path, 0);
        defer allocator.free(terminated);
        try std.testing.expectEqual(@as(c_int, 0), mkfifo(terminated, 0o600));
    }
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &buffer);
    var local = try platform.LocalFileSystem.init(allocator, io, buffer[0..length], .{});
    defer local.deinit();
    const fs = local.service();
    try std.testing.expectError(error.PermissionDenied, fs.resolve(fs.context, allocator, io, local.rootPath(), path, .read));
}

test "kernel checks the resolved capability before creating a pinned destination" {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return error.SkipZigTest;
    const Services = struct {
        allowed: bool = false,
        expected: []const u8,
        checked: usize = 0,

        fn grant(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, request: cap.Capability, _: std.json.Value) kernel.HostError!void {
            const services: *@This() = @ptrCast(@alignCast(context orelse return error.HostUnavailable));
            if (!std.mem.eql(u8, services.expected, request.resource)) return error.InvalidResource;
            services.checked += 1;
            if (!services.allowed) return error.PermissionDenied;
        }

        fn process(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: kernel.Target, _: kernel.Command) kernel.HostError!std.process.RunResult {
            return error.HostUnavailable;
        }

        fn endpoint(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8) kernel.HostError!kernel.PinnedEndpoint {
            return error.HostUnavailable;
        }

        fn send(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: kernel.PinnedEndpoint, _: kernel.HttpRequest) kernel.HostError!kernel.HttpResponse {
            return error.HostUnavailable;
        }

        fn jj(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: ?kernel.Target, _: kernel.JjRequest) kernel.HostError![]u8 {
            return error.HostUnavailable;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &buffer);
    var local = try platform.LocalFileSystem.init(allocator, io, buffer[0..length], .{});
    defer local.deinit();
    const path = try workspacePath(tmp.dir, "file");
    defer allocator.free(path);
    var services: Services = .{ .expected = path };
    var ceiling: cap.CapabilitySet = try .fromPatterns(allocator, &.{
        try cap.CapabilityPattern.init(.@"fs:read", path),
        try cap.CapabilityPattern.init(.@"fs:write", path),
    });
    defer ceiling.deinit();
    const host: kernel.Host = .{
        .root = local.rootPath(),
        .allocator = allocator,
        .io = io,
        .ceiling = &ceiling,
        .grants = .{ .context = &services, .check = Services.grant },
        .fs = local.service(),
        .process = .{ .context = null, .contained = false, .run = Services.process },
        .http = .{ .context = null, .resolve = Services.endpoint, .send = Services.send },
        .jj = .{ .context = null, .execute = Services.jj },
    };
    try std.testing.expectError(error.PermissionDenied, host.writeFile("file", "blocked"));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "file", .{}));
    services.allowed = true;
    try host.writeFile("file", "accepted");
    const bytes = try host.readFile("./file", 8);
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("accepted", bytes);
    try std.testing.expectEqual(@as(usize, 3), services.checked);
}
