const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const allocator = std.testing.allocator;
const io = std.testing.io;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

const Authority = struct {
    parent: []const u8,
    directory: ?Dir = null,
    isolated: bool = true,
    parent_write: bool = true,
    child_read: bool = false,
    child_write: bool = false,
    rename_on_grant: bool = false,
    entropy_calls: u8 = 0,
    zero_entropy: bool = false,

    fn grant(context: ?*anyopaque, _: Allocator, run_io: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const self: *Authority = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (std.mem.eql(u8, self.parent, claim.resource)) {
            if (!self.parent_write or claim.action != .@"fs:write") return error.PermissionDenied;
            if (self.rename_on_grant) {
                const dir = self.directory orelse return error.HostUnavailable;
                dir.rename("scratch", dir, "parked", run_io) catch return error.HostUnavailable;
                dir.createDir(run_io, "scratch", .default_dir) catch return error.HostUnavailable;
            }
            return;
        }
        try filesystem.validateChild(self.parent, claim.resource);
        switch (claim.action) {
            .@"fs:read" => if (!self.child_read) return error.PermissionDenied,
            .@"fs:write" => if (!self.child_write) return error.PermissionDenied,
            else => return error.PermissionDenied,
        }
    }

    fn attest(context: ?*anyopaque, _: Allocator, run_io: Io, path: []const u8, dir: Dir, expected: node.FileIdentity) kernel.HostError!void {
        const self: *Authority = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!self.isolated or !std.mem.eql(u8, self.parent, path)) return error.PermissionDenied;
        const probe = node.MetadataProbe.native;
        const observed = (try probe.stat(probe.context, run_io, dir, ".")) orelse return error.PermissionDenied;
        if (!std.meta.eql(observed.identity, expected)) return error.PermissionDenied;
    }

    fn entropy(context: ?*anyopaque, _: Io, output: *[16]u8) error{RandomFailed}!void {
        const self: *Authority = @ptrCast(@alignCast(context orelse return error.RandomFailed));
        output.* = @splat(if (self.zero_entropy) 0 else self.entropy_calls);
        self.entropy_calls += 1;
    }

    fn service(self: *Authority, root: *const node.LocalFileSystem, ceiling: *const capability.CapabilitySet) bun.scoped_temp.Service {
        return .{
            .host = .{ .root = root, .ceiling = ceiling, .grants = .{ .context = self, .check = grant } },
            .attestation = .{ .context = self, .check = attest },
            .entropy = .{ .context = self, .fill = entropy },
        };
    }
};

test "scoped temp exclusively creates owner-private files and rechecks per-use grants" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "nested/scratch");
    const parent_dir = try tmp.dir.openDir(io, "nested/scratch", .{});
    defer parent_dir.close(io);
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    const parent = try filesystem.realDirectory(allocator, io, parent_dir);
    defer allocator.free(parent);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{ .max_file_bytes = 8 });
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = parent };
    const service = auth.service(&root, &ceiling);
    const options: node.scoped_temp.Options = .{ .prefix = "fixture-", .suffix = ".text" };
    const collision = "fixture-00000000000000000000000000000000.text";
    try parent_dir.writeFile(io, .{ .sub_path = collision, .data = "keep" });
    try tmp.dir.symLink(io, "nested/scratch", "alias", .{ .is_directory = true });

    auth.parent_write = false;
    try std.testing.expectError(error.PermissionDenied, service.makeTempFile(allocator, io, "nested/scratch", options));
    auth.parent_write = true;
    auth.isolated = false;
    try std.testing.expectError(error.PermissionDenied, service.makeTempFile(allocator, io, "nested/scratch", options));
    auth.isolated = true;
    try std.testing.expectError(error.InvalidResource, service.makeTempFile(allocator, io, "", options));
    try std.testing.expectError(error.InvalidResource, service.makeTempFile(allocator, io, "nested/scratch", .{ .suffix = "/redirected" }));
    try std.testing.expectError(error.PermissionDenied, service.makeTempFile(allocator, io, "../outside", options));
    try std.testing.expectError(error.PermissionDenied, service.makeTempFile(allocator, io, "alias", options));
    try std.testing.expectEqual(0, auth.entropy_calls);

    var scope = try service.makeTempFile(allocator, io, "nested/scratch", options);
    defer scope.close(io) catch |err| @panic(@errorName(err));
    const leaf = "fixture-01010101010101010101010101010101.text";
    try std.testing.expectEqualStrings(leaf, std.fs.path.basename(try scope.resource()));
    try std.testing.expectEqual(2, auth.entropy_calls);
    const probe = node.MetadataProbe.native;
    const info = (try probe.stat(probe.context, io, parent_dir, leaf)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 0o600), info.mode & 0o777);
    try std.testing.expectEqual(0, info.size);
    try std.testing.expectError(error.PermissionDenied, scope.writeAt(allocator, io, 0, "file"));
    try std.testing.expectError(error.PermissionDenied, scope.readAll(allocator, io, 8));

    auth.child_write = true;
    auth.child_read = true;
    try std.testing.expectError(error.ResourceLimit, scope.writeAt(allocator, io, 7, "long"));
    try scope.writeAt(allocator, io, 0, "file");
    try scope.writeAt(allocator, io, 2, "XY");
    try std.testing.expectError(error.ResourceLimit, scope.readAll(allocator, io, 3));
    const bytes = try scope.readAll(allocator, io, 8);
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("fiXY", bytes);

    auth.parent_write = false;
    auth.child_read = false;
    auth.child_write = false;
    try scope.close(io);
    try scope.close(io);
    try std.testing.expectError(error.ScopeClosed, scope.resource());
    try std.testing.expectError(error.FileNotFound, parent_dir.access(io, leaf, .{}));
    var check: [16]u8 = undefined;
    try std.testing.expectEqualStrings("keep", try parent_dir.readFile(io, collision, &check));
    auth.parent_write = true;
    auth.zero_entropy = true;
    try std.testing.expectError(error.ResourceLimit, service.makeTempFile(allocator, io, "nested/scratch", options));
    try std.testing.expectEqual(18, auth.entropy_calls);
    try std.testing.expectEqualStrings("keep", try parent_dir.readFile(io, collision, &check));
}

test "scoped temp rejects parent rebinding during authorization before creating an entry" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "scratch");
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    const parent = try std.fs.path.join(allocator, &.{ path, "scratch" });
    defer allocator.free(parent);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = parent, .directory = tmp.dir, .rename_on_grant = true };
    try std.testing.expectError(error.PermissionDenied, auth.service(&root, &ceiling).makeTempFile(allocator, io, "scratch", .{}));
    try std.testing.expectEqual(0, auth.entropy_calls);
    const original = try tmp.dir.openDir(io, "parked", .{ .iterate = true, .follow_symlinks = false });
    defer original.close(io);
    const replacement = try tmp.dir.openDir(io, "scratch", .{ .iterate = true, .follow_symlinks = false });
    defer replacement.close(io);
    var before = original.iterateAssumeFirstIteration();
    var after = replacement.iterateAssumeFirstIteration();
    try std.testing.expectEqual(null, try before.next(io));
    try std.testing.expectEqual(null, try after.next(io));
}

test "scoped temp leaves moved or multiply linked entries untouched and closes a verified absent file" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = path, .child_read = true, .child_write = true };
    const service = auth.service(&root, &ceiling);
    const first = ".smithers-00000000000000000000000000000000.tmp";
    var moved = try service.makeTempFile(allocator, io, ".", .{});
    defer moved.close(io) catch |err| @panic(@errorName(err));
    try moved.writeAt(allocator, io, 0, "original");
    try tmp.dir.rename(first, tmp.dir, "moved", io);
    try tmp.dir.writeFile(io, .{ .sub_path = first, .data = "replacement" });
    try std.testing.expectError(error.PermissionDenied, moved.readAll(allocator, io, 64));
    try std.testing.expectError(error.PermissionDenied, moved.writeAt(allocator, io, 0, "changed"));
    try std.testing.expectError(error.CleanupUnverified, moved.close(io));
    try moved.close(io);
    var check: [64]u8 = undefined;
    try std.testing.expectEqualStrings("replacement", try tmp.dir.readFile(io, first, &check));
    try std.testing.expectEqualStrings("original", try tmp.dir.readFile(io, "moved", &check));

    const second = ".smithers-01010101010101010101010101010101.tmp";
    var linked = try service.makeTempFile(allocator, io, ".", .{});
    defer linked.close(io) catch |err| @panic(@errorName(err));
    try tmp.dir.hardLink(second, tmp.dir, "second-link", io, .{});
    try std.testing.expectError(error.CleanupUnverified, linked.close(io));
    try tmp.dir.access(io, second, .{});
    try tmp.dir.access(io, "second-link", .{});

    const third = ".smithers-02020202020202020202020202020202.tmp";
    var absent = try service.makeTempFile(allocator, io, ".", .{});
    defer absent.close(io) catch |err| @panic(@errorName(err));
    try tmp.dir.deleteFile(io, third);
    try absent.close(io);
}

test "scoped temp finalizer removes the file after failure or cancellation" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = path };
    const service = auth.service(&root, &ceiling);
    const Body = struct {
        ready: Io.Event = .unset,
        wait: Io.Event = .unset,

        fn run(context: ?*anyopaque, _: Allocator, run_io: Io, _: *const node.scoped_temp.ScopedFile) anyerror!void {
            const body: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            body.ready.set(run_io);
            try body.wait.wait(run_io);
        }

        fn fail(_: ?*anyopaque, _: Allocator, _: Io, _: *const node.scoped_temp.ScopedFile) anyerror!void {
            return error.FixtureFailed;
        }
    };
    var body: Body = .{};
    var task = try io.concurrent(node.scoped_temp.Service.withTempFile, .{
        service, allocator, io, ".", @as(node.scoped_temp.Options, .{}), @as(node.scoped_temp.Service.Body, .{ .context = &body, .run = Body.run }),
    });
    defer task.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("scoped temp fixture cleanup: {t}", .{err});
    };
    const leaf = ".smithers-00000000000000000000000000000000.tmp";
    try body.ready.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    try tmp.dir.access(io, leaf, .{});
    try std.testing.expectError(error.Canceled, task.cancel(io));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, leaf, .{}));
    try std.testing.expectError(error.FixtureFailed, service.withTempFile(allocator, io, ".", .{}, .{ .context = null, .run = Body.fail }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, ".smithers-01010101010101010101010101010101.tmp", .{}));
}

test "scoped temp directory retries collisions and cleans an empty owner-private entry after grant revocation" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "scratch");
    const parent_dir = try tmp.dir.openDir(io, "scratch", .{ .follow_symlinks = false });
    defer parent_dir.close(io);
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    const parent = try filesystem.realDirectory(allocator, io, parent_dir);
    defer allocator.free(parent);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = parent };
    const service = auth.service(&root, &ceiling);
    const options: node.scoped_temp.DirectoryOptions = .{ .prefix = "fixture-" };
    const collision = "fixture-00000000000000000000000000000000";
    try parent_dir.createDir(io, collision, .default_dir);
    try parent_dir.writeFile(io, .{ .sub_path = collision ++ "/keep", .data = "untouched" });

    auth.parent_write = false;
    try std.testing.expectError(error.PermissionDenied, service.makeTempDirectory(allocator, io, "scratch", options));
    auth.parent_write = true;
    auth.isolated = false;
    try std.testing.expectError(error.PermissionDenied, service.makeTempDirectory(allocator, io, "scratch", options));
    auth.isolated = true;
    try std.testing.expectError(error.InvalidResource, service.makeTempDirectory(allocator, io, "scratch", .{ .prefix = "../escape" }));
    try std.testing.expectEqual(0, auth.entropy_calls);

    var scope = try service.makeTempDirectory(allocator, io, "scratch", options);
    defer scope.close(io) catch |err| @panic(@errorName(err));
    const leaf = "fixture-01010101010101010101010101010101";
    try std.testing.expectEqualStrings(leaf, std.fs.path.basename(try scope.resource()));
    try std.testing.expectEqual(2, auth.entropy_calls);
    try std.testing.expectError(error.PermissionDenied, scope.stat(allocator, io));
    auth.child_read = true;
    const info = try scope.stat(allocator, io);
    try std.testing.expectEqual(.directory, info.kind);
    try std.testing.expectEqual(@as(u16, 0o700), info.mode & 0o777);

    auth.parent_write = false;
    auth.child_read = false;
    try scope.close(io);
    try scope.close(io);
    try std.testing.expectError(error.ScopeClosed, scope.resource());
    try std.testing.expectError(error.FileNotFound, parent_dir.access(io, leaf, .{}));
    var check: [32]u8 = undefined;
    try std.testing.expectEqualStrings("untouched", try parent_dir.readFile(io, collision ++ "/keep", &check));
    auth.parent_write = true;
    auth.zero_entropy = true;
    try std.testing.expectError(error.ResourceLimit, service.makeTempDirectory(allocator, io, "scratch", options));
    try std.testing.expectEqual(18, auth.entropy_calls);
    try std.testing.expectEqualStrings("untouched", try parent_dir.readFile(io, collision ++ "/keep", &check));
}

test "scoped temp directory reports nonempty cleanup without visiting children or following links" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = path };
    const service = auth.service(&root, &ceiling);
    const first = ".smithers-00000000000000000000000000000000";
    var scope = try service.makeTempDirectory(allocator, io, ".", .{});
    defer scope.close(io) catch |err| @panic(@errorName(err));
    try tmp.dir.createDir(io, first ++ "/nested", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = first ++ "/nested/keep", .data = "kept" });
    try tmp.dir.writeFile(io, .{ .sub_path = "out", .data = "outside" });
    try tmp.dir.symLink(io, "../out", first ++ "/link", .{});
    try std.testing.expectError(error.DirectoryNotEmpty, scope.close(io));
    try scope.close(io);
    var check: [32]u8 = undefined;
    try std.testing.expectEqualStrings("kept", try tmp.dir.readFile(io, first ++ "/nested/keep", &check));
    try std.testing.expectEqualStrings("outside", try tmp.dir.readFile(io, first ++ "/link", &check));
    try std.testing.expectEqualStrings("outside", try tmp.dir.readFile(io, "out", &check));
}

test "scoped temp directory refuses rebinding and distinguishes proven prior removal" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = path, .child_read = true };
    const service = auth.service(&root, &ceiling);
    const first = ".smithers-00000000000000000000000000000000";
    var moved = try service.makeTempDirectory(allocator, io, ".", .{});
    defer moved.close(io) catch |err| @panic(@errorName(err));
    try tmp.dir.rename(first, tmp.dir, "moved", io);
    try tmp.dir.createDir(io, first, .default_dir);
    try std.testing.expectError(error.PermissionDenied, moved.stat(allocator, io));
    try std.testing.expectError(error.CleanupUnverified, moved.close(io));
    try tmp.dir.access(io, first, .{});
    try tmp.dir.access(io, "moved", .{});

    const second = ".smithers-01010101010101010101010101010101";
    var absent = try service.makeTempDirectory(allocator, io, ".", .{});
    defer absent.close(io) catch |err| @panic(@errorName(err));
    try tmp.dir.deleteDir(io, second);
    if (comptime builtin.os.tag == .linux) {
        try absent.close(io);
    } else {
        try std.testing.expectError(error.CleanupUnverified, absent.close(io));
    }
}

test "scoped temp directory finalizes empty entries when the body fails or is canceled" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var auth: Authority = .{ .parent = path };
    const service = auth.service(&root, &ceiling);
    const Body = struct {
        ready: Io.Event = .unset,
        wait: Io.Event = .unset,

        fn run(context: ?*anyopaque, _: Allocator, run_io: Io, _: *const node.scoped_temp.ScopedDirectory) anyerror!void {
            const body: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidResource));
            body.ready.set(run_io);
            try body.wait.wait(run_io);
        }

        fn fail(_: ?*anyopaque, _: Allocator, _: Io, _: *const node.scoped_temp.ScopedDirectory) anyerror!void {
            return error.FixtureFailed;
        }
    };
    var body: Body = .{};
    var task = try io.concurrent(node.scoped_temp.Service.withTempDirectory, .{
        service,
        allocator,
        io,
        ".",
        @as(node.scoped_temp.DirectoryOptions, .{}),
        @as(node.scoped_temp.Service.DirectoryBody, .{ .context = &body, .run = Body.run }),
    });
    defer task.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("scoped temp directory fixture cleanup: {t}", .{err});
    };
    const leaf = ".smithers-00000000000000000000000000000000";
    try body.ready.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    try tmp.dir.access(io, leaf, .{});
    try std.testing.expectError(error.Canceled, task.cancel(io));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, leaf, .{}));
    try std.testing.expectError(error.FixtureFailed, service.withTempDirectory(allocator, io, ".", .{}, .{ .context = null, .run = Body.fail }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, ".smithers-01010101010101010101010101010101", .{}));
}
