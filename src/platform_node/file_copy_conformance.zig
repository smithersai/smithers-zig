const std = @import("std");
const builtin = @import("builtin");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const filesystem = @import("filesystem.zig");
const guarded = @import("guarded.zig");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");

const Host = bun.GuardedFileSystem;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const allocator = std.testing.allocator;
const io = std.testing.io;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

const Fixture = struct {
    root: []const u8,
    dir: Dir,
    grants: usize = 0,
    creates: u8 = 0,
    moves: usize = 0,
    syncs: usize = 0,
    deny: ?usize = null,
    isolated: bool = true,
    compete: bool = false,
    rewrite_source: bool = false,
    rebind_parent: bool = false,
    fail_sync: bool = false,
    rewrite_result: bool = false,

    fn grant(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const count = fixture.grants;
        fixture.grants += 1;
        if (fixture.deny == count) return error.PermissionDenied;
        if (claim.action != (if (count % 2 == 0) capability.Action.@"fs:read" else .@"fs:write") or
            filesystem.relative(fixture.root, claim.resource) == null) return error.InvalidResource;
    }

    fn attest(context: ?*anyopaque, _: Allocator, run_io: Io, path: []const u8, dir: Dir, expected: metadata.Identity) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const probe = metadata.Probe.native;
        const info = (try probe.stat(probe.context, run_io, dir, ".")) orelse return error.PermissionDenied;
        if (!fixture.isolated or !std.mem.eql(u8, fixture.root, path) or !std.meta.eql(expected, info.identity))
            return error.PermissionDenied;
    }

    fn entropy(context: ?*anyopaque, run_io: Io, out: *[16]u8) (Io.Cancelable || error{RandomFailed})!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.RandomFailed));
        out.* = @splat(fixture.creates);
        fixture.creates += 1;
        if (fixture.rewrite_source) {
            fixture.dir.writeFile(run_io, .{ .sub_path = "source", .data = "changed" }) catch return error.RandomFailed;
        }
        if (fixture.rebind_parent) {
            fixture.dir.rename("parent", fixture.dir, "parked", run_io) catch return error.RandomFailed;
            fixture.dir.createDirPath(run_io, "parent") catch return error.RandomFailed;
        }
    }

    fn move(context: ?*anyopaque, run_io: Io, from: Dir, old: [:0]const u8, to: Dir, new: [:0]const u8, mode: guarded.Rename.Mode) guarded.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        fixture.moves += 1;
        if (fixture.compete) {
            if (mode != .exclusive) return error.InvalidResource;
            to.writeFile(run_io, .{ .sub_path = new, .data = "winner" }) catch return error.HostUnavailable;
        }
        const native = guarded.Rename.native;
        return native.move(native.context, run_io, from, old, to, new, mode);
    }

    fn sync(context: ?*anyopaque, run_io: Io, dir: Dir) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        fixture.syncs += 1;
        if (fixture.fail_sync) return error.HostUnavailable;
        if (fixture.rewrite_result) dir.writeFile(run_io, .{ .sub_path = "target", .data = "foreign" }) catch return error.HostUnavailable;
        try publication.DirectorySync.native.run(run_io, dir);
    }

    fn service(fixture: *Fixture, root: *const filesystem.LocalFileSystem, ceiling: *const capability.CapabilitySet) Host {
        return .{
            .root = root,
            .ceiling = ceiling,
            .grants = .{ .context = fixture, .check = grant },
            .copy_entropy = .{ .context = fixture, .fill = entropy },
            .renamer = .{ .context = fixture, .move = move },
            .directory_sync = .{ .context = fixture, .sync = sync },
        };
    }

    fn isolation(fixture: *Fixture) Host.CopyFileIsolation {
        return .{ .context = fixture, .check = attest };
    }
};

test "guarded copyFile publishes ordinary source mode, overwrites a verified file, and handles a same-file copy" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir };
    const host = fixture.service(&root, &ceiling);
    const isolation = fixture.isolation();
    try tmp.dir.writeFile(io, .{ .sub_path = "source", .data = "fixture" });
    try tmp.dir.writeFile(io, .{ .sub_path = "existing", .data = "previous", .flags = .{ .permissions = .fromMode(0o600) } });
    const source = try tmp.dir.openFile(io, "source", .{ .mode = .read_write });
    defer source.close(io);
    try source.setPermissions(io, .fromMode(0o4751));
    const old = try tmp.dir.statFile(io, "existing", .{});
    try host.copyFile(allocator, io, isolation, "source", "fresh", .{});
    try host.copyFile(allocator, io, isolation, "source", "existing", .{});
    try host.copyFile(allocator, io, isolation, "source", "source", .{});
    try std.testing.expectError(error.AlreadyExists, host.copyFile(allocator, io, isolation, "source", "existing", .{ .no_clobber = true }));
    try std.testing.expectEqual(2, fixture.moves);
    try std.testing.expectEqual(2, fixture.syncs);
    try std.testing.expect(old.inode != (try tmp.dir.statFile(io, "existing", .{})).inode);
    const probe = metadata.Probe.native;
    for ([_][:0]const u8{ "fresh", "existing" }) |name| {
        var check: [16]u8 = undefined;
        try std.testing.expectEqualStrings("fixture", try tmp.dir.readFile(io, name, &check));
        const info = (try probe.stat(probe.context, io, tmp.dir, name)) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u16, 0o751), info.mode & 0o7777);
    }
}

test "guarded copyFile refuses ungranted, unisolated, oversized and nonregular operands" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{ .max_file_bytes = 7 });
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir };
    const host = fixture.service(&root, &ceiling);
    const isolation = fixture.isolation();
    try tmp.dir.writeFile(io, .{ .sub_path = "source", .data = "oversize" });
    try tmp.dir.symLink(io, "source", "link", .{});
    try tmp.dir.createDirPath(io, "directory");
    for (0..2) |denial| {
        fixture.grants = 0;
        fixture.deny = denial;
        try std.testing.expectError(error.PermissionDenied, host.copyFile(allocator, io, isolation, "source", "new", .{}));
        try std.testing.expectEqual(denial + 1, fixture.grants);
    }
    fixture.grants = 0;
    fixture.deny = null;
    fixture.isolated = false;
    try std.testing.expectError(error.PermissionDenied, host.copyFile(allocator, io, isolation, "source", "new", .{}));
    fixture.isolated = true;
    try std.testing.expectError(error.ResourceLimit, host.copyFile(allocator, io, isolation, "source", "new", .{}));
    try std.testing.expectError(error.PermissionDenied, host.copyFile(allocator, io, isolation, "link", "new", .{}));
    try std.testing.expectError(error.PermissionDenied, host.copyFile(allocator, io, isolation, "source", "link", .{}));
    try std.testing.expectError(error.PermissionDenied, host.copyFile(allocator, io, isolation, "directory", "new", .{}));
    try tmp.dir.hardLink("source", tmp.dir, "hard", io, .{});
    try std.testing.expectError(error.PermissionDenied, host.copyFile(allocator, io, isolation, "hard", "new", .{}));
    try std.testing.expectEqual(0, fixture.creates);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "new", .{}));
}

test "guarded copyFile rejects source changes, parent replacement and competing publication" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir, .rewrite_source = true };
    const host = fixture.service(&root, &ceiling);
    const isolation = fixture.isolation();
    try tmp.dir.writeFile(io, .{ .sub_path = "source", .data = "fixture" });
    try tmp.dir.createDirPath(io, "parent");
    try std.testing.expectError(error.FileChanged, host.copyFile(allocator, io, isolation, "source", "target", .{}));
    fixture.rewrite_source = false;
    fixture.rebind_parent = true;
    try std.testing.expectError(error.PermissionDenied, host.copyFile(allocator, io, isolation, "source", "parent/target", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parked/.smithers-01010101010101010101010101010101.tmp", .{}));
    fixture.rebind_parent = false;
    fixture.compete = true;
    try std.testing.expectError(error.AlreadyExists, host.copyFile(allocator, io, isolation, "source", "parent/target", .{}));
    var check: [16]u8 = undefined;
    try std.testing.expectEqualStrings("winner", try tmp.dir.readFile(io, "parent/target", &check));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parent/.smithers-02020202020202020202020202020202.tmp", .{}));
    try std.testing.expectEqual(1, fixture.moves);
    try std.testing.expectEqual(0, fixture.syncs);
}

test "guarded copyFile reports uncertain publication after a failed sync or a changed postimage" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir, .fail_sync = true };
    const host = fixture.service(&root, &ceiling);
    const isolation = fixture.isolation();
    try tmp.dir.writeFile(io, .{ .sub_path = "source", .data = "fixture" });
    try std.testing.expectError(error.PublicationUncertain, host.copyFile(allocator, io, isolation, "source", "target", .{}));
    var check: [16]u8 = undefined;
    try std.testing.expectEqualStrings("fixture", try tmp.dir.readFile(io, "target", &check));
    fixture.fail_sync = false;
    fixture.rewrite_result = true;
    try std.testing.expectError(error.PublicationUncertain, host.copyFile(allocator, io, isolation, "source", "target", .{}));
    try std.testing.expectEqualStrings("foreign", try tmp.dir.readFile(io, "target", &check));
    try std.testing.expectEqual(2, fixture.moves);
    try std.testing.expectEqual(2, fixture.syncs);
}
