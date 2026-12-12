const std = @import("std");
const builtin = @import("builtin");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const grant_store = @import("../grant_store.zig");
const kernel = @import("../kernel.zig");
const guarded = @import("guarded.zig");
const metadata = @import("metadata.zig");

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
    isolated: bool = true,
    grants: usize = 0,
    refuse: ?usize = null,
    source: ?[]const u8 = null,
    target: ?[]const u8 = null,
    expected_syncs: ?[2]u64 = null,
    syncs: usize = 0,
    refuse_sync: ?usize = null,
    publications: usize = 0,
    compete: bool = false,
    replace_parent: bool = false,
    replace_after_sync: bool = false,
    cross_device: bool = false,

    fn grant(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const index = fixture.grants;
        fixture.grants += 1;
        if (fixture.refuse == index) return error.PermissionDenied;
        if (fixture.source != null and fixture.target != null) {
            const expected = if (index == 2) fixture.target.? else fixture.source.?;
            if (!std.mem.eql(u8, expected, claim.resource) or
                claim.action != (if (index == 0) capability.Action.@"fs:read" else .@"fs:write")) return error.InvalidResource;
        }
    }

    fn attest(context: ?*anyopaque, _: Allocator, run_io: Io, name: []const u8, root: Dir, expected: metadata.Identity) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!fixture.isolated or !std.mem.eql(u8, name, fixture.root)) return error.PermissionDenied;
        const probe = metadata.Probe.native;
        const info = (try probe.stat(probe.context, run_io, root, ".")) orelse return error.InvalidResource;
        if (info.kind != .directory or !std.meta.eql(info.identity, expected)) return error.PermissionDenied;
        if (fixture.replace_parent) {
            fixture.dir.rename("right", fixture.dir, "parked", run_io) catch return error.HostUnavailable;
            fixture.dir.createDirPath(run_io, "right") catch return error.HostUnavailable;
        }
    }

    fn sync(context: ?*anyopaque, run_io: Io, dir: Dir) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        const index = fixture.syncs;
        fixture.syncs += 1;
        if (fixture.expected_syncs) |expected| {
            const info = dir.stat(run_io) catch return error.HostUnavailable;
            if (index >= expected.len or info.inode != expected[index]) return error.InvalidResource;
        }
        if (fixture.refuse_sync == index) return error.HostUnavailable;
        try @import("publication.zig").DirectorySync.native.run(run_io, dir);
        if (fixture.replace_after_sync and index == 1) {
            fixture.dir.rename("right", fixture.dir, "published", run_io) catch return error.HostUnavailable;
            fixture.dir.createDirPath(run_io, "right") catch return error.HostUnavailable;
        }
    }

    fn move(context: ?*anyopaque, run_io: Io, from: Dir, old: [:0]const u8, to: Dir, new: [:0]const u8, mode: guarded.Rename.Mode) guarded.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        fixture.publications += 1;
        if (mode != .exclusive) return error.InvalidResource;
        if (fixture.compete) to.createDir(run_io, new, .default_dir) catch return error.HostUnavailable;
        const native = guarded.Rename.native;
        return native.move(native.context, run_io, from, old, to, new, mode);
    }

    fn stat(context: ?*anyopaque, run_io: Io, dir: Dir, leaf: [:0]const u8) kernel.HostError!?metadata.Info {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        const native = metadata.Probe.native;
        var value = (try native.stat(native.context, run_io, dir, leaf)) orelse return null;
        if (fixture.cross_device and std.mem.eql(u8, leaf, "tree")) value.identity.device +%= 1;
        return value;
    }

    fn host(fixture: *Fixture, root: *const @import("filesystem.zig").LocalFileSystem, ceiling: *const capability.CapabilitySet) Host {
        return .{
            .root = root,
            .ceiling = ceiling,
            .grants = .{ .context = fixture, .check = grant },
            .probe = .{ .context = fixture, .stat = stat, .spelling = metadata.Probe.native.spelling },
            .directory_sync = .{ .context = fixture, .sync = sync },
            .renamer = .{ .context = fixture, .move = move },
        };
    }

    fn authority(fixture: *Fixture, view: *grant_store.HostView) Host.DirectoryRenameAuthority {
        return .{ .isolation = .{ .context = fixture, .check = attest }, .policy = .fromHost(view) };
    }
};

const LocalFileSystem = @import("filesystem.zig").LocalFileSystem;

test "guarded directory rename proves all grants and syncs both parents of an actual subtree move" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "left/nested/tree/deep");
    try tmp.dir.createDirPath(io, "right/nested");
    try tmp.dir.writeFile(io, .{ .sub_path = "left/nested/tree/deep/value", .data = "fixture" });
    const before = try tmp.dir.statFile(io, "left/nested/tree", .{ .follow_symlinks = false });
    var bytes: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &bytes);
    var root = try LocalFileSystem.init(allocator, io, bytes[0..length], .{});
    defer root.deinit();
    const source = try std.fs.path.join(allocator, &.{ root.rootPath(), "left/nested/tree" });
    defer allocator.free(source);
    const target = try std.fs.path.join(allocator, &.{ root.rootPath(), "right/nested/moved" });
    defer allocator.free(target);
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    var store = try grant_store.Store.init(allocator, io, .standard, root.rootPath(), &ceiling, .{});
    defer store.deinit();
    var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
    var fixture: Fixture = .{ .dir = tmp.dir, .root = root.rootPath(), .source = source, .target = target, .expected_syncs = .{
        (try tmp.dir.statFile(io, "left/nested", .{})).inode,
        (try tmp.dir.statFile(io, "right/nested", .{})).inode,
    } };
    const host = fixture.host(&root, &ceiling);
    const options = fixture.authority(&view);
    for (0..3) |refuse| {
        fixture.refuse = refuse;
        fixture.grants = 0;
        try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, source, target));
        try std.testing.expectEqual(refuse + 1, fixture.grants);
        try std.testing.expectEqual(0, fixture.publications);
        try std.testing.expectEqual(0, fixture.syncs);
    }
    fixture.refuse = null;
    fixture.grants = 0;
    var point_ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{
        try capability.CapabilityPattern.init(.@"fs:read", source),
        try capability.CapabilityPattern.init(.@"fs:write", source),
        try capability.CapabilityPattern.init(.@"fs:write", target),
    });
    defer point_ceiling.deinit();
    const narrow = fixture.host(&root, &point_ceiling);
    try std.testing.expectError(error.PermissionDenied, narrow.renameDirectory(allocator, io, options, source, target));
    try std.testing.expectEqual(3, fixture.grants);
    try std.testing.expectEqual(0, fixture.publications);
    fixture.grants = 0;
    try host.renameDirectory(allocator, io, options, source, target);
    try std.testing.expectEqual(3, fixture.grants);
    try std.testing.expectEqual(1, fixture.publications);
    try std.testing.expectEqual(2, fixture.syncs);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "left/nested/tree", .{}));
    try std.testing.expectEqual(before.inode, (try tmp.dir.statFile(io, "right/nested/moved", .{})).inode);
    var check: [16]u8 = undefined;
    try std.testing.expectEqualStrings("fixture", try tmp.dir.readFile(io, "right/nested/moved/deep/value", &check));
}

test "guarded directory rename refuses descendant policy restrictions and unavailable policy" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "left/tree");
    try tmp.dir.createDirPath(io, "right");
    var bytes: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &bytes);
    var root = try LocalFileSystem.init(allocator, io, bytes[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:*", "**")});
    defer ceiling.deinit();
    const secret = try std.fs.path.join(allocator, &.{ root.rootPath(), "left/tree/private" });
    defer allocator.free(secret);
    const future = try std.fs.path.join(allocator, &.{ root.rootPath(), "right/moved/sensitive/**" });
    defer allocator.free(future);
    var fixture: Fixture = .{ .root = root.rootPath(), .dir = tmp.dir };
    const host = fixture.host(&root, &ceiling);
    const restrictions = [_]capability.permission.Rule{
        .{ .effect = .deny, .pattern = try capability.CapabilityPattern.init(.@"fs:read", secret) },
        .{ .effect = .ask, .pattern = try capability.CapabilityPattern.init(.@"fs:write", future) },
    };
    for (restrictions) |restriction| {
        var store = try grant_store.Store.init(allocator, io, .standard, root.rootPath(), &ceiling, .{
            .configured = &.{restriction},
            .remembered = if (restriction.effect == .deny) &.{.{ .effect = .allow, .pattern = try capability.CapabilityPattern.init(.@"fs:*", "*") }} else &.{},
        });
        defer store.deinit();
        var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
        const options = fixture.authority(&view);
        try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "right/moved"));
        store.close();
        try std.testing.expectError(error.GrantStoreError, host.renameDirectory(allocator, io, options, "left/tree", "right/moved"));
    }
    try std.testing.expectEqual(0, fixture.publications);
    try tmp.dir.access(io, "left/tree", .{});
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "right/moved", .{}));
}

test "guarded directory rename refuses root, alias, prefix, cross-device and competing targets" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "left/tree/deep");
    try tmp.dir.createDirPath(io, "right/taken");
    try tmp.dir.symLink(io, "right", "alias", .{ .is_directory = true });
    const before = try tmp.dir.statFile(io, "left/tree", .{});
    var bytes: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &bytes);
    var root = try LocalFileSystem.init(allocator, io, bytes[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var store = try grant_store.Store.init(allocator, io, .standard, root.rootPath(), &ceiling, .{});
    defer store.deinit();
    var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
    var fixture: Fixture = .{ .dir = tmp.dir, .root = root.rootPath(), .isolated = false };
    const host = fixture.host(&root, &ceiling);
    const options = fixture.authority(&view);
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "right/moved"));
    fixture.isolated = true;
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, ".", "right/moved"));
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "left/tree"));
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "left/tree/deep/moved"));
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "left"));
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "alias/moved"));
    try std.testing.expectError(error.AlreadyExists, host.renameDirectory(allocator, io, options, "left/tree", "right/taken"));
    fixture.cross_device = true;
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "right/moved"));
    fixture.cross_device = false;
    try std.testing.expectEqual(0, fixture.publications);
    fixture.compete = true;
    try std.testing.expectError(error.AlreadyExists, host.renameDirectory(allocator, io, options, "left/tree", "right/moved"));
    try std.testing.expectEqual(1, fixture.publications);
    try std.testing.expectEqual(0, fixture.syncs);
    try std.testing.expectEqual(before.inode, (try tmp.dir.statFile(io, "left/tree", .{})).inode);
    try std.testing.expect((try tmp.dir.statFile(io, "right/moved", .{})).inode != before.inode);
}

test "guarded directory rename detects replaced parents and reports an uncertain sync without undoing a move" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "left/tree");
    try tmp.dir.createDirPath(io, "right");
    const before = try tmp.dir.statFile(io, "left/tree", .{});
    var bytes: [Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &bytes);
    var root = try LocalFileSystem.init(allocator, io, bytes[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var store = try grant_store.Store.init(allocator, io, .standard, root.rootPath(), &ceiling, .{});
    defer store.deinit();
    var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
    var fixture: Fixture = .{ .dir = tmp.dir, .root = root.rootPath(), .replace_parent = true };
    const host = fixture.host(&root, &ceiling);
    const options = fixture.authority(&view);
    try std.testing.expectError(error.PermissionDenied, host.renameDirectory(allocator, io, options, "left/tree", "right/moved"));
    try std.testing.expectEqual(0, fixture.publications);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "right/moved", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parked/moved", .{}));
    fixture.replace_parent = false;
    fixture.refuse_sync = 0;
    try std.testing.expectError(error.PublicationUncertain, host.renameDirectory(allocator, io, options, "left/tree", "right/moved"));
    try std.testing.expectEqual(1, fixture.publications);
    try std.testing.expectEqual(2, fixture.syncs);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "left/tree", .{}));
    try std.testing.expectEqual(before.inode, (try tmp.dir.statFile(io, "right/moved", .{})).inode);

    try tmp.dir.createDirPath(io, "left/other");
    const other = try tmp.dir.statFile(io, "left/other", .{});
    fixture.refuse_sync = null;
    fixture.replace_after_sync = true;
    fixture.syncs = 0;
    try std.testing.expectError(error.PublicationUncertain, host.renameDirectory(allocator, io, options, "left/other", "right/other"));
    try std.testing.expectEqual(2, fixture.publications);
    try std.testing.expectEqual(2, fixture.syncs);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "right/other", .{}));
    try std.testing.expectEqual(other.inode, (try tmp.dir.statFile(io, "published/other", .{})).inode);
}
