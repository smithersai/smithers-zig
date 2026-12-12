const std = @import("std");
const builtin = @import("builtin");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const filesystem = @import("filesystem.zig");
const grant_store = @import("../grant_store.zig");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");
const publication = @import("publication.zig");
const removal = @import("removal.zig");

const Host = bun.GuardedFileSystem;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const allocator = std.testing.allocator;
const io = std.testing.io;
const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

const Fixture = struct {
    dir: Dir,
    root: []const u8,
    grants: usize = 0,
    calls: usize = 0,
    syncs: usize = 0,
    deny: ?[]const u8 = null,
    fail: ?[]const u8 = null,
    grant_order: ?[]const []const u8 = null,
    add_at: ?usize = null,
    isolated: bool = true,
    sync_failure: bool = false,
    uncertain_unlink: bool = false,
    cross_device: bool = false,

    fn grant(context: ?*anyopaque, _: Allocator, run_io: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const relative = filesystem.relative(fixture.root, claim.resource) orelse return error.PermissionDenied;
        const index = fixture.grants;
        fixture.grants += 1;
        if (claim.action != .@"fs:write") return error.PermissionDenied;
        if (fixture.grant_order) |expected| {
            if (index >= expected.len or !std.mem.eql(u8, expected[index], relative)) return error.InvalidResource;
        }
        if (fixture.deny) |path| {
            if (std.mem.eql(u8, path, relative)) return error.PermissionDenied;
        }
        if (fixture.add_at == index) {
            fixture.dir.writeFile(run_io, .{ .sub_path = "tree/late", .data = "winner" }) catch return error.HostUnavailable;
        }
    }

    fn attest(context: ?*anyopaque, _: Allocator, run_io: Io, path: []const u8, dir: Dir, expected: metadata.Identity) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const probe = metadata.Probe.native;
        const info = (try probe.stat(probe.context, run_io, dir, ".")) orelse return error.PermissionDenied;
        if (!fixture.isolated or !std.mem.eql(u8, path, fixture.root) or !std.meta.eql(expected, info.identity))
            return error.PermissionDenied;
    }

    fn unlink(context: ?*anyopaque, run_io: Io, dir: Dir, name: [:0]const u8, kind: removal.Remover.Kind) removal.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        fixture.calls += 1;
        if (fixture.fail) |leaf| {
            if (std.mem.eql(u8, name, leaf)) return error.PermissionDenied;
        }
        const native = removal.Remover.native;
        try native.remove(native.context, run_io, dir, name, kind);
        if (fixture.uncertain_unlink) return error.PublicationUncertain;
    }

    fn sync(context: ?*anyopaque, run_io: Io, dir: Dir) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        fixture.syncs += 1;
        if (fixture.sync_failure) return error.HostUnavailable;
        try publication.DirectorySync.native.run(run_io, dir);
    }

    fn stat(context: ?*anyopaque, run_io: Io, dir: Dir, leaf: [:0]const u8) kernel.HostError!?metadata.Info {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        const native = metadata.Probe.native;
        var value = (try native.stat(native.context, run_io, dir, leaf)) orelse return null;
        if (fixture.cross_device and std.mem.eql(u8, leaf, "cross")) value.identity.device +%= 1;
        return value;
    }

    fn host(fixture: *Fixture, root: *const filesystem.LocalFileSystem, ceiling: *const capability.CapabilitySet) Host {
        return .{
            .root = root,
            .ceiling = ceiling,
            .grants = .{ .context = fixture, .check = grant },
            .probe = .{ .context = fixture, .stat = stat, .spelling = metadata.Probe.native.spelling },
            .remover = .{ .context = fixture, .remove = unlink },
            .directory_sync = .{ .context = fixture, .sync = sync },
        };
    }

    fn authority(fixture: *Fixture, view: *grant_store.HostView) Host.DirectoryRenameAuthority {
        return .{ .isolation = .{ .context = fixture, .check = attest }, .policy = .fromHost(view) };
    }
};

test "guarded recursive remove authorizes every entry before unlinking and syncing in postorder" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "tree/sub");
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/sub/b", .data = "nested" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/a", .data = "first" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var store = try grant_store.Store.init(allocator, io, .standard, path, &ceiling, .{});
    defer store.deinit();
    var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir, .grant_order = &.{ "tree", "tree/a", "tree/sub/b", "tree/sub" }, .deny = "tree/sub" };
    const host = fixture.host(&root, &ceiling);
    const authority = fixture.authority(&view);
    try std.testing.expectError(error.PermissionDenied, host.removeRecursive(allocator, io, authority, "tree", .{}));
    try std.testing.expectEqual(4, fixture.grants);
    try std.testing.expectEqual(0, fixture.calls);
    try tmp.dir.access(io, "tree/a", .{});
    try tmp.dir.access(io, "tree/sub/b", .{});
    fixture.grants = 0;
    fixture.deny = null;
    var receipt = try host.removeRecursive(allocator, io, authority, "tree", .{});
    defer receipt.deinit();
    try std.testing.expectEqual(null, receipt.stopped);
    try std.testing.expectEqual(4, receipt.removed.len);
    for (receipt.removed, [_][]const u8{ "tree/a", "tree/sub/b", "tree/sub", "tree" }) |actual, expected| {
        try std.testing.expectEqualStrings(expected, filesystem.relative(path, actual).?);
    }
    try std.testing.expectEqual(4, fixture.calls);
    try std.testing.expectEqual(4, fixture.syncs);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "tree", .{}));
}

test "guarded recursive remove refuses policy, symlinks, mounts and limits without deleting entries" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "tree/sub");
    try tmp.dir.createDirPath(io, "empty");
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/cross", .data = "owned" });
    try tmp.dir.writeFile(io, .{ .sub_path = "outside", .data = "keep" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    const veto_path = try std.fs.path.join(allocator, &.{ path, "tree/blocked" });
    defer allocator.free(veto_path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var store = try grant_store.Store.init(allocator, io, .standard, path, &ceiling, .{});
    defer store.deinit();
    var vetoed = try grant_store.Store.init(allocator, io, .standard, path, &ceiling, .{
        .configured = &.{.{ .effect = .deny, .pattern = try capability.CapabilityPattern.init(.@"fs:write", veto_path) }},
    });
    defer vetoed.deinit();
    var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
    var veto_view: grant_store.HostView = .{ .view = vetoed.view(), .ambient = &ceiling };
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir };
    const host = fixture.host(&root, &ceiling);
    const authority = fixture.authority(&view);
    try std.testing.expectError(error.PermissionDenied, host.removeRecursive(allocator, io, fixture.authority(&veto_view), "tree", .{}));
    try std.testing.expectError(error.PermissionDenied, host.removeRecursive(allocator, io, authority, ".", .{ .force = true }));
    try std.testing.expectError(error.ResourceLimit, host.removeRecursive(allocator, io, authority, "tree", .{ .entry_limit = 1 }));
    try std.testing.expectError(error.ResourceLimit, host.removeRecursive(allocator, io, authority, "tree", .{ .depth_limit = 0 }));
    try std.testing.expectError(error.ResourceLimit, host.removeRecursive(allocator, io, authority, "tree", .{ .path_byte_limit = 1 }));
    fixture.cross_device = true;
    try std.testing.expectError(error.PermissionDenied, host.removeRecursive(allocator, io, authority, "tree", .{}));
    fixture.cross_device = false;
    try tmp.dir.symLink(io, "../outside", "tree/link", .{});
    try std.testing.expectError(error.PermissionDenied, host.removeRecursive(allocator, io, authority, "tree", .{ .force = true }));
    try std.testing.expectError(error.NotFound, host.removeRecursive(allocator, io, authority, "missing/child", .{}));
    var absent = try host.removeRecursive(allocator, io, authority, "missing/child", .{ .force = true });
    defer absent.deinit();
    try std.testing.expectEqual(0, absent.removed.len);
    try std.testing.expectEqual(0, fixture.calls);
    try tmp.dir.access(io, "outside", .{});
    var empty = try host.removeRecursive(allocator, io, authority, "empty", .{ .depth_limit = 0, .entry_limit = 1 });
    defer empty.deinit();
    try std.testing.expectEqual(1, empty.removed.len);
    try std.testing.expectEqual(1, fixture.calls);
}

test "guarded recursive remove revalidates full inventory and leaves a confirmed prefix on a late refusal" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "tree");
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/a", .data = "first" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/b", .data = "second" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var store = try grant_store.Store.init(allocator, io, .standard, path, &ceiling, .{});
    defer store.deinit();
    var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir, .add_at = 2 };
    const host = fixture.host(&root, &ceiling);
    const authority = fixture.authority(&view);
    try std.testing.expectError(error.InventoryChanged, host.removeRecursive(allocator, io, authority, "tree", .{}));
    try std.testing.expectEqual(0, fixture.calls);
    try tmp.dir.access(io, "tree/a", .{});
    try tmp.dir.access(io, "tree/late", .{});
    fixture.add_at = null;
    fixture.fail = "b";
    var receipt = try host.removeRecursive(allocator, io, authority, "tree", .{});
    defer receipt.deinit();
    try std.testing.expectEqual(1, receipt.removed.len);
    const stopped = receipt.stopped orelse return error.TestUnexpectedResult;
    try std.testing.expect(stopped == .partial);
    try std.testing.expectEqual(error.PermissionDenied, stopped.partial.reason);
    try std.testing.expectEqualStrings("tree/b", filesystem.relative(path, stopped.partial.path).?);
    try std.testing.expectEqual(1, fixture.syncs);
    try tmp.dir.access(io, "tree/b", .{});
    try tmp.dir.access(io, "tree/late", .{});
}

test "guarded recursive remove recovers only acknowledged deletion on an unchanged absent binding" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "tree");
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/a", .data = "first" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/b", .data = "second" });
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var store = try grant_store.Store.init(allocator, io, .standard, path, &ceiling, .{});
    defer store.deinit();
    var view: grant_store.HostView = .{ .view = store.view(), .ambient = &ceiling };
    var fixture: Fixture = .{ .root = path, .dir = tmp.dir, .sync_failure = true };
    const host = fixture.host(&root, &ceiling);
    const authority = fixture.authority(&view);
    var receipt = try host.removeRecursive(allocator, io, authority, "tree", .{});
    defer receipt.deinit();
    try std.testing.expectEqual(0, receipt.removed.len);
    const stopped = receipt.stopped orelse return error.TestUnexpectedResult;
    try std.testing.expect(stopped == .uncertain);
    try std.testing.expect(stopped.uncertain.acknowledged);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "tree/a", .{}));
    try tmp.dir.access(io, "tree/b", .{});
    fixture.sync_failure = false;
    fixture.deny = "tree/a";
    try std.testing.expectError(error.PermissionDenied, host.recoverRemoval(allocator, io, authority.isolation, stopped.uncertain));
    fixture.deny = null;
    try host.recoverRemoval(allocator, io, authority.isolation, stopped.uncertain);
    try std.testing.expectEqual(1, fixture.calls);
    try std.testing.expectEqual(2, fixture.syncs);
    try tmp.dir.writeFile(io, .{ .sub_path = "tree/a", .data = "replacement" });
    try std.testing.expectError(error.RecoveryUnverified, host.recoverRemoval(allocator, io, authority.isolation, stopped.uncertain));
    try tmp.dir.access(io, "tree/a", .{});

    fixture.uncertain_unlink = true;
    var ambiguous = try host.removeRecursive(allocator, io, authority, "tree/b", .{});
    defer ambiguous.deinit();
    const unknown = ambiguous.stopped orelse return error.TestUnexpectedResult;
    try std.testing.expect(unknown == .uncertain);
    try std.testing.expect(!unknown.uncertain.acknowledged);
    try std.testing.expectError(error.RecoveryUnverified, host.recoverRemoval(allocator, io, authority.isolation, unknown.uncertain));
    try std.testing.expectEqual(2, fixture.calls);
    try std.testing.expectEqual(2, fixture.syncs);
}
