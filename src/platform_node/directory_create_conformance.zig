const std = @import("std");
const builtin = @import("builtin");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const filesystem = @import("filesystem.zig");
const kernel = @import("../kernel.zig");
const metadata = @import("metadata.zig");
const creation = @import("directory_create.zig");
const publication = @import("publication.zig");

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
    creates: usize = 0,
    syncs: usize = 0,
    deny: ?[]const u8 = null,
    expected_grants: ?[]const []const u8 = null,
    mode: ?u12 = null,
    refuse_create: ?[]const u8 = null,
    uncertain_create: bool = false,
    refuse_sync: bool = false,
    rebind: bool = false,
    cross_device: bool = false,

    fn grant(context: ?*anyopaque, _: Allocator, run_io: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const relative = filesystem.relative(fixture.root, claim.resource) orelse return error.PermissionDenied;
        const index = fixture.grants;
        fixture.grants += 1;
        if (claim.action != .@"fs:write") return error.PermissionDenied;
        if (fixture.expected_grants) |expected| {
            if (index >= expected.len or !std.mem.eql(u8, expected[index], relative)) return error.InvalidResource;
        }
        if (fixture.deny) |blocked| {
            if (std.mem.eql(u8, relative, blocked)) return error.PermissionDenied;
        }
        if (fixture.rebind) {
            fixture.dir.rename("parent", fixture.dir, "parked", run_io) catch return error.HostUnavailable;
            fixture.dir.createDirPath(run_io, "parent") catch return error.HostUnavailable;
        }
    }

    fn create(context: ?*anyopaque, run_io: Io, dir: Dir, name: [:0]const u8, mode: u12) creation.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        fixture.creates += 1;
        if (fixture.mode) |expected| if (mode != expected) return error.InvalidResource;
        if (fixture.refuse_create) |blocked| {
            if (std.mem.eql(u8, name, blocked)) return error.ResourceLimit;
        }
        const native = creation.Creator.native;
        try native.create(native.context, run_io, dir, name, mode);
        if (fixture.uncertain_create) return error.PublicationUncertain;
    }

    fn sync(context: ?*anyopaque, run_io: Io, dir: Dir) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        fixture.syncs += 1;
        if (fixture.refuse_sync) return error.HostUnavailable;
        try publication.DirectorySync.native.run(run_io, dir);
    }

    fn attest(context: ?*anyopaque, _: Allocator, run_io: Io, path: []const u8, dir: Dir, expected: metadata.Identity) kernel.HostError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const native = metadata.Probe.native;
        const actual = (try native.stat(native.context, run_io, dir, ".")) orelse return error.PermissionDenied;
        if (!std.mem.eql(u8, fixture.root, path) or !std.meta.eql(expected, actual.identity)) return error.PermissionDenied;
    }

    fn stat(context: ?*anyopaque, run_io: Io, dir: Dir, leaf: [:0]const u8) kernel.HostError!?metadata.Info {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidResource));
        const native = metadata.Probe.native;
        var info = (try native.stat(native.context, run_io, dir, leaf)) orelse return null;
        if (fixture.cross_device and std.mem.eql(u8, leaf, "parent")) info.identity.device +%= 1;
        return info;
    }

    fn host(fixture: *Fixture, root: *const filesystem.LocalFileSystem, ceiling: *const capability.CapabilitySet) Host {
        return .{
            .root = root,
            .ceiling = ceiling,
            .grants = .{ .context = fixture, .check = grant },
            .probe = .{ .context = fixture, .stat = stat, .spelling = metadata.Probe.native.spelling },
            .directory_creator = .{ .context = fixture, .create = create },
            .directory_sync = .{ .context = fixture, .sync = sync },
        };
    }
};

test "guarded mkdir preserves default and explicit modes, existing names and missing-parent semantics" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const absolute = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(absolute);
    var root = try filesystem.LocalFileSystem.init(allocator, io, absolute, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:write", "**")});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = absolute, .dir = tmp.dir, .mode = 0o777 };
    const host = fixture.host(&root, &ceiling);

    try std.testing.expectError(error.NotFound, host.makeDirectory(allocator, io, "absent/child", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "absent", .{}));
    try std.testing.expectError(error.AlreadyExists, host.makeDirectory(allocator, io, ".", .{}));
    var created = try host.makeDirectory(allocator, io, "parent", .{});
    defer created.deinit();
    try std.testing.expect(created.state == .complete);
    try std.testing.expectEqual(1, created.created);
    const old = try tmp.dir.statFile(io, "parent", .{ .follow_symlinks = false });
    try std.testing.expectError(error.AlreadyExists, host.makeDirectory(allocator, io, "parent", .{}));
    fixture.mode = 0o700;
    var child = try host.makeDirectory(allocator, io, "parent/child", .{ .mode = 0o700 });
    defer child.deinit();
    const probe = metadata.Probe.native;
    const permissions = (try probe.stat(probe.context, io, tmp.dir, "parent/child")) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 0o700), permissions.mode & 0o777);
    var existing = try host.makeDirectory(allocator, io, "parent", .{ .recursive = true, .mode = 0o000 });
    defer existing.deinit();
    try std.testing.expectEqual(0, existing.created);
    const retained = try tmp.dir.statFile(io, "parent", .{});
    try std.testing.expectEqual(old.inode, retained.inode);
    try std.testing.expectEqual(old.permissions, retained.permissions);
    var root_existing = try host.makeDirectory(allocator, io, ".", .{ .recursive = true });
    defer root_existing.deinit();
    try std.testing.expectEqual(0, root_existing.created);
    try tmp.dir.writeFile(io, .{ .sub_path = "file", .data = "fixture" });
    try std.testing.expectError(error.AlreadyExists, host.makeDirectory(allocator, io, "file", .{ .recursive = true }));
    try std.testing.expectEqual(2, fixture.creates);
    try std.testing.expectEqual(2, fixture.syncs);
}

test "guarded mkdir checks every recursive prefix grant before publishing and reports a durable partial chain" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const absolute = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(absolute);
    var root = try filesystem.LocalFileSystem.init(allocator, io, absolute, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = absolute, .dir = tmp.dir, .expected_grants = &.{ "parent/child/leaf", "parent", "parent/child" } };
    const host = fixture.host(&root, &ceiling);
    try std.testing.expectError(error.PermissionDenied, host.makeDirectory(allocator, io, "parent/child/leaf", .{ .recursive = true }));
    try std.testing.expectEqual(0, fixture.creates);
    const options: Host.MakeDirectoryOptions = .{
        .recursive = true,
        .mode = 0o700,
        .isolation = .{ .context = &fixture, .check = Fixture.attest },
    };
    fixture.grants = 0;
    fixture.deny = "parent/child";
    try std.testing.expectError(error.PermissionDenied, host.makeDirectory(allocator, io, "parent/child/leaf", options));
    try std.testing.expectEqual(3, fixture.grants);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parent", .{}));
    fixture.grants = 0;
    fixture.deny = null;
    fixture.mode = 0o700;
    fixture.refuse_create = "leaf";
    var partial = try host.makeDirectory(allocator, io, "parent/child/leaf", options);
    defer partial.deinit();
    try std.testing.expectEqual(2, partial.created);
    try std.testing.expect(partial.state == .partial);
    try std.testing.expectEqual(error.ResourceLimit, partial.state.partial);
    try std.testing.expectEqual(2, fixture.syncs);
    try tmp.dir.access(io, "parent/child", .{});
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parent/child/leaf", .{}));

    fixture.grants = 0;
    fixture.expected_grants = &.{ "next/sub", "next" };
    fixture.refuse_create = null;
    var chain = try host.makeDirectory(allocator, io, "next/sub", options);
    defer chain.deinit();
    try std.testing.expect(chain.state == .complete);
    try std.testing.expectEqual(2, chain.created);
    try std.testing.expectEqual(4, fixture.syncs);
    try tmp.dir.access(io, "next/sub", .{});
}

test "guarded mkdir refuses symlinks, device transitions, and parent replacement during the grant" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "parent");
    try tmp.dir.symLink(io, "parent", "alias", .{ .is_directory = true });
    const absolute = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(absolute);
    var root = try filesystem.LocalFileSystem.init(allocator, io, absolute, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = absolute, .dir = tmp.dir };
    const host = fixture.host(&root, &ceiling);
    try std.testing.expectError(error.PermissionDenied, host.makeDirectory(allocator, io, "alias/leaf", .{}));
    try std.testing.expectError(error.PermissionDenied, host.makeDirectory(allocator, io, "alias", .{ .recursive = true }));
    fixture.cross_device = true;
    try std.testing.expectError(error.PermissionDenied, host.makeDirectory(allocator, io, "parent/leaf", .{}));
    fixture.cross_device = false;
    fixture.rebind = true;
    try std.testing.expectError(error.PermissionDenied, host.makeDirectory(allocator, io, "parent/leaf", .{}));
    try std.testing.expectEqual(0, fixture.creates);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parent/leaf", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "parked/leaf", .{}));
}

test "guarded mkdir recovers only the observed directory identity under a fresh grant" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "parent");
    const absolute = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(absolute);
    var root = try filesystem.LocalFileSystem.init(allocator, io, absolute, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromGroups(allocator, &.{});
    defer ceiling.deinit();
    var fixture: Fixture = .{ .root = absolute, .dir = tmp.dir, .refuse_sync = true };
    const host = fixture.host(&root, &ceiling);
    var report = try host.makeDirectory(allocator, io, "parent/leaf", .{});
    defer report.deinit();
    try std.testing.expectEqual(0, report.created);
    try std.testing.expect(report.state == .uncertain);
    const receipt = &report.state.uncertain;
    const observed = receipt.observedIdentity() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(observed.inode, (try tmp.dir.statFile(io, "parent/leaf", .{})).inode);
    fixture.refuse_sync = false;
    fixture.deny = "parent/leaf";
    try std.testing.expectError(error.PermissionDenied, host.recoverDirectory(allocator, io, receipt));
    try std.testing.expectEqual(1, fixture.syncs);
    fixture.deny = null;
    try host.recoverDirectory(allocator, io, receipt);
    try std.testing.expectEqual(2, fixture.syncs);
    try std.testing.expectEqual(1, fixture.creates);
    try tmp.dir.rename("parent/leaf", tmp.dir, "parent/parked", io);
    try tmp.dir.createDirPath(io, "parent/leaf");
    try std.testing.expectError(error.RecoveryUnverified, host.recoverDirectory(allocator, io, receipt));
    try std.testing.expectEqual(2, fixture.syncs);

    fixture.uncertain_create = true;
    var ambiguous = try host.makeDirectory(allocator, io, "parent/other", .{});
    defer ambiguous.deinit();
    try std.testing.expect(ambiguous.state == .uncertain);
    try std.testing.expectEqual(null, ambiguous.state.uncertain.observedIdentity());
    try std.testing.expectError(error.RecoveryUnverified, host.recoverDirectory(allocator, io, &ambiguous.state.uncertain));
    try std.testing.expectEqual(2, fixture.creates);
    try tmp.dir.access(io, "parent/other", .{});
}
