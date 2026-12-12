const std = @import("std");
const builtin = @import("builtin");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const backend = @import("directory_watch_linux.zig");
const decoder = @import("directory_watch_events.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const allocator = std.testing.allocator;
const io = std.testing.io;
const IN = std.os.linux.IN;
const order = builtin.cpu.arch.endian();

const Authority = struct {
    root: []const u8,
    isolated: bool = true,
    allowed: bool = true,
    deny_at: ?usize = null,
    granted: usize = 0,
    checked: usize = 0,
    waiting: ?*Io.Event = null,

    fn grant(context: ?*anyopaque, _: Allocator, _: Io, claim: capability.Capability, _: std.json.Value) kernel.HostError!void {
        const self: *Authority = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        self.granted += 1;
        if (self.deny_at) |attempt| if (self.granted >= attempt) return error.PermissionDenied;
        if (!self.allowed or claim.action != .@"fs:read" or !std.mem.eql(u8, self.root, claim.resource))
            return error.PermissionDenied;
    }

    fn attest(context: ?*anyopaque, _: Allocator, run_io: Io, path: []const u8, dir: Dir, expected: node.FileIdentity) kernel.HostError!void {
        const self: *Authority = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        self.checked += 1;
        if (!self.isolated or !std.mem.eql(u8, path, self.root)) return error.PermissionDenied;
        const probe = node.MetadataProbe.native;
        const actual = (try probe.stat(probe.context, run_io, dir, ".")) orelse return error.PermissionDenied;
        if (!std.meta.eql(expected, actual.identity)) return error.PermissionDenied;
        if (self.waiting) |waiting| waiting.set(run_io);
    }

    fn fs(self: *Authority, root: *const node.LocalFileSystem, ceiling: *const capability.CapabilitySet) node.GuardedFileSystem {
        return .{ .root = root, .ceiling = ceiling, .grants = .{ .context = self, .check = grant } };
    }

    fn isolatedRoot(self: *Authority) node.directory_watch.Attestation {
        return .{ .context = self, .check = attest };
    }
};

test "isolated directory watch uses scoped grants, emits actual changes, and reports root invalidation" {
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "volume/nested");
    const original = try tmp.dir.openDir(io, "volume", .{ .follow_symlinks = false });
    defer original.close(io);
    const path = try filesystem.realDirectory(allocator, io, original);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:read", path)});
    defer ceiling.deinit();
    var auth: Authority = .{ .root = path };

    if (comptime !backend.supported and builtin.os.tag != .macos) {
        try std.testing.expectError(error.WatchUnavailable, bun.directory_watch.Watch.open(auth.fs(&root, &ceiling), allocator, io, auth.isolatedRoot(), .{}));
        try std.testing.expectEqual(0, auth.granted);
        return;
    }
    auth.isolated = false;
    try std.testing.expectError(error.PermissionDenied, bun.directory_watch.Watch.open(auth.fs(&root, &ceiling), allocator, io, auth.isolatedRoot(), .{}));
    auth.isolated = true;
    const checks = auth.checked;
    auth.allowed = false;
    try std.testing.expectError(error.PermissionDenied, bun.directory_watch.Watch.open(auth.fs(&root, &ceiling), allocator, io, auth.isolatedRoot(), .{}));
    try std.testing.expectEqual(checks, auth.checked);
    auth.allowed = true;
    try std.testing.expectError(error.WatchUnavailable, bun.directory_watch.Watch.open(auth.fs(&root, &ceiling), allocator, io, auth.isolatedRoot(), .{ .recursive = true }));
    var watch = try bun.directory_watch.Watch.open(auth.fs(&root, &ceiling), allocator, io, auth.isolatedRoot(), .{});
    defer watch.close(io);

    try original.writeFile(io, .{ .sub_path = "nested/hidden", .data = "fixture" });
    try std.testing.expect((try watch.next(allocator, io, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(5) } })) == .pending);
    try original.writeFile(io, .{ .sub_path = "first", .data = "fixture" });
    try original.rename("first", original, "second", io);
    try original.deleteFile(io, "second");
    const result = try watch.next(allocator, io, .none);
    if (comptime builtin.os.tag == .macos) {
        try std.testing.expect(result == .lost);
        try std.testing.expectEqual(.invalidated, result.lost);
        try std.testing.expect((try watch.next(allocator, io, .none)) == .closed);
        watch = try bun.directory_watch.Watch.open(auth.fs(&root, &ceiling), allocator, io, auth.isolatedRoot(), .{});
    } else {
        try std.testing.expect(result == .events);
        var batch = result.events;
        defer batch.deinit();
        var first_created = false;
        var first_updated = false;
        var first_removed = false;
        var second_created = false;
        var second_removed = false;
        for (batch.events) |event| {
            if (std.mem.eql(u8, event.path, "first")) switch (event.kind) {
                .create => first_created = true,
                .update => first_updated = true,
                .remove => first_removed = true,
            } else if (std.mem.eql(u8, event.path, "second")) {
                try std.testing.expect(first_removed);
                second_created = second_created or event.kind == .create;
                second_removed = second_removed or event.kind == .remove;
            } else return error.TestUnexpectedResult;
        }
        try std.testing.expect(first_created and first_updated and first_removed and second_created and second_removed);
    }

    try tmp.dir.rename("volume", tmp.dir, "parked", io);
    try tmp.dir.rename("parked", tmp.dir, "volume", io);
    try std.testing.expectEqual(.invalidated, (try watch.next(allocator, io, .none)).lost);
    try std.testing.expect((try watch.next(allocator, io, .none)) == .closed);

    watch = try bun.directory_watch.Watch.open(auth.fs(&root, &ceiling), allocator, io, auth.isolatedRoot(), .{});
    try tmp.dir.rename("volume", tmp.dir, "parked", io);
    try tmp.dir.createDirPath(io, "volume");
    try original.writeFile(io, .{ .sub_path = "old-root", .data = "fixture" });
    try std.testing.expectEqual(.invalidated, (try watch.next(allocator, io, .none)).lost);
    try std.testing.expect((try watch.next(allocator, io, .none)) == .closed);
}

test "isolated directory watch discards events on revocation and closes a canceled pull" {
    if (comptime !backend.supported and builtin.os.tag != .macos) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try filesystem.realDirectory(allocator, io, tmp.dir);
    defer allocator.free(path);
    var root = try node.LocalFileSystem.init(allocator, io, path, .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try capability.CapabilityPattern.init(.@"fs:read", path)});
    defer ceiling.deinit();
    var auth: Authority = .{ .root = path };
    const policy = auth.fs(&root, &ceiling);

    var denied = try bun.directory_watch.Watch.open(policy, allocator, io, auth.isolatedRoot(), .{});
    defer denied.close(io);
    try tmp.dir.writeFile(io, .{ .sub_path = "queued", .data = "fixture" });
    auth.deny_at = auth.granted + 2;
    try std.testing.expectError(error.PermissionDenied, denied.next(allocator, io, .none));
    try std.testing.expect((try denied.next(allocator, io, .none)) == .closed);

    auth.deny_at = null;
    var watch = try bun.directory_watch.Watch.open(policy, allocator, io, auth.isolatedRoot(), .{});
    defer watch.close(io);
    var waiting: Io.Event = .unset;
    auth.waiting = &waiting;
    var task = try io.concurrent(bun.directory_watch.Watch.next, .{ &watch, allocator, io, @as(Io.Timeout, .none) });
    defer _ = task.cancel(io) catch |err| cleanup: {
        if (err != error.Canceled) std.log.err("closing isolated watch fixture: {t}", .{err});
        break :cleanup .closed;
    };
    try waiting.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(1) } });
    try std.testing.expectError(error.Canceled, task.cancel(io));
    try std.testing.expect((try watch.next(allocator, io, .none)) == .closed);
}

test "directory watch invalidations discard the entire batch and expose exact loss reasons" {
    var data: [48]u8 = @splat(0);
    const normal = data[0..32];
    std.mem.writeInt(u32, normal[0..4], 1, order);
    std.mem.writeInt(u32, normal[4..8], IN.CREATE, order);
    std.mem.writeInt(u32, normal[12..16], 16, order);
    @memcpy(normal[16..21], "entry");
    const end = data[32..48];
    std.mem.writeInt(u32, end[0..4], 0xffffffff, order);
    std.mem.writeInt(u32, end[4..8], IN.Q_OVERFLOW, order);
    try std.testing.expectEqual(.overflow, (try decoder.decode(allocator, &data, 1)).lost);

    std.mem.writeInt(u32, end[0..4], 1, order);
    std.mem.writeInt(u32, end[4..8], IN.MOVE_SELF, order);
    try std.testing.expectEqual(.invalidated, (try decoder.decode(allocator, &data, 1)).lost);
    try std.testing.expectEqual(.malformed_batch, (try decoder.decode(allocator, data[0..47], 1)).lost);
    normal[16] = 0xff;
    try std.testing.expectEqual(.unsupported_name, (try decoder.decode(allocator, normal, 1)).lost);
    normal[16] = 'e';
    var output = (try decoder.decode(allocator, normal, 1)).events;
    defer output.deinit();
    normal[16] = 'x';
    try std.testing.expectEqualStrings("entry", output.events[0].path);
}
