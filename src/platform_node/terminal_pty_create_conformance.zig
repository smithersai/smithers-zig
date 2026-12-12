const std = @import("std");
const builtin = @import("builtin");
const bun = @import("../platform_bun.zig");
const metadata = @import("metadata.zig");
const native = @import("terminal_pty_posix.zig");

const creation = bun.terminal_pty.creation;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const posix = std.posix;
const linux = std.os.linux;
const allocator = std.testing.allocator;
const io = std.testing.io;
const request: creation.Request = .{
    .id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*,
    .size = .{ .cols = 97, .rows = 32 },
};

const Authority = struct {
    calls: usize = 0,
    deny_at: ?usize = null,
    observe: bool = false,
    during_transfer: ?usize = null,

    fn grant(state: *Authority) creation.OwnerGrant {
        return .{ .context = state, .check = check };
    }

    fn check(context: ?*anyopaque, _: Allocator, run_io: Io, requested: creation.Request) creation.Error!void {
        const state: *Authority = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!std.meta.eql(request, requested)) return error.PermissionDenied;
        state.calls += 1;
        if (state.observe and state.calls == 2)
            state.during_transfer = countOwnDescriptors(run_io) catch return error.DriverFailed;
        if (state.deny_at == state.calls) return error.PermissionDenied;
    }
};

test "native PTY creation validates dimensions and the owner before opening any pair" {
    if (comptime !native.supported) return error.SkipZigTest;
    var policy: Authority = .{ .deny_at = 1 };
    var invalid = request;
    invalid.size.cols = 0;
    try std.testing.expectError(error.UnsupportedControl, creation.create(allocator, io, policy.grant(), invalid));
    invalid.size = .{ .cols = 1000, .rows = 501 };
    try std.testing.expectError(error.UnsupportedControl, creation.create(allocator, io, policy.grant(), invalid));
    invalid = request;
    invalid.id = @splat('x');
    try std.testing.expectError(error.InvalidSession, creation.create(allocator, io, policy.grant(), invalid));
    try std.testing.expectEqual(0, policy.calls);
    const before = try countOwnDescriptors(io);
    try std.testing.expectError(error.PermissionDenied, creation.create(allocator, io, policy.grant(), request));
    try std.testing.expectEqual(1, policy.calls);
    try std.testing.expectEqual(before, try countOwnDescriptors(io));
}

test "native PTY creation binds a real peer, sets size and transfers the blocking slave independently" {
    if (comptime !native.supported) return error.SkipZigTest;
    var policy: Authority = .{};
    var pair = try creation.create(allocator, io, policy.grant(), request);
    defer pair.deinit(io);
    try std.testing.expectEqual(2, policy.calls);
    const master = try pair.master();
    const slave = try pair.slave();
    try std.testing.expect(master.handle != slave.handle);
    try native.verifyMaster(master.handle);
    try std.testing.expect((try fdFlag(master.handle, .descriptor)) & posix.FD_CLOEXEC != 0);
    try std.testing.expect((try fdFlag(slave.handle, .descriptor)) & posix.FD_CLOEXEC != 0);
    const slave_status: posix.O = @bitCast(try fdFlag(slave.handle, .status));
    try std.testing.expect(!slave_status.NONBLOCK);
    try std.testing.expect(!slave.flags.nonblocking);

    var dimensions: posix.winsize = undefined;
    const get_size = if (comptime builtin.os.tag == .linux) linux.T.IOCGWINSZ else 0x40087468;
    try std.testing.expectEqual(.SUCCESS, native.control(slave.handle, get_size, @intFromPtr(&dimensions)));
    try std.testing.expectEqual(request.size.rows, dimensions.row);
    try std.testing.expectEqual(request.size.cols, dimensions.col);
    try std.testing.expectEqual(0, dimensions.xpixel);
    try std.testing.expectEqual(0, dimensions.ypixel);
    const info = try metadata.describeFile(io, slave);
    try std.testing.expectEqual(.character_device, info.kind);
    try std.testing.expectEqual(info.identity, pair.slave_identity.filesystem);
    try std.testing.expectEqual(info.rdev, pair.slave_identity.device);
    try std.testing.expectError(error.ChildIdentityMismatch, native.foreground(master.handle));

    try slave.writeStreamingAll(io, "fixture");
    var received: [7]u8 = undefined;
    var count: usize = 0;
    const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    while (count < received.len) {
        if (!try native.ready(io, master.handle, .output, deadline)) return error.TestUnexpectedResult;
        switch (try native.read(master.handle, received[count..])) {
            .bytes => |size| count += size,
            .again => continue,
            .end => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqualStrings("fixture", &received);

    const transferred = try pair.takeSlave();
    defer transferred.close(io);
    try std.testing.expectEqual(slave.handle, transferred.handle);
    try std.testing.expectError(error.InvalidSession, pair.takeSlave());
    pair.deinit(io);
    try std.testing.expectError(error.InvalidSession, pair.master());
    try std.testing.expectError(error.BadDescriptor, fdFlag(master.handle, .descriptor));
    _ = try fdFlag(transferred.handle, .descriptor);
}

test "native PTY creation closes both acquired endpoints when the owner grant changes" {
    if (comptime !native.supported) return error.SkipZigTest;
    var policy: Authority = .{ .deny_at = 2, .observe = true };
    const before = try countOwnDescriptors(io);
    try std.testing.expectError(error.PermissionDenied, creation.create(allocator, io, policy.grant(), request));
    try std.testing.expectEqual(2, policy.calls);
    try std.testing.expectEqual(before + 2, policy.during_transfer orelse return error.TestUnexpectedResult);
    try std.testing.expectEqual(before, try countOwnDescriptors(io));
}

fn fdFlag(fd: posix.fd_t, comptime kind: enum { descriptor, status }) !u32 {
    return switch (comptime builtin.os.tag) {
        .linux => blk: {
            const flag = if (kind == .descriptor) linux.F.GETFD else linux.F.GETFL;
            const result = linux.fcntl(fd, flag, 0);
            switch (linux.errno(result)) {
                .SUCCESS => {},
                .BADF => return error.BadDescriptor,
                else => return error.TestUnexpectedResult,
            }
            break :blk @intCast(result);
        },
        .macos => blk: {
            const flag = if (kind == .descriptor) std.c.F.GETFD else std.c.F.GETFL;
            const result = std.c.fcntl(fd, flag);
            switch (posix.errno(result)) {
                .SUCCESS => {},
                .BADF => return error.BadDescriptor,
                else => return error.TestUnexpectedResult,
            }
            break :blk @bitCast(result);
        },
        else => error.SkipZigTest,
    };
}

fn countOwnDescriptors(run_io: Io) !usize {
    const dir = try Io.Dir.openDirAbsolute(run_io, "/dev/fd", .{ .iterate = true });
    defer dir.close(run_io);
    var entries = dir.iterateAssumeFirstIteration();
    var count: usize = 0;
    while (try entries.next(run_io)) |_| count += 1;
    return count;
}
