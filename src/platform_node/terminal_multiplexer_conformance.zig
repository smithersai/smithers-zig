const std = @import("std");
const builtin = @import("builtin");
const platform = @import("../platform_bun.zig");
const terminal = platform.terminal;
const mux = terminal.multiplexer;
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const pty = platform.terminal_pty;
const ledger = @import("process_ledger.zig");
const filesystem = @import("filesystem.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*;
const request: terminal.Request = .{
    .id = id,
    .child = .{ .pid = 9, .birth = @splat(1) },
    .size = .{ .cols = 80, .rows = 24 },
};
const owner: mux.Principal = @splat(2);
const watcher: mux.Principal = @splat(3);
const lease: terminal.Lease = @splat(4);

const Permission = struct {
    permit: terminal.Grant = .{ .write = lease },
    expected: terminal.Request = request,
    checks: usize = 0,
    deny_at: ?usize = null,

    fn check(context: ?*anyopaque, _: Io, selected: terminal.SessionId, child: terminal.Identity) terminal.Error!terminal.Grant {
        const permission: *Permission = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!std.mem.eql(u8, &selected, &permission.expected.id) or !std.meta.eql(child, permission.expected.child))
            return error.PermissionDenied;
        permission.checks += 1;
        return if (permission.checks == permission.deny_at) .deny else permission.permit;
    }

    fn authorizer(permission: *Permission) terminal.Authorizer {
        return .{ .context = permission, .check = check };
    }

    fn admission(permission: *Permission, principal: mux.Principal) mux.Admission {
        return .{ .principal = principal, .authorizer = permission.authorizer() };
    }
};

const Fixture = struct {
    bridge: Permission = .{},
    data: ?[]const u8 = null,
    ended: bool = false,
    opens: usize = 0,
    detaches: usize = 0,
    writes: usize = 0,
    resizes: usize = 0,
    rotate: ?*Permission = null,

    fn init(fixture: *Fixture, capacity: usize, count: u8) !mux.Session {
        return mux.Session.init(allocator, io, .{ .context = fixture, .open = open }, fixture.bridge.authorizer(), request, .{ .principal = owner, .incarnation = @splat(0x62) }, .{
            .capacity = capacity,
            .viewers = count,
        });
    }

    fn open(context: ?*anyopaque, _: Allocator, _: Io, name: terminal.Request, access: terminal.Access) terminal.Error!terminal.Handle {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidSession));
        if (!std.meta.eql(name, request) or access != .write) return error.PermissionDenied;
        fixture.opens += 1;
        return .{ .context = fixture, .identity = request.child, .verify = verify, .read = read, .write = write, .resize = resize, .detach = detach };
    }

    fn verify(context: *anyopaque, _: Io, name: terminal.SessionId, child: terminal.Identity) terminal.Error!bool {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (fixture.rotate) |permission| {
            permission.permit = .{ .write = @splat(5) };
            fixture.rotate = null;
        }
        return std.mem.eql(u8, &name, &request.id) and std.meta.eql(child, request.child);
    }

    fn read(context: *anyopaque, _: Io, output: []u8, _: Io.Timeout) terminal.Error!terminal.Read {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (fixture.data) |bytes| {
            if (bytes.len > output.len) return error.DriverFailed;
            @memcpy(output[0..bytes.len], bytes);
            fixture.data = null;
            return .{ .bytes = bytes.len };
        }
        return if (fixture.ended) .{ .ended = .closed } else .pending;
    }

    fn write(context: *anyopaque, _: Io, authority: terminal.Lease, _: []const u8, _: Io.Timeout) terminal.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, &authority, &lease)) return error.PermissionDenied;
        fixture.writes += 1;
    }

    fn resize(context: *anyopaque, _: Io, authority: terminal.Lease, _: terminal.Size, _: Io.Timeout) terminal.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, &authority, &lease)) return error.PermissionDenied;
        fixture.resizes += 1;
    }

    fn detach(context: *anyopaque, _: Io) terminal.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        fixture.detaches += 1;
    }
};

test "terminal multiplexer fans out one stream and resumes exact acknowledged offsets after a gap" {
    var fixture: Fixture = .{};
    var session = try fixture.init(6, 2);
    defer _ = session.deinit(io) catch unreachable;
    var owner_permission: Permission = .{};
    var other_permission: Permission = .{};
    const writer = try session.attach(io, id, owner_permission.admission(owner), .beginning);
    defer session.detach(io, writer);
    const reader = try session.attach(io, id, other_permission.admission(watcher), .beginning);
    defer session.detach(io, reader);
    try std.testing.expectError(error.ResourceLimit, session.attach(io, id, other_permission.admission(watcher), .beginning));
    try std.testing.expectError(error.ResourceLimit, session.deinit(io));
    var buf: [32]u8 = undefined;
    try std.testing.expectEqual(.write, (try session.next(io, writer, &buf)).ready.access);
    try std.testing.expectEqual(.read, (try session.next(io, reader, &buf)).ready.access);

    fixture.data = "abcd";
    try std.testing.expectEqual(4, (try session.pump(io, &buf, .none)).output);
    const offered = (try session.next(io, writer, buf[0..2])).output;
    try std.testing.expectEqualStrings("ab", offered.bytes);
    try std.testing.expect((try session.next(io, writer, &buf)) == .pending);
    try std.testing.expectError(error.InvalidCursor, session.acknowledge(io, writer, 3));
    const checkpoint = try session.acknowledge(io, writer, offered.next);
    try std.testing.expectEqual(checkpoint, try session.acknowledge(io, writer, 2));

    fixture.data = "efghij";
    try std.testing.expectEqual(6, (try session.pump(io, &buf, .none)).output);
    const gap = (try session.next(io, reader, &buf)).gap;
    try std.testing.expectEqual(0, gap.after);
    try std.testing.expectEqual(4, gap.next);
    _ = try session.acknowledge(io, reader, gap.next);
    const seen = (try session.next(io, reader, buf[0..3])).output;
    try std.testing.expectEqualStrings("efg", seen.bytes);
    try std.testing.expectEqual(4, seen.offset);
    const viewer_checkpoint = try session.acknowledge(io, reader, seen.next);

    session.detach(io, writer);
    try std.testing.expectEqual(0, fixture.detaches);
    const reopened = try session.attach(io, id, owner_permission.admission(owner), .{ .resume_at = checkpoint });
    defer session.detach(io, reopened);
    try std.testing.expectError(error.InvalidSession, session.next(io, writer, &buf));
    try std.testing.expect(reopened.generation != writer.generation);
    const ready = (try session.next(io, reopened, &buf)).ready;
    try std.testing.expectEqual(2, ready.cursor.offset);
    try std.testing.expectEqual(.write, ready.access);
    const resumed_gap = (try session.next(io, reopened, &buf)).gap;
    try std.testing.expectEqual(2, resumed_gap.after);
    _ = try session.acknowledge(io, reopened, resumed_gap.next);
    const replay = (try session.next(io, reopened, &buf)).output;
    try std.testing.expectEqualStrings("efghij", replay.bytes);
    _ = try session.acknowledge(io, reopened, replay.next);
    try std.testing.expectEqual(7, viewer_checkpoint.offset);

    fixture.ended = true;
    try std.testing.expectEqual(.closed, (try session.pump(io, &buf, .none)).ended.reason);
    try std.testing.expectEqual(.closed, (try session.next(io, reopened, &buf)).ended.reason);
    const tail = (try session.next(io, reader, &buf)).output;
    try std.testing.expectEqualStrings("hij", tail.bytes);
    _ = try session.acknowledge(io, reader, tail.next);
    try std.testing.expectEqual(.ended, (try session.next(io, reader, &buf)).ended.code);
    try std.testing.expectEqual(1, fixture.opens);
    try std.testing.expectEqual(1, fixture.detaches);
}

test "terminal multiplexer fences writer leases and malformed or revoked viewers independently" {
    var fixture: Fixture = .{};
    var session = try fixture.init(16, 3);
    defer _ = session.deinit(io) catch unreachable;
    var owner_permission: Permission = .{};
    var other_permission: Permission = .{};
    var second_owner_permission: Permission = .{};
    const writer = try session.attach(io, id, owner_permission.admission(owner), .live);
    defer session.detach(io, writer);
    const reader = try session.attach(io, id, other_permission.admission(watcher), .live);
    defer session.detach(io, reader);
    const second = try session.attach(io, id, second_owner_permission.admission(owner), .live);
    defer session.detach(io, second);
    try std.testing.expect((try session.input(io, writer, .{ .binary = "early" }, .none)) == .dropped);
    var buf: [32]u8 = undefined;
    try std.testing.expectEqual(.write, (try session.next(io, writer, &buf)).ready.access);
    try std.testing.expectEqual(.read, (try session.next(io, reader, &buf)).ready.access);
    try std.testing.expectEqual(.read, (try session.next(io, second, &buf)).ready.access);
    try std.testing.expect((try session.input(io, second, .{ .binary = "duplicate owner reader" }, .none)) == .dropped);
    try std.testing.expect((try session.input(io, reader, .{ .binary = "reader" }, .none)) == .dropped);

    fixture.rotate = &owner_permission;
    try std.testing.expect((try session.input(io, writer, .{ .binary = "old" }, .none)) == .dropped);
    try std.testing.expectEqual(0, fixture.writes);
    try std.testing.expect((try session.input(io, writer, .{ .binary = "current" }, .none)) == .accepted);
    try std.testing.expect((try session.input(io, writer, .{ .text = "{\"type\":\"resize\",\"cols\":97,\"rows\":31}" }, .none)) == .accepted);
    try std.testing.expectEqual(1, fixture.writes);
    try std.testing.expectEqual(1, fixture.resizes);
    try std.testing.expectEqual(.unsupported, (try session.input(io, second, .{ .text = "{}" }, .none)).close);
    try std.testing.expectError(error.InvalidSession, session.next(io, second, &buf));

    fixture.data = "retained";
    _ = try session.pump(io, &buf, .none);
    other_permission.deny_at = other_permission.checks + 2;
    try std.testing.expectEqual(.no_access, (try session.next(io, reader, &buf)).close);
    try std.testing.expect(std.mem.allEqual(u8, buf[0..8], 0));
    try std.testing.expectEqualStrings("retained", (try session.next(io, writer, &buf)).output.bytes);
    try std.testing.expectEqual(0, fixture.detaches);
}

test "terminal multiplexer binds reconnect cursors and retains output while all viewers disconnect" {
    var fixture: Fixture = .{};
    var session = try fixture.init(8, 1);
    defer _ = session.deinit(io) catch unreachable;
    var permission: Permission = .{};
    const viewer = try session.attach(io, id, permission.admission(owner), .live);
    var buf: [32]u8 = undefined;
    const resume_at = (try session.next(io, viewer, &buf)).ready.cursor;
    session.detach(io, viewer);
    fixture.data = "off";
    _ = try session.pump(io, &buf, .none);
    var stale = resume_at;
    stale.child.birth[0] = 9;
    try std.testing.expectError(error.InvalidCursor, session.attach(io, id, permission.admission(owner), .{ .resume_at = stale }));
    stale = resume_at;
    stale.incarnation[0] = 0x63;
    try std.testing.expectError(error.InvalidCursor, session.attach(io, id, permission.admission(owner), .{ .resume_at = stale }));
    stale = resume_at;
    stale.offset = 4;
    try std.testing.expectError(error.InvalidCursor, session.attach(io, id, permission.admission(owner), .{ .resume_at = stale }));
    stale = resume_at;
    stale.terminal_id[0] = 'b';
    try std.testing.expectError(error.InvalidCursor, session.attach(io, id, permission.admission(owner), .{ .resume_at = stale }));
    try std.testing.expectError(error.InvalidSession, session.attach(io, stale.terminal_id, permission.admission(owner), .beginning));
    session.end(io, .slept);
    session.end(io, .revoked);
    const returned = try session.attach(io, id, permission.admission(owner), .{ .resume_at = resume_at });
    defer session.detach(io, returned);
    try std.testing.expectEqual(.read, (try session.next(io, returned, &buf)).ready.access);
    const buffered = (try session.next(io, returned, &buf)).output;
    try std.testing.expectEqualStrings("off", buffered.bytes);
    _ = try session.acknowledge(io, returned, buffered.next);
    try std.testing.expectEqual(.slept, (try session.next(io, returned, &buf)).ended.reason);
}

const NativeGrants = struct {
    fn check(_: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {}

    fn ownerGrant(_: ?*anyopaque, _: Allocator, _: Io, _: pty.creation.Request) terminal.Error!void {}

    fn birth(_: ?*anyopaque, _: Allocator, _: Io, _: *const std.process.Child) ledger.Error!ledger.Birth {
        return @splat(6);
    }

    fn bridge(_: ?*anyopaque, _: Io, _: terminal.SessionId, _: terminal.Identity) terminal.Error!terminal.Grant {
        return .{ .write = lease };
    }
};

test "terminal multiplexer serves two viewers over one trusted native Linux PTY" {
    if (comptime !pty.launch.supported) return error.SkipZigTest;
    if (std.os.linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &path);
    var root = try filesystem.LocalFileSystem.init(allocator, io, path[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try .init(.@"*", "**")});
    defer ceiling.deinit();
    const argv = &.{"/usr/bin/cat"};
    const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(4) } };
    const child = try pty.launch.prepare(allocator, io, .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = NativeGrants.check },
        .program = .{ .argv = argv },
        .owner = .{ .context = null, .check = NativeGrants.ownerGrant },
        .birth = .{ .context = null, .birth = NativeGrants.birth },
        .viewer = .{ .context = null, .check = NativeGrants.bridge },
    }, .{ .id = id, .size = request.size }, .{ .argv = argv, .timeout = timeout });
    defer child.deinit(io) catch unreachable;
    const selected = child.request();
    var session = try mux.Session.init(allocator, io, child.driver(), child.host.viewer, selected, .{ .principal = owner, .incarnation = @splat(0x62) }, .{});
    defer _ = session.deinit(io) catch unreachable;
    var policy: Permission = .{ .expected = selected };
    const writer = try session.attach(io, id, policy.admission(owner), .beginning);
    defer session.detach(io, writer);
    const reader = try session.attach(io, id, policy.admission(watcher), .beginning);
    defer session.detach(io, reader);
    var scratch: [128]u8 = undefined;
    try std.testing.expectEqual(.write, (try session.next(io, writer, &scratch)).ready.access);
    try std.testing.expectEqual(.read, (try session.next(io, reader, &scratch)).ready.access);
    try child.activate(io);
    try std.testing.expect((try session.input(io, reader, .{ .binary = "refused\n" }, timeout)) == .dropped);
    try std.testing.expect((try session.input(io, writer, .{ .binary = "hello\n\x04" }, timeout)) == .accepted);
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while ((try session.pump(io, &scratch, .{ .deadline = until })) != .ended) {
        if (until.durationFromNow(io).raw.nanoseconds <= 0) return error.TestUnexpectedResult;
    }
    for ([_]mux.View{ writer, reader }) |viewer| {
        const bytes = (try session.next(io, viewer, &scratch)).output;
        try std.testing.expectEqualStrings("hello\r\nhello\r\n", bytes.bytes);
        _ = try session.acknowledge(io, viewer, bytes.next);
        try std.testing.expectEqual(.closed, (try session.next(io, viewer, &scratch)).ended.reason);
    }
}
