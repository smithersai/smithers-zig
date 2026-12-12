const std = @import("std");
const builtin = @import("builtin");
const bun = @import("../platform_bun.zig");
const pty = @import("terminal_pty.zig");
const native = @import("terminal_pty_posix.zig");
const terminal = @import("terminal.zig");

const Io = std.Io;
const linux = std.os.linux;
const posix = std.posix;
const allocator = std.testing.allocator;
const io = std.testing.io;
const id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*;
const lease: terminal.Lease = @splat(4);

test {
    _ = @import("terminal_pty_launch_conformance.zig");
}

const Darwin = struct {
    extern "c" fn openpty(*c_int, *c_int, ?[*]u8, ?*const posix.termios, ?*const posix.winsize) c_int;
    const set_ctty = 0x20007461;
};

const Pair = struct {
    master: Io.File,
    slave: Io.File,

    fn init() !Pair {
        const pair: Pair = switch (comptime builtin.os.tag) {
            .linux => blk: {
                const master = try Io.Dir.openFileAbsolute(io, "/dev/ptmx", .{ .mode = .read_write, .allow_directory = false });
                errdefer master.close(io);
                const lock: c_int = 0;
                if (native.control(master.handle, linux.T.IOCSPTLCK, @intFromPtr(&lock)) != .SUCCESS)
                    return error.TestUnexpectedResult;
                const flags: linux.O = .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true, .NONBLOCK = true };
                const peer = linux.ioctl(master.handle, linux.T.IOCGPTPEER, @as(u32, @bitCast(flags)));
                if (linux.errno(peer) != .SUCCESS) return error.TestUnexpectedResult;
                break :blk .{ .master = master, .slave = file(@intCast(peer)) };
            },
            .macos => blk: {
                var master: c_int = undefined;
                var slave: c_int = undefined;
                if (Darwin.openpty(&master, &slave, null, null, null) != 0) return error.TestUnexpectedResult;
                break :blk .{ .master = file(master), .slave = file(slave) };
            },
            else => return error.SkipZigTest,
        };
        errdefer pair.close();
        try nonblocking(pair.master.handle);
        try nonblocking(pair.slave.handle);
        var attrs = try posix.tcgetattr(pair.slave.handle);
        attrs.lflag.ICANON = false;
        attrs.lflag.ECHO = false;
        attrs.oflag.OPOST = false;
        attrs.cc[@backingInt(posix.V.MIN)] = 1;
        attrs.cc[@backingInt(posix.V.TIME)] = 0;
        try posix.tcsetattr(pair.slave.handle, .NOW, attrs);
        return pair;
    }

    fn close(pair: Pair) void {
        pair.master.close(io);
        pair.slave.close(io);
    }

    fn nonblocking(fd: posix.fd_t) !void {
        switch (comptime builtin.os.tag) {
            .linux => {
                const flags: linux.O = .{ .ACCMODE = .RDWR, .NONBLOCK = true };
                if (linux.errno(linux.fcntl(fd, linux.F.SETFL, @as(u32, @bitCast(flags)))) != .SUCCESS)
                    return error.TestUnexpectedResult;
            },
            .macos => {
                const flags: posix.O = .{ .ACCMODE = .RDWR, .NONBLOCK = true };
                if (std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @bitCast(flags))) < 0) return error.TestUnexpectedResult;
            },
            else => return error.SkipZigTest,
        }
    }
};

const Child = struct {
    pid: posix.pid_t,
    finish: ?Io.File,

    fn start(pair: Pair) !Child {
        const ready = try pipe();
        defer ready[0].close(io);
        const done = pipe() catch |err| {
            ready[1].close(io);
            return err;
        };
        const pid: posix.pid_t = switch (comptime builtin.os.tag) {
            .linux => blk: {
                const pid = linux.fork();
                break :blk if (linux.errno(pid) == .SUCCESS) @intCast(pid) else -1;
            },
            .macos => std.c.fork(),
            else => return error.SkipZigTest,
        };
        if (pid == 0) runFixture(pair, ready, done);
        ready[1].close(io);
        done[0].close(io);
        if (pid < 0) {
            done[1].close(io);
            return error.TestUnexpectedResult;
        }
        var child: Child = .{ .pid = pid, .finish = done[1] };
        errdefer child.stop() catch |err| std.log.err("closing fixture child: {t}", .{err});
        const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
        if (!try native.ready(io, ready[0].handle, .output, until)) return error.TestUnexpectedResult;
        var byte: [1]u8 = undefined;
        const result = try native.read(ready[0].handle, &byte);
        if (result != .bytes or result.bytes != 1 or byte[0] != 1) return error.TestUnexpectedResult;
        return child;
    }

    fn stop(child: *Child) !void {
        const finish = child.finish orelse return;
        child.finish = null;
        finish.close(io);
        while (true) {
            var status: c_int = 0;
            const waited, const errno = switch (comptime builtin.os.tag) {
                .linux => blk: {
                    const waited = linux.waitpid(child.pid, &status, 0);
                    break :blk .{ waited, linux.errno(waited) };
                },
                .macos => blk: {
                    const waited = std.c.waitpid(child.pid, &status, 0);
                    break :blk .{ waited, posix.errno(waited) };
                },
                else => return error.SkipZigTest,
            };
            if (errno == .INTR) continue;
            if (errno != .SUCCESS or waited != child.pid or status != 0) return error.TestUnexpectedResult;
            return;
        }
    }

    fn runFixture(pair: Pair, ready: [2]Io.File, done: [2]Io.File) noreturn {
        // Only async-signal-safe syscalls after fork. The child owns a dummy
        // session and waits on its private pipe. It executes no command.
        const byte = [_]u8{1};
        switch (comptime builtin.os.tag) {
            .linux => {
                _ = linux.close(pair.master.handle);
                _ = linux.close(ready[0].handle);
                _ = linux.close(done[1].handle);
                if (linux.errno(linux.setsid()) != .SUCCESS or
                    native.control(pair.slave.handle, linux.T.IOCSCTTY, 0) != .SUCCESS) linux.exit(2);
                if (linux.write(ready[1].handle, &byte, 1) != 1) linux.exit(2);
                var signal: [1]u8 = undefined;
                _ = linux.read(done[0].handle, &signal, 1);
                linux.exit(0);
            },
            .macos => {
                _ = std.c.close(pair.master.handle);
                _ = std.c.close(ready[0].handle);
                _ = std.c.close(done[1].handle);
                if (std.c.setsid() < 0 or native.control(pair.slave.handle, Darwin.set_ctty, 0) != .SUCCESS) std.c._exit(2);
                if (std.c.write(ready[1].handle, &byte, 1) != 1) std.c._exit(2);
                var signal: [1]u8 = undefined;
                _ = std.c.read(done[0].handle, &signal, 1);
                std.c._exit(0);
            },
            else => unreachable,
        }
    }
};

fn pipe() ![2]Io.File {
    var handles: [2]posix.fd_t = undefined;
    const status = switch (comptime builtin.os.tag) {
        .linux => linux.errno(linux.pipe2(&handles, .{ .CLOEXEC = true })),
        .macos => posix.errno(std.c.pipe(&handles)),
        else => return error.SkipZigTest,
    };
    if (status != .SUCCESS) return error.TestUnexpectedResult;
    return .{ file(handles[0]), file(handles[1]) };
}

fn file(fd: posix.fd_t) Io.File {
    return .{ .handle = fd, .flags = .{ .nonblocking = false } };
}

const Policy = struct {
    owner: *Child,
    current: terminal.Grant = .{ .write = lease },
    checking: ?*Io.Event = null,

    fn grant(context: ?*anyopaque, run_io: Io, expected: terminal.SessionId, identity: terminal.Identity) terminal.Error!terminal.Grant {
        const policy: *Policy = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        if (!std.mem.eql(u8, &expected, &id) or identity.pid != policy.owner.pid) return error.PermissionDenied;
        if (policy.checking) |checking| checking.set(run_io);
        return policy.current;
    }

    fn prove(context: ?*anyopaque, _: Io, expected: terminal.SessionId, identity: terminal.Identity, master: Io.File) terminal.Error!pty.OwnerState {
        const policy: *Policy = @ptrCast(@alignCast(context orelse return error.ChildIdentityMismatch));
        if (!std.mem.eql(u8, &expected, &id) or identity.pid != policy.owner.pid or
            !std.mem.allEqual(u8, &identity.birth, 7)) return error.ChildIdentityMismatch;
        if (policy.owner.finish == null) return .ended;
        if (try native.foreground(master.handle) != policy.owner.pid) return error.ChildIdentityMismatch;
        return .active;
    }
};

test "existing POSIX PTY attaches to its owned child, reads and writes bytes, resizes and detaches" {
    if (comptime !native.supported) return error.SkipZigTest;
    const pair = try Pair.init();
    defer pair.close();
    var child = try Child.start(pair);
    defer child.stop() catch |err| std.log.err("stopping fixture PTY child: {t}", .{err});
    const identity: terminal.Identity = .{ .pid = @intCast(child.pid), .birth = @splat(7) };
    const request: terminal.Request = .{ .id = id, .child = identity, .size = .{ .cols = 80, .rows = 24 } };
    var policy: Policy = .{ .owner = &child };
    var direct: ?pty.DirectLinuxChild = null;
    defer if (direct) |*owned| owned.deinit(io);
    if (comptime builtin.os.tag == .linux) {
        const handle: std.process.Child = .{ .id = child.pid, .thread_handle = {}, .stdin = null, .stdout = null, .stderr = null, .request_resource_usage_statistics = false };
        const unrelated_tty = try Pair.init();
        defer unrelated_tty.close();
        try std.testing.expectError(error.ChildIdentityMismatch, pty.DirectLinuxChild.capture(io, request, unrelated_tty.master, &handle));
        direct = try pty.DirectLinuxChild.capture(io, request, pair.master, &handle);
    }
    const owner: pty.OwnerProof = if (direct) |*owned| owned.proof() else .{ .context = &policy, .check = Policy.prove };
    const authorizer: terminal.Authorizer = .{ .context = &policy, .check = Policy.grant };
    var existing: bun.terminal_pty.Existing = .{ .master = pair.master, .id = id, .child = identity, .owner = owner, .authorizer = authorizer };
    var attachment = try terminal.Attachment.open(allocator, io, existing.driver(), authorizer, request, 16);
    defer _ = attachment.deinit(allocator, io);
    try std.testing.expectError(error.ResourceLimit, terminal.Attachment.open(allocator, io, existing.driver(), authorizer, request, 0));
    var buffer: [32]u8 = undefined;
    try std.testing.expectEqual(.write, (try attachment.next(io, &buffer, .none)).?.control.ready);
    const payload = "\x1b[A\x00";
    try std.testing.expectEqual(payload.len, (try native.write(pair.slave.handle, payload)).bytes);
    try std.testing.expectEqualSlices(u8, payload, (try attachment.next(io, &buffer, .none)).?.bytes);
    try std.testing.expectEqual(.accepted, try attachment.input(allocator, io, .{ .binary = "test" }, .none));
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try std.testing.expect(try native.ready(io, pair.slave.handle, .output, until));
    const received = try native.read(pair.slave.handle, &buffer);
    try std.testing.expectEqualStrings("test", buffer[0..received.bytes]);
    try std.testing.expectEqual(.accepted, try attachment.input(allocator, io, .{ .text = "{\"type\":\"resize\",\"cols\":97,\"rows\":31}" }, .none));
    var size: posix.winsize = undefined;
    try std.testing.expectEqual(.SUCCESS, native.control(pair.slave.handle, posix.T.IOCGWINSZ, @intFromPtr(&size)));
    try std.testing.expectEqual(97, size.col);
    try std.testing.expectEqual(31, size.row);
    try std.testing.expect((try attachment.next(io, &buffer, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(5) } })).? == .pending);
    attachment.disconnect(io);
    try std.testing.expect((try owner.check(owner.context, io, id, identity, pair.master)) == .active);
    try std.testing.expect(!existing.in_use.load(.acquire));

    var replacement = existing;
    replacement.master = pair.slave;
    try std.testing.expectError(error.InvalidSession, terminal.Attachment.open(allocator, io, replacement.driver(), authorizer, request, 0));

    var output_view = try terminal.Attachment.open(allocator, io, existing.driver(), authorizer, request, 0);
    defer _ = output_view.deinit(allocator, io);
    _ = try output_view.next(io, &buffer, .none);
    policy.current = .read;
    try std.testing.expectEqual(.dropped, try output_view.input(allocator, io, .{ .binary = "muted" }, .none));

    var checking: Io.Event = .unset;
    policy.checking = &checking;
    var task = try io.concurrent(terminal.Attachment.next, .{ &output_view, io, &buffer, @as(Io.Timeout, .none) });
    defer _ = task.cancel(io) catch |err| cleanup: {
        if (err != error.Canceled) std.log.err("closing PTY fixture: {t}", .{err});
        break :cleanup null;
    };
    try checking.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(1) } });
    try std.testing.expectError(error.Canceled, task.cancel(io));
    try std.testing.expect(!existing.in_use.load(.acquire));
    try std.testing.expect((try owner.check(owner.context, io, id, identity, pair.master)) == .active);
}

test "terminal multiplexer keeps one attached POSIX PTY and independent viewer offsets" {
    if (comptime !native.supported) return error.SkipZigTest;
    const mux = terminal.multiplexer;
    const pair = try Pair.init();
    defer pair.close();
    var child = try Child.start(pair);
    defer child.stop() catch |err| std.log.err("stopping fixture PTY child: {t}", .{err});
    const identity: terminal.Identity = .{ .pid = @intCast(child.pid), .birth = @splat(7) };
    const request: terminal.Request = .{ .id = id, .child = identity, .size = .{ .cols = 80, .rows = 24 } };
    var policy: Policy = .{ .owner = &child };
    const authorizer: terminal.Authorizer = .{ .context = &policy, .check = Policy.grant };
    var existing: pty.Existing = .{
        .master = pair.master,
        .id = id,
        .child = identity,
        .owner = .{ .context = &policy, .check = Policy.prove },
        .authorizer = authorizer,
    };
    const principal: mux.Principal = @splat(0x53);
    var hub = try mux.Session.init(allocator, io, existing.driver(), authorizer, request, .{ .principal = principal, .incarnation = @splat(0x50) }, .{ .capacity = 8 });
    defer _ = hub.deinit(io) catch unreachable;
    const first = try hub.attach(io, id, .{ .principal = principal, .authorizer = authorizer }, .beginning);
    defer hub.detach(io, first);
    const second = try hub.attach(io, id, .{ .principal = @splat(0x23), .authorizer = authorizer }, .beginning);
    defer hub.detach(io, second);
    var buffer: [32]u8 = undefined;
    try std.testing.expectEqual(.write, (try hub.next(io, first, &buffer)).ready.access);
    try std.testing.expectEqual(.read, (try hub.next(io, second, &buffer)).ready.access);
    try std.testing.expectEqual(6, (try native.write(pair.slave.handle, "shared")).bytes);
    try std.testing.expectEqual(6, (try hub.pump(io, &buffer, .none)).output);
    const one = (try hub.next(io, first, buffer[0..2])).output;
    try std.testing.expectEqualStrings("sh", one.bytes);
    const checkpoint = try hub.acknowledge(io, first, one.next);
    hub.detach(io, first);
    try std.testing.expect(existing.in_use.load(.acquire));
    const two = (try hub.next(io, second, &buffer)).output;
    try std.testing.expectEqualStrings("shared", two.bytes);
    _ = try hub.acknowledge(io, second, two.next);
    const resumed = try hub.attach(io, id, .{ .principal = principal, .authorizer = authorizer }, .{ .resume_at = checkpoint });
    defer hub.detach(io, resumed);
    try std.testing.expectEqual(.write, (try hub.next(io, resumed, &buffer)).ready.access);
    const tail = (try hub.next(io, resumed, &buffer)).output;
    try std.testing.expectEqualStrings("ared", tail.bytes);
    _ = try hub.acknowledge(io, resumed, tail.next);
    hub.end(io, .slept);
    try std.testing.expectEqual(.slept, (try hub.next(io, resumed, &buffer)).ended.reason);
    try std.testing.expectEqual(.slept, (try hub.next(io, second, &buffer)).ended.reason);
    try std.testing.expect(!existing.in_use.load(.acquire));
    try std.testing.expect(policy.owner.finish != null);
}

test "terminal WebSocket forwards unmasked server frames over an existing POSIX master" {
    if (comptime !native.supported) return error.SkipZigTest;
    const loopback = @import("terminal_websocket_conformance.zig");
    const pair = try Pair.init();
    defer pair.close();
    var child = try Child.start(pair);
    defer child.stop() catch |err| std.log.err("stopping fixture PTY child: {t}", .{err});
    const identity: terminal.Identity = .{ .pid = @intCast(child.pid), .birth = @splat(7) };
    const request: terminal.Request = .{ .id = id, .child = identity, .size = .{ .cols = 80, .rows = 24 } };
    var policy: Policy = .{ .owner = &child };
    const auth: terminal.Authorizer = .{ .context = &policy, .check = Policy.grant };
    var existing: pty.Existing = .{
        .master = pair.master,
        .id = id,
        .child = identity,
        .owner = .{ .context = &policy, .check = Policy.prove },
        .authorizer = auth,
    };
    var session = try terminal.multiplexer.Session.init(allocator, io, existing.driver(), auth, request, .{
        .principal = @splat(0x42),
        .incarnation = @splat(0x13),
    }, .{});
    defer _ = session.deinit(io) catch unreachable;
    var recorder: loopback.Loopback = .{};
    defer recorder.deinit();
    var connection = try terminal.websocket.Connection.open(allocator, io, &session, recorder.channel(), .{
        .terminal_id = id,
        .admission = .{ .principal = @splat(0x19), .authorizer = auth },
    });
    defer connection.deinit(io);
    try recorder.checkServer(.text, "{\"type\":\"ready\",\"access\":\"read\"}");
    try std.testing.expectEqual(4, (try native.write(pair.slave.handle, "\x00ABC")).bytes);
    var scratch: [32]u8 = undefined;
    try std.testing.expectEqual(4, (try session.pump(io, &scratch, .none)).output);
    _ = try connection.step(io, .none);
    try recorder.checkServer(.binary, "\x00ABC");
    try recorder.feed(.close, "\x03\xe8");
    try std.testing.expectEqual(.closed, try connection.step(io, .none));
    try recorder.checkServer(.close, "\x03\xe8");
    try std.testing.expect(existing.in_use.load(.acquire));
    try std.testing.expect(policy.owner.finish != null);
}

test "terminal host pumps an existing POSIX owner and joins registry scopes before owner release" {
    if (comptime !native.supported) return error.SkipZigTest;
    const gateway = @import("../gateway.zig");
    const registry = gateway.http.terminal_upgrade.registry;
    const host = gateway.http.terminal_upgrade.host;
    const fixtures = @import("../gateway/terminal_host_conformance.zig");
    const Owned = struct {
        binding: registry.Binding,
        child: *Child,
        master: Io.File,
        stops: usize = 0,
        releases: usize = 0,

        fn observe(context: ?*anyopaque, _: Io, selected: registry.Binding) host.Error!registry.OwnerStatus {
            const owned: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
            if (!std.meta.eql(selected, owned.binding)) return error.InvalidTerminalOwner;
            if (owned.child.finish == null) return .lost;
            if (try native.foreground(owned.master.handle) != owned.child.pid) return error.ChildIdentityMismatch;
            return .live;
        }

        fn stop(context: ?*anyopaque, run_io: Io, selected: registry.Binding, _: terminal.EndReason) host.Error!void {
            const owned: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
            if (try observe(context, run_io, selected) != .live) return error.InvalidTerminalOwner;
            owned.child.stop() catch return error.CleanupFailed;
            owned.stops += 1;
        }

        fn release(context: ?*anyopaque, _: std.mem.Allocator, _: Io, selected: registry.Binding) host.Error!void {
            const owned: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
            if (!std.meta.eql(selected, owned.binding) or owned.child.finish != null)
                return error.InvalidTerminalOwner;
            owned.releases += 1;
        }
    };

    const pair = try Pair.init();
    defer pair.close();
    var child = try Child.start(pair);
    defer child.stop() catch |err| std.log.err("stopping fixture PTY child: {t}", .{err});
    const identity: terminal.Identity = .{ .pid = @intCast(child.pid), .birth = @splat(7) };
    const request: terminal.Request = .{ .id = id, .child = identity, .size = .{ .cols = 80, .rows = 24 } };
    var policy: Policy = .{ .owner = &child };
    const auth: terminal.Authorizer = .{ .context = &policy, .check = Policy.grant };
    var existing: pty.Existing = .{
        .master = pair.master,
        .id = id,
        .child = identity,
        .owner = .{ .context = &policy, .check = Policy.prove },
        .authorizer = auth,
    };
    var authority: fixtures.Authority = .{};
    const owner: terminal.multiplexer.Owner = .{ .principal = authority.principal, .incarnation = @splat(0x28) };
    var session = try terminal.multiplexer.Session.init(allocator, io, existing.driver(), auth, request, owner, .{});
    defer _ = session.deinit(io) catch unreachable;
    var runtime = try host.Runtime.init(allocator, authority.auth(), authority.clock(), .{ .registry = .{ .role_fresh_ms = 60_000 } });
    defer runtime.deinit(io) catch unreachable;
    var owned: Owned = .{
        .child = &child,
        .master = pair.master,
        .binding = .{
            .terminal_id = id,
            .namespace = .{ .branch = "262ee3a0-2d21-4c25-9ca5-aa356a738d0f".* },
            .owner = owner.principal,
            .machine_generation = 7,
            .incarnation = owner.incarnation,
            .child = identity,
        },
    };
    _ = try runtime.register(io, .{
        .registration = .{
            .binding = owned.binding,
            .session = &session,
            .custody = .{ .context = &owned, .observe = Owned.observe, .stop = Owned.stop },
        },
        .release = .{ .context = &owned, .run = Owned.release },
    });

    const viewer = (try fixtures.attach(&runtime, id)).admitted;
    var released = false;
    defer if (!released) fixtures.release(viewer);
    const view = try session.attach(io, id, viewer.viewer, .beginning);
    defer session.detach(io, view);
    var scratch: [32]u8 = undefined;
    try std.testing.expectEqual(.write, (try session.next(io, view, &scratch)).ready.access);
    try std.testing.expectEqual(3, (try native.write(pair.slave.handle, "pty")).bytes);
    try std.testing.expectEqual(3, (try runtime.step(io, &scratch)).owner.?.progress.output);
    const output = (try session.next(io, view, &scratch)).output;
    try std.testing.expectEqualStrings("pty", output.bytes);
    _ = try session.acknowledge(io, view, output.next);

    try std.testing.expectEqual(.pending, try runtime.shutdown(io, .slept));
    try std.testing.expectEqual(1, owned.stops);
    try std.testing.expectEqual(0, owned.releases);
    try std.testing.expectEqual(.no_access, (try session.next(io, view, &scratch)).close);
    try std.testing.expectError(error.TerminalBusy, runtime.deinit(io));
    fixtures.release(viewer);
    released = true;
    try std.testing.expectEqual(.released, try runtime.shutdown(io, .slept));
    try std.testing.expect(!existing.in_use.load(.acquire));
    try std.testing.expectEqual(1, owned.releases);
}
