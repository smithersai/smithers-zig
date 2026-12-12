const std = @import("std");
const terminal = @import("../platform_node/terminal.zig");
const registry = @import("terminal_registry.zig");
const host = @import("terminal_host.zig");
const route = @import("terminal_upgrade.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const owner: terminal.multiplexer.Owner = .{ .principal = @splat(1), .incarnation = @splat(2) };
const branch = "262ee3a0-2d21-4c25-9ca5-aa356a738d0f".*;
const id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*;
const options: host.Options = .{ .registry = .{ .role_fresh_ms = 60_000 } };

pub const Authority = struct {
    time: u64 = 100,
    count: usize = 0,
    principal: terminal.multiplexer.Principal = owner.principal,
    access: registry.BranchAccess = .edit,

    pub fn auth(authority: *Authority) registry.Auth {
        return .{ .context = authority, .authenticate = authenticate, .check = check };
    }

    pub fn clock(authority: *Authority) registry.Clock {
        return .{ .context = authority, .now = now };
    }

    fn authenticate(context: ?*anyopaque, _: Allocator, _: Io, credentials: route.Credentials, _: u64) registry.AuthError!?registry.Actor {
        const self: *Authority = @ptrCast(@alignCast(context orelse return null));
        if (!std.mem.eql(u8, credentials.authorization orelse "", "Bearer inert-host-fixture")) return null;
        return .{ .principal = self.principal, .session = @splat(3) };
    }

    fn check(context: ?*anyopaque, _: Io, actor: registry.Actor, selected: registry.Binding, _: u64) registry.AuthError!registry.AuthorityVerdict {
        const self: *Authority = @ptrCast(@alignCast(context orelse return .unavailable));
        self.count += 1;
        return .{ .allowed = .{
            .actor = actor,
            .binding = selected,
            .member_or_above = true,
            .access = self.access,
            .server_now_ms = self.time + 6_000,
            .session_expires_ms = 200_000,
            .role_verified_ms = self.time + 6_000,
        } };
    }

    fn now(context: ?*anyopaque, _: Io) u64 {
        const self: *Authority = @ptrCast(@alignCast(context.?));
        return self.time;
    }
};

const Driver = struct {
    request: terminal.Request = .{ .id = id, .child = .{ .pid = 51, .birth = @splat(4) }, .size = .{ .cols = 80, .rows = 24 } },
    data: ?[]const u8 = null,
    ended: bool = false,
    stops: usize = 0,
    releases: usize = 0,
    fail_stop: bool = false,
    fail_release: bool = false,
    detaches: usize = 0,

    fn begin(self: *Driver) !terminal.multiplexer.Session {
        return terminal.multiplexer.Session.init(allocator, io, .{ .context = self, .open = open }, .{ .context = null, .check = grant }, self.request, owner, .{});
    }

    fn binding(self: Driver) registry.Binding {
        return .{
            .terminal_id = self.request.id,
            .namespace = .{ .branch = branch },
            .owner = owner.principal,
            .machine_generation = 5,
            .incarnation = owner.incarnation,
            .child = self.request.child,
        };
    }

    fn owned(self: *Driver, session: *terminal.multiplexer.Session) host.Owned {
        return .{
            .registration = .{
                .binding = self.binding(),
                .session = session,
                .custody = .{ .context = self, .observe = observe, .stop = stop },
            },
            .release = .{ .context = self, .run = releaseResources },
        };
    }

    fn observe(context: ?*anyopaque, _: Io, selected: registry.Binding) host.Error!registry.OwnerStatus {
        const self: *Driver = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
        if (!std.meta.eql(self.binding(), selected)) return error.InvalidTerminalOwner;
        return if (self.ended) .lost else .live;
    }

    fn stop(context: ?*anyopaque, _: Io, selected: registry.Binding, _: terminal.EndReason) host.Error!void {
        const self: *Driver = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
        if (!std.meta.eql(self.binding(), selected)) return error.InvalidTerminalOwner;
        self.stops += 1;
        if (self.fail_stop) return error.CleanupFailed;
        self.ended = true;
    }

    fn releaseResources(context: ?*anyopaque, _: Allocator, _: Io, selected: registry.Binding) host.Error!void {
        const self: *Driver = @ptrCast(@alignCast(context orelse return error.InvalidTerminalOwner));
        if (!std.meta.eql(self.binding(), selected) or !self.ended) return error.InvalidTerminalOwner;
        self.releases += 1;
        if (self.fail_release) return error.CleanupFailed;
    }

    fn grant(_: ?*anyopaque, _: Io, _: terminal.SessionId, _: terminal.Identity) terminal.Error!terminal.Grant {
        return .{ .write = @splat(7) };
    }

    fn open(context: ?*anyopaque, _: Allocator, _: Io, selected: terminal.Request, _: terminal.Access) terminal.Error!terminal.Handle {
        const self: *Driver = @ptrCast(@alignCast(context orelse return error.InvalidSession));
        if (!std.meta.eql(self.request, selected)) return error.InvalidSession;
        return .{
            .context = self,
            .identity = selected.child,
            .verify = verify,
            .read = read,
            .write = write,
            .resize = resize,
            .detach = detach,
        };
    }

    fn verify(context: *anyopaque, _: Io, selected: terminal.SessionId, child: terminal.Identity) terminal.Error!bool {
        const self: *Driver = @ptrCast(@alignCast(context));
        return std.mem.eql(u8, &self.request.id, &selected) and std.meta.eql(child, self.request.child);
    }

    fn read(context: *anyopaque, _: Io, output: []u8, _: Io.Timeout) terminal.Error!terminal.Read {
        const self: *Driver = @ptrCast(@alignCast(context));
        if (self.data) |bytes| {
            if (bytes.len > output.len) return error.DriverFailed;
            @memcpy(output[0..bytes.len], bytes);
            self.data = null;
            return .{ .bytes = bytes.len };
        }
        return if (self.ended) .{ .ended = .closed } else .pending;
    }

    fn write(_: *anyopaque, _: Io, _: terminal.Lease, _: []const u8, _: Io.Timeout) terminal.Error!void {}

    fn resize(_: *anyopaque, _: Io, _: terminal.Lease, _: terminal.Size, _: Io.Timeout) terminal.Error!void {}

    fn detach(context: *anyopaque, _: Io) terminal.Error!void {
        const self: *Driver = @ptrCast(@alignCast(context));
        self.detaches += 1;
    }
};

pub fn attach(runtime: *host.Runtime, terminal_id: terminal.SessionId) !route.Decision {
    const endpoint = runtime.endpoint();
    return endpoint.admit(endpoint.context, allocator, io, .{
        .terminal_id = terminal_id,
        .authorization = "Bearer inert-host-fixture",
        .cookie = null,
    });
}

pub fn release(admission: route.Admitted) void {
    const drop = admission.release.?;
    drop.run(drop.context, io);
}

test "terminal host pumps without viewers, renews scopes and drains natural exit before release" {
    var authority: Authority = .{};
    var runtime = try host.Runtime.init(allocator, authority.auth(), authority.clock(), options);
    defer runtime.deinit(io) catch unreachable;
    var driver: Driver = .{ .data = "retained" };
    var session = try driver.begin();
    defer _ = session.deinit(io) catch unreachable;
    try std.testing.expect((try runtime.register(io, driver.owned(&session))) == .registered);
    try std.testing.expectEqual(id, (try runtime.register(io, driver.owned(&session))).existing);
    const selected = driver.binding();
    var scratch: [64]u8 = undefined;
    try std.testing.expectEqual(8, (try runtime.step(io, &scratch)).owner.?.progress.output);

    const viewer = (try attach(&runtime, id)).admitted;
    var released = false;
    defer if (!released) release(viewer);
    const token = try session.attach(io, id, viewer.viewer, .beginning);
    defer session.detach(io, token);
    try std.testing.expectEqual(.write, (try session.next(io, token, &scratch)).ready.access);
    authority.time = 50_100;
    try std.testing.expectEqual(1, (try runtime.step(io, &scratch)).renewals);
    try std.testing.expectEqual(2, authority.count);

    driver.ended = true;
    try std.testing.expectEqual(.closed, (try runtime.step(io, &scratch)).owner.?.progress.ended.reason);
    try std.testing.expectEqual(.draining, try runtime.state(selected));
    try std.testing.expect((try attach(&runtime, id)) == .inactive);
    try std.testing.expect((try runtime.step(io, &scratch)).owner.?.progress == .pending);
    try std.testing.expectEqual(0, driver.stops);
    const output = (try session.next(io, token, &scratch)).output;
    try std.testing.expectEqualStrings("retained", output.bytes);
    _ = try session.acknowledge(io, token, output.next);
    try std.testing.expectEqual(.closed, (try session.next(io, token, &scratch)).ended.reason);
    release(viewer);
    released = true;
    authority.time += options.retry_ms;
    try std.testing.expect((try runtime.step(io, &scratch)).owner.?.progress == .released);
    try std.testing.expectEqual(1, driver.stops);
    try std.testing.expectEqual(1, driver.releases);
    try std.testing.expectEqual(1, driver.detaches);
}

test "terminal host retires exactly once, waits for viewer joins and retries isolated release failures" {
    var authority: Authority = .{};
    var runtime = try host.Runtime.init(allocator, authority.auth(), authority.clock(), options);
    defer runtime.deinit(io) catch unreachable;
    var driver: Driver = .{ .fail_stop = true };
    var session = try driver.begin();
    defer _ = session.deinit(io) catch unreachable;
    _ = try runtime.register(io, driver.owned(&session));
    const selected = driver.binding();
    const viewer = (try attach(&runtime, id)).admitted;
    var released = false;
    defer if (!released) release(viewer);
    const token = try session.attach(io, id, viewer.viewer, .beginning);
    defer session.detach(io, token);
    var other = selected;
    other.child.birth[0] = 55;
    try std.testing.expectError(error.InvalidTerminalOwner, runtime.retire(io, other, .slept));
    try std.testing.expectError(error.TimedOut, runtime.shutdownAndJoin(io, .slept, .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(-1) })));
    try std.testing.expectEqual(.stopping, try runtime.state(selected));
    try std.testing.expectEqual(0, driver.stops);
    try std.testing.expectError(error.CleanupFailed, runtime.shutdown(io, .slept));
    try std.testing.expectEqual(.stopping, try runtime.state(selected));
    try std.testing.expect((try attach(&runtime, id)) == .unavailable);
    try std.testing.expectError(error.TerminalBusy, runtime.deinit(io));

    var scratch: [16]u8 = undefined;
    try std.testing.expectEqual(.no_access, (try session.next(io, token, &scratch)).close);
    try std.testing.expect((try runtime.step(io, &scratch)).owner.?.progress == .pending);
    try std.testing.expectEqual(1, driver.stops);
    driver.fail_stop = false;
    authority.time += options.retry_ms;
    try std.testing.expect((try runtime.step(io, &scratch)).owner.?.progress == .pending);
    try std.testing.expectEqual(.awaiting_viewers, try runtime.state(selected));
    try std.testing.expectEqual(0, driver.releases);
    release(viewer);
    released = true;
    driver.fail_release = true;
    authority.time += options.retry_ms;
    try std.testing.expectError(error.CleanupFailed, runtime.step(io, &scratch));
    try std.testing.expectEqual(.releasing, try runtime.state(selected));
    try std.testing.expectError(error.TerminalBusy, runtime.register(io, driver.owned(&session)));
    driver.fail_release = false;
    authority.time += options.retry_ms;
    try std.testing.expect((try runtime.step(io, &scratch)).owner.?.progress == .released);
    try std.testing.expectEqual(2, driver.stops);
    try std.testing.expectEqual(2, driver.releases);
    try std.testing.expectEqual(.released, try runtime.shutdown(io, .slept));
}

test "terminal host shutdown closes active loopback routes and awaits their viewer release" {
    const gateway = @import("../gateway.zig");
    if (comptime !@import("terminal_upgrade_socket.zig").supported) return error.SkipZigTest;
    const Mount = struct {
        fn dispatch(_: ?*anyopaque, _: Allocator, _: Io, _: gateway.Routed, _: gateway.Listener) !void {
            return error.UnexpectedDispatch;
        }
    };

    var authority: Authority = .{};
    var runtime = try host.Runtime.init(allocator, authority.auth(), authority.clock(), options);
    defer runtime.deinit(io) catch unreachable;
    var driver: Driver = .{};
    var session = try driver.begin();
    defer _ = session.deinit(io) catch unreachable;
    _ = try runtime.register(io, driver.owned(&session));
    const instance = (try gateway.Gateway.init(.{ .port = 0 }, .{
        .workspace_hash = "terminal-host",
        .gateway_id = "fixture",
        .protocol_version = "1",
        .version = "1.0.0",
    }, .{ .context = null, .dispatch = Mount.dispatch })).ready;
    var server = (try gateway.http.Server.listen(io, instance, .{ .request_timeout = .fromSeconds(4), .terminal = runtime.endpoint() })).ready;
    defer server.close(io);
    var worker = try io.concurrent(gateway.http.Server.serveOne, .{ &server, allocator, io });
    defer _ = worker.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("collecting terminal host fixture: {t}", .{err});
    };
    const stream = try server.address().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var write_buf: [512]u8 = undefined;
    var output = stream.writer(io, &write_buf);
    try output.interface.writeAll("GET /api/terminals/" ++ id ++ " HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\n" ++
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Authorization: Bearer inert-host-fixture\r\n\r\n");
    try output.interface.flush();
    var read_buf: [512]u8 = undefined;
    var input = stream.reader(io, &read_buf);
    var head: [512]u8 = undefined;
    var count: usize = 0;
    while (count < head.len) {
        head[count] = try input.interface.takeByte();
        count += 1;
        if (count >= 4 and std.mem.eql(u8, head[count - 4 .. count], "\r\n\r\n")) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, head[0..count], "HTTP/1.1 101"));
    try std.testing.expectEqual(0x81, try input.interface.takeByte());
    const ready = try input.interface.takeByte();
    var frame: [128]u8 = undefined;
    if (ready > frame.len) return error.TestUnexpectedResult;
    try input.interface.readSliceAll(frame[0..ready]);
    try std.testing.expectEqualStrings("{\"type\":\"ready\",\"access\":\"write\"}", frame[0..ready]);

    try runtime.shutdownAndJoin(io, .slept, .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    try std.testing.expectEqual(0x88, try input.interface.takeByte());
    try std.testing.expectEqual(2, try input.interface.takeByte());
    try input.interface.readSliceAll(frame[0..2]);
    try std.testing.expectEqual(1008, std.mem.readInt(u16, frame[0..2], .big));
    try worker.await(io);
    try std.testing.expectEqual(1, driver.stops);
    try std.testing.expectEqual(1, driver.releases);
    try std.testing.expect((try attach(&runtime, id)) == .unavailable);
}
