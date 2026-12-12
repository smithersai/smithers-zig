const std = @import("std");
const gateway = @import("../gateway.zig");
const http = @import("http.zig");
const upgrade = @import("terminal_upgrade.zig");
const native = @import("terminal_upgrade_socket.zig");
const api = @import("terminal_registry.zig");
const terminal = @import("../platform_node/terminal.zig");
const mux = terminal.multiplexer;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const owner: mux.Owner = .{ .principal = @splat(7), .incarnation = @splat(8) };
const watcher: mux.Principal = @splat(0x43);
const terminal_id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*;
const branch = "262ee3a0-2d21-4c25-9ca5-aa356a738d0f".*;
const request: terminal.Request = .{ .id = terminal_id, .child = .{ .pid = 281, .birth = @splat(0x17) }, .size = .{ .cols = 80, .rows = 24 } };
const binding: api.Binding = .{
    .terminal_id = terminal_id,
    .namespace = .{ .branch = branch },
    .owner = owner.principal,
    .machine_generation = 5,
    .incarnation = owner.incarnation,
    .child = request.child,
};

const Fixture = struct {
    clock_ms: std.atomic.Value(u64) = .init(1000),
    session_expires: u64 = 161_000,
    access: api.BranchAccess = .edit,
    member: bool = true,
    role_old: bool = false,
    wrong_evidence: bool = false,
    actor_run: ?api.RunId = null,
    verify_calls: usize = 0,
    stop_calls: usize = 0,
    detached: usize = 0,
    data: ?[]const u8 = null,
    stop_fails: bool = false,
    target: api.Binding = binding,
    invalidate: ?*api.Registry = null,

    fn start(self: *Fixture) !mux.Session {
        return mux.Session.init(allocator, io, .{ .context = self, .open = open }, .{ .context = null, .check = bridge }, request, owner, .{});
    }

    fn registry(self: *Fixture) !api.Registry {
        return api.Registry.init(allocator, .{ .context = self, .authenticate = authenticate, .check = verify }, .{
            .context = self,
            .now = now,
        }, .{ .role_fresh_ms = 10_000 });
    }

    fn registration(self: *Fixture, session: *mux.Session) api.Registration {
        return .{ .binding = self.target, .session = session, .custody = .{ .context = self, .observe = observe, .stop = stop } };
    }

    fn now(context: ?*anyopaque, _: Io) u64 {
        return from(context).clock_ms.load(.acquire);
    }

    fn authenticate(context: ?*anyopaque, _: Allocator, _: Io, credentials: upgrade.Credentials, _: u64) api.AuthError!?api.Actor {
        const self = from(context);
        const secret = credentials.authorization orelse return null;
        if (std.mem.eql(u8, secret, "Bearer fixture-owner"))
            return .{ .principal = owner.principal, .session = @splat(0x22), .alias = @splat(0x44), .run = self.actor_run };
        if (std.mem.eql(u8, secret, "Bearer fixture-watcher"))
            return .{ .principal = watcher, .session = @splat(0x23), .run = self.actor_run };
        return null;
    }

    fn verify(context: ?*anyopaque, run_io: Io, actor: api.Actor, target: api.Binding, deadline: u64) api.AuthError!api.AuthorityVerdict {
        const self = from(context);
        self.verify_calls += 1;
        const elapsed = self.clock_ms.load(.acquire);
        if (deadline <= elapsed) return .unavailable;
        if (self.invalidate) |active| {
            _ = active.revokeViewers(run_io, .{ .branch = target.namespace.branch, .principal = actor.principal }, .revoked) catch return .unavailable;
            self.invalidate = null;
        }
        const server_now = elapsed + 100_000;
        var proved = target;
        if (self.wrong_evidence) proved.machine_generation += 1;
        return .{ .allowed = .{
            .actor = actor,
            .binding = proved,
            .member_or_above = self.member,
            .access = self.access,
            .server_now_ms = server_now,
            .session_expires_ms = self.session_expires,
            .role_verified_ms = if (self.role_old) server_now - 10_001 else server_now,
        } };
    }

    fn observe(context: ?*anyopaque, _: Io, target: api.Binding) api.Error!api.OwnerStatus {
        return if (std.meta.eql(from(context).target, target)) .live else error.InvalidTerminalOwner;
    }

    fn stop(context: ?*anyopaque, _: Io, target: api.Binding, _: terminal.EndReason) api.Error!void {
        const self = from(context);
        if (!std.meta.eql(self.target, target)) return error.InvalidTerminalOwner;
        self.stop_calls += 1;
        if (self.stop_fails) return error.CleanupFailed;
    }

    fn from(context: ?*anyopaque) *Fixture {
        return @ptrCast(@alignCast(context.?));
    }

    fn bridge(_: ?*anyopaque, _: Io, _: terminal.SessionId, _: terminal.Identity) terminal.Error!terminal.Grant {
        return .{ .write = @splat(0x71) };
    }

    fn open(context: ?*anyopaque, _: Allocator, _: Io, selected: terminal.Request, _: terminal.Access) terminal.Error!terminal.Handle {
        if (!std.meta.eql(request, selected)) return error.InvalidSession;
        return .{
            .context = context orelse return error.InvalidSession,
            .identity = selected.child,
            .verify = verifyDriver,
            .read = read,
            .write = write,
            .resize = resize,
            .detach = detach,
        };
    }

    fn verifyDriver(_: *anyopaque, _: Io, id: terminal.SessionId, identity: terminal.Identity) terminal.Error!bool {
        return std.mem.eql(u8, &id, &terminal_id) and std.meta.eql(identity, request.child);
    }

    fn read(context: *anyopaque, _: Io, output: []u8, _: Io.Timeout) terminal.Error!terminal.Read {
        const self: *Fixture = @ptrCast(@alignCast(context));
        const bytes = self.data orelse return .pending;
        if (bytes.len > output.len) return error.DriverFailed;
        @memcpy(output[0..bytes.len], bytes);
        self.data = null;
        return .{ .bytes = bytes.len };
    }

    fn write(_: *anyopaque, _: Io, _: terminal.Lease, _: []const u8, _: Io.Timeout) terminal.Error!void {}

    fn resize(_: *anyopaque, _: Io, _: terminal.Lease, _: terminal.Size, _: Io.Timeout) terminal.Error!void {}

    fn detach(context: *anyopaque, _: Io) terminal.Error!void {
        const self: *Fixture = @ptrCast(@alignCast(context));
        self.detached += 1;
    }

    fn dispatch(_: ?*anyopaque, _: Allocator, _: Io, _: gateway.Routed, _: gateway.Listener) !void {
        return error.UnexpectedDispatch;
    }
};

fn admit(registry: *api.Registry, authorization: ?[]const u8) !upgrade.Decision {
    const endpoint = registry.endpoint();
    return endpoint.admit(endpoint.context, allocator, io, .{
        .terminal_id = terminal_id,
        .authorization = authorization,
        .cookie = null,
    });
}

fn permit(admitted: upgrade.Admitted) !terminal.Grant {
    return admitted.viewer.authorizer.check(admitted.viewer.authorizer.context, io, terminal_id, request.child);
}

fn release(admitted: upgrade.Admitted) void {
    const drop = admitted.release.?;
    drop.run(drop.context, io);
}

test "terminal registry admits exact branch and run identity and preserves owner-only write" {
    var fixture: Fixture = .{};
    const run = try api.RunId.init("run-terminal-1");
    fixture.target.namespace.run = run;
    var session = try fixture.start();
    defer _ = session.deinit(io) catch unreachable;
    var registry = try fixture.registry();
    defer registry.deinit(io) catch unreachable;
    try std.testing.expect((try registry.register(io, fixture.registration(&session))) == .registered);
    defer registry.remove(io, fixture.target) catch unreachable;
    defer registry.retire(io, fixture.target, .closed) catch unreachable;
    try std.testing.expectEqual(terminal_id, (try registry.register(io, fixture.registration(&session))).existing);
    try std.testing.expect((try admit(&registry, null)) == .unauthenticated);

    fixture.actor_run = try api.RunId.init("run-terminal-2");
    try std.testing.expect((try admit(&registry, "Bearer fixture-owner")) == .forbidden);
    try std.testing.expectEqual(0, fixture.verify_calls);
    fixture.actor_run = null;
    const read_only = (try admit(&registry, "Bearer fixture-owner")).admitted;
    defer release(read_only);
    try std.testing.expectEqual(.read, try permit(read_only));

    fixture.actor_run = run;
    const writing = (try admit(&registry, "Bearer fixture-owner")).admitted;
    defer release(writing);
    try std.testing.expect((try permit(writing)) == .write);
    const watching = (try admit(&registry, "Bearer fixture-watcher")).admitted;
    defer release(watching);
    try std.testing.expectEqual(.read, try permit(watching));

    fixture.wrong_evidence = true;
    try std.testing.expect((try admit(&registry, "Bearer fixture-owner")) == .forbidden);
    fixture.wrong_evidence = false;
    fixture.member = false;
    try std.testing.expect((try admit(&registry, "Bearer fixture-owner")) == .forbidden);
    fixture.member = true;
    fixture.role_old = true;
    try std.testing.expect((try admit(&registry, "Bearer fixture-owner")) == .unavailable);

    var wrong = fixture.target;
    wrong.namespace.run = try api.RunId.init("run-terminal-3");
    try std.testing.expectError(error.InvalidTerminalOwner, registry.retire(io, wrong, .closed));
    try std.testing.expectEqual(0, fixture.stop_calls);
}

test "terminal registry anchors socket lease renewal to authority time and closes stale access" {
    var fixture: Fixture = .{ .session_expires = 291_000 };
    var session = try fixture.start();
    defer _ = session.deinit(io) catch unreachable;
    var registry = try fixture.registry();
    defer registry.deinit(io) catch unreachable;
    _ = try registry.register(io, fixture.registration(&session));
    defer registry.remove(io, binding) catch unreachable;
    defer registry.retire(io, binding, .closed) catch unreachable;
    const owned = (try admit(&registry, "Bearer fixture-owner")).admitted;
    defer release(owned);
    const initial = (try permit(owned)).write;
    try std.testing.expectEqual(@as(?u64, 51_000), try registry.nextRenewalAt(io));

    fixture.clock_ms.store(51_000, .release);
    try std.testing.expectEqual(1, try registry.renewDue(io, 2));
    try std.testing.expectEqual(initial, (try permit(owned)).write);

    fixture.access = .read;
    fixture.clock_ms.store(101_000, .release);
    try std.testing.expectEqual(1, try registry.renewDue(io, 2));
    try std.testing.expectError(error.TerminalViewerAccessChanged, permit(owned));
    try std.testing.expectEqual(null, try registry.nextRenewalAt(io));

    fixture.session_expires = 201_010;
    const short = (try admit(&registry, "Bearer fixture-owner")).admitted;
    defer release(short);
    try std.testing.expectEqual(.read, try permit(short));
    fixture.clock_ms.store(101_010, .release);
    try std.testing.expectError(error.TerminalViewerSessionEnded, permit(short));
    try std.testing.expectEqual(1, try registry.renewDue(io, 3));
    try std.testing.expectError(error.TerminalViewerSessionEnded, permit(short));
}

test "terminal registry fences in-flight admissions and retains exact owner for cleanup retry" {
    var fixture: Fixture = .{};
    var session = try fixture.start();
    defer _ = session.deinit(io) catch unreachable;
    var registry = try fixture.registry();
    defer registry.deinit(io) catch unreachable;
    _ = try registry.register(io, fixture.registration(&session));
    fixture.invalidate = &registry;
    try std.testing.expect((try admit(&registry, "Bearer fixture-owner")) == .forbidden);
    const acquired = (try admit(&registry, "Bearer fixture-owner")).admitted;
    try std.testing.expect((try permit(acquired)) == .write);
    var exact: api.ViewScope = .{ .branch = branch, .credential = .{ .session = @splat(0x22), .alias = @splat(0x02) } };
    try std.testing.expectEqual(0, try registry.revokeViewers(io, exact, .revoked));
    try std.testing.expect((try permit(acquired)) == .write);
    exact.credential.?.alias = @splat(0x44);
    try std.testing.expectEqual(1, try registry.revokeViewers(io, exact, .revoked));
    try std.testing.expectError(error.PermissionDenied, session.attach(io, terminal_id, acquired.viewer, .live));

    const watcher_view = (try admit(&registry, "Bearer fixture-watcher")).admitted;
    fixture.stop_fails = true;
    try std.testing.expectError(error.CleanupFailed, registry.retire(io, binding, .revoked));
    try std.testing.expectEqual(.deny, try permit(watcher_view));
    try std.testing.expectError(error.TerminalBusy, registry.remove(io, binding));
    try std.testing.expect((try admit(&registry, "Bearer fixture-watcher")) == .inactive);
    fixture.stop_fails = false;
    try registry.retire(io, binding, .revoked);
    try registry.retire(io, binding, .revoked);
    try std.testing.expectEqual(2, fixture.stop_calls);
    try std.testing.expectEqual(1, fixture.detached);
    try std.testing.expectError(error.TerminalBusy, registry.remove(io, binding));
    release(watcher_view);
    release(acquired);
    try registry.remove(io, binding);
    try std.testing.expect((try admit(&registry, "Bearer fixture-watcher")) == .not_found);
}

test "terminal registry wire closes exact revoked expired and changed loopback viewers" {
    if (comptime !native.supported) return error.SkipZigTest;
    for ([_]api.Revocation{ .revoked, .session_ended, .changed, .unverified }) |verdict| {
        var fixture: Fixture = .{};
        var session = try fixture.start();
        defer _ = session.deinit(io) catch unreachable;
        var registry = try fixture.registry();
        defer registry.deinit(io) catch unreachable;
        _ = try registry.register(io, fixture.registration(&session));
        defer registry.remove(io, binding) catch unreachable;
        defer registry.retire(io, binding, .closed) catch unreachable;

        const host = (try gateway.Gateway.init(.{ .port = 0 }, .{
            .workspace_hash = "fixture",
            .gateway_id = "terminal-registry",
            .protocol_version = "1",
            .version = "1.0.0",
        }, .{ .context = null, .dispatch = Fixture.dispatch })).ready;
        var server = (try http.Server.listen(io, host, .{ .request_timeout = .fromSeconds(4), .terminal = registry.endpoint() })).ready;
        defer server.close(io);
        var task = try io.concurrent(http.Server.serveOne, .{ &server, allocator, io });
        defer _ = task.cancel(io) catch |err| {
            if (err != error.Canceled) std.log.err("terminal registry fixture cleanup: {t}", .{err});
        };
        const socket = try server.address().connect(io, .{ .mode = .stream });
        defer socket.close(io);
        try sendUpgrade(socket);
        var read_buf: [512]u8 = undefined;
        var input = socket.reader(io, &read_buf);
        try receiveReady(&input.interface);

        const status: u16 = switch (verdict) {
            .session_ended => ended: {
                fixture.clock_ms.store(61_000, .release);
                break :ended 4401;
            },
            .revoked, .changed, .unverified => revoked: {
                try std.testing.expectEqual(1, try registry.revokeViewers(io, .{ .branch = branch, .principal = owner.principal }, verdict));
                break :revoked if (verdict == .revoked) 1008 else 1012;
            },
        };
        try receiveClose(&input.interface, status);
        try task.await(io);
        try std.testing.expectEqual(0, fixture.stop_calls);
    }
}

const pty = @import("../platform_node/terminal_pty.zig");
const filesystem = @import("../platform_node/filesystem.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const ledger = @import("../platform_node/process_ledger.zig");

const NativeGrants = struct {
    fn proc(_: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {}

    fn tty(_: ?*anyopaque, _: Allocator, _: Io, selected: pty.creation.Request) terminal.Error!void {
        if (!std.mem.eql(u8, &selected.id, &terminal_id)) return error.PermissionDenied;
    }

    fn birth(_: ?*anyopaque, _: Allocator, _: Io, _: *const std.process.Child) ledger.Error!ledger.Birth {
        return @splat(0x1c);
    }
};

test "terminal registry revokes a loopback viewer and reaps its exact native Linux owner" {
    if (comptime !pty.launch.supported) return error.SkipZigTest;
    if (std.os.linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var physical: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &physical);
    var root = try filesystem.LocalFileSystem.init(allocator, io, physical[0..length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try .init(.@"*", "**")});
    defer ceiling.deinit();
    const auth: terminal.Authorizer = .{ .context = null, .check = Fixture.bridge };
    const argv = &.{"/usr/bin/cat"};
    const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(4) } };
    const child = try pty.launch.prepare(allocator, io, .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = NativeGrants.proc },
        .program = .{ .argv = argv },
        .owner = .{ .context = null, .check = NativeGrants.tty },
        .birth = .{ .context = null, .birth = NativeGrants.birth },
        .viewer = auth,
    }, .{ .id = terminal_id, .size = request.size }, .{ .argv = argv, .timeout = timeout });
    defer child.deinit(io) catch unreachable;
    var terminal_binding = binding;
    terminal_binding.child = child.request().child;
    var native_owner = try api.NativeOwner.init(terminal_binding, child);
    var session = try mux.Session.init(allocator, io, child.driver(), auth, child.request(), owner, .{});
    defer _ = session.deinit(io) catch unreachable;
    try child.activate(io);

    var fixture: Fixture = .{};
    var registry = try fixture.registry();
    defer registry.deinit(io) catch unreachable;
    _ = try registry.register(io, .{ .binding = terminal_binding, .session = &session, .custody = native_owner.port() });
    defer registry.remove(io, terminal_binding) catch unreachable;
    defer registry.retire(io, terminal_binding, .revoked) catch unreachable;
    const host = (try gateway.Gateway.init(.{ .port = 0 }, .{
        .workspace_hash = "fixture",
        .gateway_id = "actual-owner",
        .protocol_version = "1",
        .version = "1.0.0",
    }, .{ .context = null, .dispatch = Fixture.dispatch })).ready;
    var server = (try http.Server.listen(io, host, .{ .request_timeout = .fromSeconds(4), .terminal = registry.endpoint() })).ready;
    defer server.close(io);
    var task = try io.concurrent(http.Server.serveOne, .{ &server, allocator, io });
    defer _ = task.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("terminal owner fixture cleanup: {t}", .{err});
    };
    const socket = try server.address().connect(io, .{ .mode = .stream });
    defer socket.close(io);
    try sendUpgrade(socket);
    var read_buf: [512]u8 = undefined;
    var input = socket.reader(io, &read_buf);
    try receiveReady(&input.interface);
    try registry.retire(io, terminal_binding, .revoked);
    try receiveClose(&input.interface, 1008);
    try task.await(io);
    try std.testing.expect((try child.poll(io)) != null);
    var status: i32 = undefined;
    try std.testing.expectEqual(std.os.linux.E.CHILD, std.os.linux.errno(std.os.linux.waitpid(terminal_binding.child.pid, &status, std.os.linux.W.NOHANG)));
}

fn sendUpgrade(socket: Io.net.Stream) !void {
    var write_buf: [512]u8 = undefined;
    var output = socket.writer(io, &write_buf);
    try output.interface.writeAll("GET /api/terminals/" ++ terminal_id ++ " HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\n" ++
        "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Authorization: Bearer fixture-owner\r\n\r\n");
    try output.interface.flush();
}

fn receiveReady(input: *Io.Reader) !void {
    var head: [512]u8 = undefined;
    var length: usize = 0;
    while (length < head.len) {
        head[length] = try input.takeByte();
        length += 1;
        if (length >= 4 and std.mem.eql(u8, head[length - 4 .. length], "\r\n\r\n")) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, head[0..length], "HTTP/1.1 101"));
    try std.testing.expectEqual(0x81, try input.takeByte());
    const ready_length = try input.takeByte();
    var bytes: [128]u8 = undefined;
    if (ready_length >= bytes.len) return error.TestUnexpectedResult;
    try input.readSliceAll(bytes[0..ready_length]);
    try std.testing.expectEqualStrings("{\"type\":\"ready\",\"access\":\"write\"}", bytes[0..ready_length]);
}

fn receiveClose(input: *Io.Reader, status: u16) !void {
    try std.testing.expectEqual(0x88, try input.takeByte());
    try std.testing.expectEqual(2, try input.takeByte());
    var cut: [2]u8 = undefined;
    try input.readSliceAll(&cut);
    try std.testing.expectEqual(status, std.mem.readInt(u16, &cut, .big));
}

test "terminal registry rechecks actual payload delivery after a lease was acquired" {
    const Loopback = @import("../platform_node/terminal_websocket_conformance.zig").Loopback;
    const Gate = struct {
        registry: *api.Registry,
        source: terminal.Authorizer,
        remaining: ?usize = null,

        fn check(context: ?*anyopaque, run_io: Io, id: terminal.SessionId, actual: terminal.Identity) terminal.Error!terminal.Grant {
            const gate: *@This() = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
            if (gate.remaining) |left| {
                if (left == 1) {
                    _ = gate.registry.revokeViewers(run_io, .{ .branch = branch, .principal = owner.principal }, .revoked) catch return error.PermissionDenied;
                    gate.remaining = null;
                } else gate.remaining = left - 1;
            }
            return gate.source.check(gate.source.context, run_io, id, actual);
        }
    };
    var fixture: Fixture = .{};
    var session = try fixture.start();
    defer _ = session.deinit(io) catch unreachable;
    var registry = try fixture.registry();
    defer registry.deinit(io) catch unreachable;
    _ = try registry.register(io, fixture.registration(&session));
    defer registry.remove(io, binding) catch unreachable;
    defer registry.retire(io, binding, .closed) catch unreachable;
    const acquired = (try admit(&registry, "Bearer fixture-owner")).admitted;
    defer release(acquired);
    var gate: Gate = .{ .registry = &registry, .source = acquired.viewer.authorizer };
    var loop: Loopback = .{};
    defer loop.deinit();
    var connection = try terminal.websocket.Connection.open(allocator, io, acquired.session, loop.channel(), .{
        .terminal_id = terminal_id,
        .admission = .{
            .principal = acquired.viewer.principal,
            .authorizer = .{ .context = &gate, .check = Gate.check },
        },
    });
    defer connection.deinit(io);
    try loop.checkServer(.text, "{\"type\":\"ready\",\"access\":\"write\"}");
    fixture.data = "before revoked";
    var scratch: [32]u8 = undefined;
    try std.testing.expectEqual(14, (try session.pump(io, &scratch, .none)).output);
    // The next two checks bracket capture. The transport's third check must
    // refuse the captured bytes after a concurrent authority change.
    gate.remaining = 3;
    try std.testing.expectEqual(.closed, try connection.step(io, .none));
    try loop.checkServer(.close, "\x03\xf0");
    try std.testing.expectEqual(null, try loop.readServer());
    try std.testing.expectEqual(0, fixture.stop_calls);
}
