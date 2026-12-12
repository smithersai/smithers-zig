const std = @import("std");
const gateway = @import("../gateway.zig");
const http = @import("http.zig");
const route = http.terminal_upgrade;
const terminal = @import("../platform_node/terminal.zig");
const mux = terminal.multiplexer;
const ws = terminal.websocket;
const pty = @import("../platform_node/terminal_pty.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const ledger = @import("../platform_node/process_ledger.zig");
const filesystem = @import("../platform_node/filesystem.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const io = std.testing.io;
const allocator = std.testing.allocator;
const id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*;
const path = "/api/terminals/93fb25d8-da5a-47f1-b212-2fd245a27d5a";
const owner: mux.Owner = .{ .principal = @splat(0x54), .incarnation = @splat(0x62) };
const lease: terminal.Lease = @splat(0x23);
const terminal_request: terminal.Request = .{ .id = id, .child = .{ .pid = 82, .birth = @splat(0x31) }, .size = .{ .cols = 80, .rows = 24 } };
const headers = "Host: localhost\r\nOrigin: http://localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
const credentials = "Cookie: terminal-fixture=owner\r\n";

test {
    _ = @import("terminal_registry_conformance.zig");
    _ = @import("terminal_host_conformance.zig");
    _ = @import("terminal_seat_conformance.zig");
}

const Fixture = struct {
    session: ?*mux.Session = null,
    calls: usize = 0,
    releases: usize = 0,
    data: ?[]const u8 = null,
    detaches: usize = 0,

    fn start(fixture: *Fixture) !mux.Session {
        return mux.Session.init(allocator, io, .{ .context = fixture, .open = open }, .{ .context = null, .check = grant }, terminal_request, owner, .{ .capacity = 8 });
    }

    fn endpoint(fixture: *Fixture) route.Endpoint {
        return .{ .context = fixture, .admit = admit };
    }

    fn admit(context: ?*anyopaque, _: Allocator, _: Io, given: route.Credentials) error{ Canceled, OutOfMemory }!route.Decision {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return .unauthenticated));
        fixture.calls += 1;
        if (given.cookie == null and given.authorization == null) return .unauthenticated;
        const owns = std.mem.eql(u8, given.cookie orelse "", "terminal-fixture=owner");
        if (!owns and !std.mem.eql(u8, given.authorization orelse "", "Bearer inert-read-only")) return .forbidden;
        if (!std.mem.eql(u8, &given.terminal_id, &id)) return .not_found;
        return .{ .admitted = .{
            .session = fixture.session orelse return .lost,
            .viewer = .{
                .principal = if (owns) owner.principal else @splat(0x22),
                .authorizer = .{ .context = null, .check = grant },
            },
            .release = .{ .context = fixture, .run = release },
        } };
    }

    fn release(context: ?*anyopaque, _: Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return));
        fixture.releases += 1;
    }

    fn grant(_: ?*anyopaque, _: Io, name: terminal.SessionId, identity: terminal.Identity) terminal.Error!terminal.Grant {
        if (!std.mem.eql(u8, &name, &id) or identity.pid == 0) return error.PermissionDenied;
        return .{ .write = lease };
    }

    fn open(context: ?*anyopaque, _: Allocator, _: Io, selected: terminal.Request, _: terminal.Access) terminal.Error!terminal.Handle {
        if (!std.meta.eql(selected, terminal_request)) return error.InvalidSession;
        return .{
            .context = context orelse return error.InvalidSession,
            .identity = selected.child,
            .verify = verify,
            .read = read,
            .write = write,
            .resize = resize,
            .detach = detach,
        };
    }

    fn verify(_: *anyopaque, _: Io, selected: terminal.SessionId, child: terminal.Identity) terminal.Error!bool {
        return std.mem.eql(u8, &selected, &id) and std.meta.eql(child, terminal_request.child);
    }

    fn read(context: *anyopaque, _: Io, output: []u8, _: Io.Timeout) terminal.Error!terminal.Read {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        const bytes = fixture.data orelse return .pending;
        if (bytes.len > output.len) return error.DriverFailed;
        @memcpy(output[0..bytes.len], bytes);
        fixture.data = null;
        return .{ .bytes = bytes.len };
    }

    fn write(_: *anyopaque, _: Io, _: terminal.Lease, _: []const u8, _: Io.Timeout) terminal.Error!void {
        return error.PermissionDenied;
    }

    fn resize(_: *anyopaque, _: Io, _: terminal.Lease, _: terminal.Size, _: Io.Timeout) terminal.Error!void {
        return error.PermissionDenied;
    }

    fn detach(context: *anyopaque, _: Io) terminal.Error!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        fixture.detaches += 1;
    }

    fn dispatch(_: ?*anyopaque, _: Allocator, _: Io, _: gateway.Routed, _: gateway.Listener) !void {
        return error.UnexpectedDispatch;
    }
};

fn createServer(fixture: *Fixture) !http.Server {
    const host = (try gateway.Gateway.init(.{ .port = 0 }, .{
        .workspace_hash = "fixture",
        .gateway_id = "native",
        .protocol_version = "1",
        .version = "1.0.0",
    }, .{ .context = null, .dispatch = Fixture.dispatch })).ready;
    return (try http.Server.listen(io, host, .{ .request_timeout = .fromSeconds(5), .terminal = fixture.endpoint() })).ready;
}

fn sendClientFrame(writer: *Io.Writer, opcode: u8, bytes: []const u8) !void {
    if (bytes.len >= 126) return error.TestUnexpectedResult;
    const code = @as(u8, @intCast(bytes.len)) | 0x80;
    const mask = [4]u8{ 0x11, 0xab, 0x20, 0x81 };
    try writer.writeAll(&.{ 0x80 | opcode, code });
    try writer.writeAll(&mask);
    for (bytes, 0..) |byte, index| try writer.writeByte(byte ^ mask[index % 4]);
    try writer.flush();
}

fn readHead(reader: *Io.Reader, output: []u8) ![]const u8 {
    for (output, 0..) |*byte, index| {
        byte.* = try reader.takeByte();
        const length = index + 1;
        if (length >= 4 and std.mem.eql(u8, output[length - 4 .. length], "\r\n\r\n")) return output[0..length];
    }
    return error.TestUnexpectedResult;
}

fn readFrame(reader: *Io.Reader, opcode: u8, output: []u8) ![]const u8 {
    try std.testing.expectEqual(@as(u8, 0x80) | opcode, try reader.takeByte());
    const size = try reader.takeByte();
    const length: usize = switch (size) {
        126 => extended: {
            var bytes: [2]u8 = undefined;
            try reader.readSliceAll(&bytes);
            break :extended std.mem.readInt(u16, &bytes, .big);
        },
        127...255 => return error.TestUnexpectedResult,
        else => size,
    };
    if (length > output.len) return error.TestUnexpectedResult;
    try reader.readSliceAll(output[0..length]);
    return output[0..length];
}

test "terminal HTTP upgrade rejects hosts origins malformed handshakes and unauthorized scopes before 101" {
    if (comptime !@import("terminal_upgrade_socket.zig").supported) return error.SkipZigTest;
    var fixture: Fixture = .{};
    var server = try createServer(&fixture);
    defer server.close(io);
    const cases = [_]struct { payload: []const u8, response: []const u8 }{
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\nHost: attacker.invalid\r\nOrigin: http://attacker.invalid\r\n\r\n", .response = "421" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\nHost: localhost\r\n\r\n", .response = "403" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\nHost: localhost\r\nOrigin: http://elsewhere.invalid\r\n\r\n", .response = "403" },
        .{ .payload = "POST " ++ path ++ " HTTP/1.1\r\n" ++ headers ++ "\r\n", .response = "405" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\n\r\n", .response = "426" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\n" ++ headers ++ "Sec-WebSocket-Key: broken\r\n\r\n", .response = "400" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\n" ++ headers ++ "Content-Length: 1\r\n\r\n", .response = "400" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\n" ++ headers ++ "\r\n", .response = "401" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\n" ++ headers ++ "Authorization: Bearer denied\r\n\r\n", .response = "403" },
        .{ .payload = "GET " ++ path ++ " HTTP/1.1\r\n" ++ headers ++ credentials ++ "\r\n", .response = "410" },
    };
    for (cases) |probe| {
        var server_task = try io.concurrent(http.Server.serveOne, .{ &server, allocator, io });
        defer _ = server_task.cancel(io) catch |err| {
            if (err != error.Canceled) std.log.err("collecting terminal gateway fixture: {t}", .{err});
        };
        const stream = try server.address().connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var write_buffer: [512]u8 = undefined;
        var output = stream.writer(io, &write_buffer);
        try output.interface.writeAll(probe.payload);
        try output.interface.flush();
        var read_buffer: [512]u8 = undefined;
        var input = stream.reader(io, &read_buffer);
        var response: [512]u8 = undefined;
        const head = try readHead(&input.interface, &response);
        try std.testing.expectEqualStrings(probe.response, head["HTTP/1.1 ".len..][0..3]);
        try server_task.await(io);
    }
    try std.testing.expectEqual(3, fixture.calls);
    try std.testing.expectEqual(0, fixture.releases);
}

test "terminal HTTP upgrade negotiates exact resume protocol and preserves prefetched frames" {
    if (comptime !@import("terminal_upgrade_socket.zig").supported) return error.SkipZigTest;
    var fixture: Fixture = .{ .data = "abcd" };
    var session = try fixture.start();
    defer _ = session.deinit(io) catch unreachable;
    fixture.session = &session;
    var scratch: [256]u8 = undefined;
    _ = try session.pump(io, &scratch, .none);
    var server = try createServer(&fixture);
    defer server.close(io);

    const stale: ws.Cursor = .{ .terminal_id = id, .incarnation = @splat(0x19), .offset = 2 };
    {
        var task = try io.concurrent(http.Server.serveOne, .{ &server, allocator, io });
        defer _ = task.cancel(io) catch |err| {
            if (err != error.Canceled) std.log.err("collecting terminal gateway fixture: {t}", .{err});
        };
        const stream = try server.address().connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var write_buffer: [512]u8 = undefined;
        var output = stream.writer(io, &write_buffer);
        try output.interface.print("GET {s}?cursor={s} HTTP/1.1\r\n" ++ headers ++ credentials ++ "Sec-WebSocket-Protocol: smthrs.terminal.v1\r\n\r\n", .{ path, stale.encode() });
        try output.interface.flush();
        var read_buffer: [512]u8 = undefined;
        var input = stream.reader(io, &read_buffer);
        var response: [512]u8 = undefined;
        try std.testing.expect(std.mem.startsWith(u8, try readHead(&input.interface, &response), "HTTP/1.1 400 "));
        try task.await(io);
        try std.testing.expectEqual(1, fixture.releases);
    }

    const checkpoint: ws.Cursor = .{ .terminal_id = id, .incarnation = owner.incarnation, .offset = 2 };
    var server_task = try io.concurrent(http.Server.serveOne, .{ &server, allocator, io });
    defer _ = server_task.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("collecting terminal gateway fixture: {t}", .{err});
    };
    const stream = try server.address().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var write_buffer: [512]u8 = undefined;
    var output = stream.writer(io, &write_buffer);
    try output.interface.print("GET {s}?cursor={s} HTTP/1.1\r\n" ++ headers ++ "Authorization: Bearer inert-read-only\r\nSec-WebSocket-Protocol: smthrs.terminal.v1\r\n\r\n", .{ path, checkpoint.encode() });
    try sendClientFrame(&output.interface, 9, "probe");

    var read_buffer: [512]u8 = undefined;
    var input = stream.reader(io, &read_buffer);
    var response: [512]u8 = undefined;
    const head = try readHead(&input.interface, &response);
    try std.testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 101 "));
    try std.testing.expect(std.mem.indexOf(u8, head, "sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, head, "sec-websocket-protocol: smthrs.terminal.v1\r\n") != null);
    const ready = try readFrame(&input.interface, 1, &scratch);
    // The larger resumable ready frame fits the native 16-bit length form.
    try std.testing.expect(std.mem.indexOf(u8, ready, "\"access\":\"read\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, ready, &checkpoint.encode()) != null);
    try std.testing.expectEqualStrings("probe", try readFrame(&input.interface, 10, &scratch));
    const range = try readFrame(&input.interface, 1, &scratch);
    try std.testing.expect(std.mem.indexOf(u8, range, "\"next\":\"4\"") != null);
    try std.testing.expectEqualStrings("cd", try readFrame(&input.interface, 2, &scratch));
    try sendClientFrame(&output.interface, 8, "\x03\xe8");
    try std.testing.expectEqualStrings("\x03\xe8", try readFrame(&input.interface, 8, &scratch));
    try server_task.await(io);
    try std.testing.expectEqual(2, fixture.releases);
    try std.testing.expectEqual(0, fixture.detaches);
}

const NativeGrants = struct {
    fn proc(_: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {}

    fn tty(_: ?*anyopaque, _: Allocator, _: Io, selected: pty.creation.Request) terminal.Error!void {
        if (!std.mem.eql(u8, &selected.id, &id)) return error.PermissionDenied;
    }

    fn birth(_: ?*anyopaque, _: Allocator, _: Io, _: *const std.process.Child) ledger.Error!ledger.Birth {
        return @splat(0x38);
    }
};

test "terminal HTTP upgrade carries authorized owner input and process output on a native Linux PTY" {
    if (comptime !pty.launch.supported) return error.SkipZigTest;
    if (std.os.linux.geteuid() == 0) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var physical: [Io.Dir.max_path_bytes]u8 = undefined;
    const physical_length = try tmp.dir.realPath(io, &physical);
    var root = try filesystem.LocalFileSystem.init(allocator, io, physical[0..physical_length], .{});
    defer root.deinit();
    var ceiling = try capability.CapabilitySet.fromPatterns(allocator, &.{try .init(.@"*", "**")});
    defer ceiling.deinit();
    const auth: terminal.Authorizer = .{ .context = null, .check = Fixture.grant };
    const argv = &.{"/usr/bin/cat"};
    const startup: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(4) } };
    const child = try pty.launch.prepare(allocator, io, .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = NativeGrants.proc },
        .program = .{ .argv = argv },
        .owner = .{ .context = null, .check = NativeGrants.tty },
        .birth = .{ .context = null, .birth = NativeGrants.birth },
        .viewer = auth,
    }, .{ .id = id, .size = terminal_request.size }, .{ .argv = argv, .timeout = startup });
    defer child.deinit(io) catch unreachable;
    var session = try mux.Session.init(allocator, io, child.driver(), auth, child.request(), owner, .{});
    defer _ = session.deinit(io) catch unreachable;
    var fixture: Fixture = .{ .session = &session };
    var server = try createServer(&fixture);
    defer server.close(io);
    var server_task = try io.concurrent(http.Server.serveOne, .{ &server, allocator, io });
    defer _ = server_task.cancel(io) catch |err| {
        if (err != error.Canceled) std.log.err("collecting terminal gateway fixture: {t}", .{err});
    };
    const stream = try server.address().connect(io, .{ .mode = .stream });
    defer stream.close(io);

    var write_buffer: [512]u8 = undefined;
    var output = stream.writer(io, &write_buffer);
    try output.interface.writeAll("GET " ++ path ++ " HTTP/1.1\r\n" ++ headers ++ credentials ++ "\r\n");
    try output.interface.flush();
    var read_buffer: [512]u8 = undefined;
    var input = stream.reader(io, &read_buffer);
    var scratch: [512]u8 = undefined;
    try std.testing.expect(std.mem.startsWith(u8, try readHead(&input.interface, &scratch), "HTTP/1.1 101 "));
    try std.testing.expectEqualStrings("{\"type\":\"ready\",\"access\":\"write\"}", try readFrame(&input.interface, 1, &scratch));

    try child.activate(io);
    try sendClientFrame(&output.interface, 2, "round trip\n\x04");
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while ((try session.pump(io, &scratch, .{ .deadline = until })) != .ended) {
        if (until.durationFromNow(io).raw.nanoseconds <= 0) return error.TestUnexpectedResult;
        // Let the gateway deliver input between the owner's serialized reads.
        try io.sleep(.fromMilliseconds(2), .awake);
    }

    var combined: std.ArrayList(u8) = .empty;
    defer combined.deinit(allocator);
    const expected = "round trip\r\nround trip\r\n";
    while (combined.items.len < expected.len) {
        const bytes = try readFrame(&input.interface, 2, &scratch);
        if (bytes.len == 0 or bytes.len > expected.len - combined.items.len) return error.TestUnexpectedResult;
        try combined.appendSlice(allocator, bytes);
    }
    try std.testing.expectEqualStrings(expected, combined.items);
    try std.testing.expectEqualStrings("{\"type\":\"ended\",\"reason\":\"closed\"}", try readFrame(&input.interface, 1, &scratch));
    try std.testing.expectEqualStrings("\x03\xe8", try readFrame(&input.interface, 8, &scratch));
    try sendClientFrame(&output.interface, 8, "\x03\xe8");
    try server_task.await(io);
    try std.testing.expectEqual(1, fixture.releases);
}
