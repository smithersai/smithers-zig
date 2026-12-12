const std = @import("std");
const terminal = @import("terminal.zig");
const wire = @import("terminal_websocket_frame.zig");
const ws = terminal.websocket;
const mux = terminal.multiplexer;
const pty = @import("terminal_pty.zig");
const capability = @import("../capability.zig");
const kernel = @import("../kernel.zig");
const filesystem = @import("filesystem.zig");
const ledger = @import("process_ledger.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const allocator = std.testing.allocator;
const io = std.testing.io;
const id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*;
const request: terminal.Request = .{ .id = id, .child = .{ .pid = 11, .birth = @splat(7) }, .size = .{ .cols = 80, .rows = 24 } };
const owner: mux.Owner = .{ .principal = @splat(4), .incarnation = @splat(5) };
const lease: terminal.Lease = @splat(6);

pub const Loopback = struct {
    incoming: std.ArrayList(u8) = .empty,
    sent: std.ArrayList(u8) = .empty,
    received: usize = 0,
    parsed: usize = 0,
    read_limit: usize = 4096,
    write_lost: bool = false,
    eof: bool = false,
    closes: usize = 0,

    pub fn deinit(loop: *Loopback) void {
        loop.sent.deinit(allocator);
        loop.incoming.deinit(allocator);
    }

    pub fn channel(loop: *Loopback) ws.Channel {
        return .{ .context = loop, .read = read, .write = write, .close = close };
    }

    pub fn feed(loop: *Loopback, opcode: wire.Opcode, payload: []const u8) !void {
        try clientFrame(&loop.incoming, @as(u8, @backingInt(opcode)) | 0x80, payload);
    }

    pub fn readServer(loop: *Loopback) !?ServerFrame {
        const bytes = loop.sent.items[loop.parsed..];
        if (bytes.len == 0) return null;
        if (bytes.len < 2 or bytes[1] & 0x80 != 0 or bytes[0] & 0xf0 != 0x80) return error.TestUnexpectedResult;
        const opcode = std.enums.fromInt(wire.Opcode, bytes[0] & 0x0f) orelse return error.TestUnexpectedResult;
        const header_len: usize, const count: usize = switch (bytes[1]) {
            126 => if (bytes.len >= 4) .{ 4, std.mem.readInt(u16, bytes[2..4], .big) } else return error.TestUnexpectedResult,
            127 => if (bytes.len >= 10) .{ 10, std.math.cast(usize, std.mem.readInt(u64, bytes[2..10], .big)) orelse return error.TestUnexpectedResult } else return error.TestUnexpectedResult,
            else => .{ 2, bytes[1] },
        };
        if (count > bytes.len - header_len) return error.TestUnexpectedResult;
        loop.parsed += header_len + count;
        return .{ .opcode = opcode, .payload = bytes[header_len..][0..count] };
    }

    pub fn checkServer(loop: *Loopback, opcode: wire.Opcode, expected: []const u8) !void {
        const server = (try loop.readServer()) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(opcode, server.opcode);
        try std.testing.expectEqualStrings(expected, server.payload);
    }

    const ServerFrame = struct { opcode: wire.Opcode, payload: []const u8 };

    fn read(context: *anyopaque, run_io: Io, output: []u8, _: Io.Clock.Timestamp) ws.ChannelError!ws.Read {
        try run_io.checkCancel();
        const loop: *Loopback = @ptrCast(@alignCast(context));
        const count = @min(loop.read_limit, output.len, loop.incoming.items.len - loop.received);
        if (count == 0) return if (loop.eof) .eof else .pending;
        @memcpy(output[0..count], loop.incoming.items[loop.received..][0..count]);
        loop.received += count;
        return .{ .bytes = count };
    }

    fn write(context: *anyopaque, run_io: Io, chunks: []const []const u8, deadline: Io.Clock.Timestamp) ws.ChannelError!void {
        try run_io.checkCancel();
        if (deadline.durationFromNow(run_io).raw.nanoseconds <= 0) return error.TimedOut;
        const loop: *Loopback = @ptrCast(@alignCast(context));
        for (chunks) |chunk| {
            loop.sent.appendSlice(allocator, chunk) catch return error.ChannelFailed;
            if (loop.write_lost) return error.TimedOut;
        }
    }

    fn close(context: *anyopaque, _: Io) void {
        const loop: *Loopback = @ptrCast(@alignCast(context));
        loop.closes += 1;
    }
};

fn clientFrame(output: *std.ArrayList(u8), byte: u8, payload: []const u8) !void {
    const mask = [4]u8{ 0xaa, 0x17, 0xfe, 0x6d };
    var header: [10]u8 = undefined;
    header[0] = byte;
    const size: usize = if (payload.len < 126) small: {
        header[1] = 0x80 | @as(u8, @intCast(payload.len));
        break :small 2;
    } else if (payload.len <= std.math.maxInt(u16)) medium: {
        header[1] = 0x80 | 126;
        std.mem.writeInt(u16, header[2..4], @intCast(payload.len), .big);
        break :medium 4;
    } else long: {
        header[1] = 0x80 | 127;
        std.mem.writeInt(u64, header[2..10], payload.len, .big);
        break :long 10;
    };
    try output.appendSlice(allocator, header[0..size]);
    try output.appendSlice(allocator, &mask);
    try output.ensureUnusedCapacity(allocator, payload.len);
    for (payload, 0..) |value, index| output.appendAssumeCapacity(value ^ mask[index % 4]);
}

const Policy = struct {
    allowed: bool = true,

    fn check(context: ?*anyopaque, _: Io, _: terminal.SessionId, identity: terminal.Identity) terminal.Error!terminal.Grant {
        if (identity.pid == 0) return error.ChildIdentityMismatch;
        const policy: *Policy = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        return if (policy.allowed) .{ .write = lease } else .deny;
    }

    fn authorizer(policy: *Policy) terminal.Authorizer {
        return .{ .context = policy, .check = check };
    }

    fn admission(policy: *Policy, principal: mux.Principal) mux.Admission {
        return .{ .principal = principal, .authorizer = policy.authorizer() };
    }
};

const Fixture = struct {
    bridge: Policy = .{},
    content: ?[]const u8 = null,
    next_size: ?terminal.Size = null,
    last_input: [32]u8 = undefined,
    input_length: usize = 0,
    writes: usize = 0,
    detaches: usize = 0,

    fn session(fixture: *Fixture, capacity: usize) !mux.Session {
        return mux.Session.init(allocator, io, .{ .context = fixture, .open = open }, fixture.bridge.authorizer(), request, owner, .{ .capacity = capacity });
    }

    fn open(context: ?*anyopaque, _: Allocator, _: Io, selected: terminal.Request, access: terminal.Access) terminal.Error!terminal.Handle {
        if (!std.meta.eql(selected, request) or access != .write) return error.PermissionDenied;
        return .{
            .context = context orelse return error.InvalidSession,
            .identity = request.child,
            .verify = verify,
            .read = read,
            .write = write,
            .resize = resize,
            .detach = detach,
        };
    }

    fn verify(_: *anyopaque, _: Io, name: terminal.SessionId, child: terminal.Identity) terminal.Error!bool {
        return std.mem.eql(u8, &name, &id) and std.meta.eql(child, request.child);
    }

    fn read(context: *anyopaque, _: Io, output: []u8, _: Io.Timeout) terminal.Error!terminal.Read {
        const self: *Fixture = @ptrCast(@alignCast(context));
        const bytes = self.content orelse return .pending;
        if (bytes.len > output.len) return error.DriverFailed;
        @memcpy(output[0..bytes.len], bytes);
        self.content = null;
        return .{ .bytes = bytes.len };
    }

    fn write(context: *anyopaque, _: Io, granted: terminal.Lease, bytes: []const u8, _: Io.Timeout) terminal.Error!void {
        const self: *Fixture = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, &granted, &lease) or bytes.len > self.last_input.len) return error.PermissionDenied;
        self.writes += 1;
        @memcpy(self.last_input[0..bytes.len], bytes);
        self.input_length = bytes.len;
    }

    fn resize(context: *anyopaque, _: Io, granted: terminal.Lease, size: terminal.Size, _: Io.Timeout) terminal.Error!void {
        const self: *Fixture = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, &granted, &lease)) return error.PermissionDenied;
        self.next_size = size;
    }

    fn detach(context: *anyopaque, _: Io) terminal.Error!void {
        const self: *Fixture = @ptrCast(@alignCast(context));
        self.detaches += 1;
    }
};

fn textWithCursor(loop: *Loopback, kind: []const u8, next: u64) ![ws.Cursor.encoded_size]u8 {
    const server = (try loop.readServer()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(.text, server.opcode);
    const json = try std.json.parseFromSlice(std.json.Value, allocator, server.payload, .{});
    defer json.deinit();
    try std.testing.expectEqualStrings(kind, json.value.object.get("type").?.string);
    const encoded = json.value.object.get("cursor").?.string;
    const cursor = try ws.Cursor.decode(encoded);
    try std.testing.expectEqual(next, cursor.offset);
    try std.testing.expectEqual(owner.incarnation, cursor.incarnation);
    return encoded[0..ws.Cursor.encoded_size].*;
}

fn offerAck(loop: *Loopback, encoded: []const u8) !void {
    var text: [160]u8 = undefined;
    try loop.feed(.text, try std.fmt.bufPrint(&text, "{{\"type\":\"ack\",\"cursor\":\"{s}\"}}", .{encoded}));
}

test "terminal WebSocket decoder admits masked incremental fragmentation, UTF-8, and interleaved control" {
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    try clientFrame(&bytes, 0x01, "\xe2");
    try clientFrame(&bytes, 0x89, "ping");
    try clientFrame(&bytes, 0x80, "\x82\xac");
    try clientFrame(&bytes, 0x88, "\x03\xe8");
    var output: [16]u8 = undefined;
    var decoder: wire.Decoder = .init(&output);
    var events: usize = 0;
    for (0..bytes.items.len) |index| {
        var piece: []const u8 = bytes.items[index..][0..1];
        if (try decoder.consume(&piece)) |message| {
            switch (events) {
                0 => try std.testing.expectEqualStrings("ping", message.ping),
                1 => try std.testing.expectEqualStrings("€", message.text),
                2 => try std.testing.expectEqual(@as(?u16, 1000), message.close),
                else => return error.TestUnexpectedResult,
            }
            events += 1;
        }
        try std.testing.expectEqual(0, piece.len);
    }
    try std.testing.expectEqual(3, events);
    try std.testing.expect(!decoder.unfinished());
}

test "terminal WebSocket decoder rejects reserved bits, unmasked or noncanonical lengths and over-limit messages" {
    var output: [terminal.protocol.max_frame_bytes]u8 = undefined;
    const rejects = [_][]const u8{
        "\xc2\x80",
        "\x82\x00",
        "\x09\x80",
        "\x89\xfe",
        "\x82\xfe\x00\x7d\xaa\x17\xfe\x6d",
        "\x82\xff\x80\x00\x00\x00\x00\x01\x00\x00\xaa\x17\xfe\x6d",
        "\x80\x80",
    };
    for (rejects) |invalid| {
        var decoder: wire.Decoder = .init(&output);
        var bytes = invalid;
        try std.testing.expectError(error.WebSocketProtocolError, decoder.consume(&bytes));
    }
    var bytes: []const u8 = "\x82\xff\x00\x00\x00\x00\x00\x01\x00\x01\xaa\x17\xfe\x6d";
    var decoder: wire.Decoder = .init(&output);
    try std.testing.expectError(error.FrameTooBig, decoder.consume(&bytes));

    var frames: std.ArrayList(u8) = .empty;
    defer frames.deinit(allocator);
    const payload: [terminal.protocol.max_frame_bytes]u8 = @splat(0x12);
    try clientFrame(&frames, 0x82, &payload);
    decoder = .init(&output);
    bytes = frames.items;
    try std.testing.expectEqual(output.len, (try decoder.consume(&bytes)).?.binary.len);
    frames.clearRetainingCapacity();
    try clientFrame(&frames, 0x02, "");
    for (0..wire.max_fragments) |_| try clientFrame(&frames, 0x00, "");
    decoder = .init(&output);
    bytes = frames.items;
    try std.testing.expectError(error.FrameTooBig, decoder.consume(&bytes));
}

test "terminal WebSocket legacy frames preserve owner-only input, resize, output and closed" {
    var fixture: Fixture = .{};
    var session = try fixture.session(16);
    defer _ = session.deinit(io) catch unreachable;
    var policy: Policy = .{};
    var driver: Loopback = .{ .read_limit = 3 };
    defer driver.deinit();
    var writer = try ws.Connection.open(allocator, io, &session, driver.channel(), .{ .terminal_id = id, .admission = policy.admission(owner.principal) });
    defer writer.deinit(io);
    try driver.checkServer(.text, "{\"type\":\"ready\",\"access\":\"write\"}");

    var viewer: Loopback = .{};
    defer viewer.deinit();
    var reader = try ws.Connection.open(allocator, io, &session, viewer.channel(), .{ .terminal_id = id, .admission = policy.admission(@splat(8)) });
    defer reader.deinit(io);
    try viewer.checkServer(.text, "{\"type\":\"ready\",\"access\":\"read\"}");
    try viewer.feed(.binary, "denied");
    _ = try reader.step(io, .none);
    try std.testing.expectEqual(0, fixture.writes);

    try clientFrame(&driver.incoming, 0x02, "ab");
    try driver.feed(.ping, "pong");
    try clientFrame(&driver.incoming, 0x80, "cd");
    try driver.feed(.text, "{\"type\":\"resize\",\"cols\":80,\"rows\":25}");
    for (0..100) |_| {
        if ((try writer.step(io, .none)) == .idle) break;
    }
    try driver.checkServer(.pong, "pong");
    try std.testing.expectEqual(1, fixture.writes);
    try std.testing.expectEqualStrings("abcd", fixture.last_input[0..fixture.input_length]);
    try std.testing.expectEqual(25, fixture.next_size.?.rows);

    fixture.content = "\x00\x1b[\xff";
    var scratch: [32]u8 = undefined;
    _ = try session.pump(io, &scratch, .none);
    _ = try writer.step(io, .none);
    _ = try reader.step(io, .none);
    try driver.checkServer(.binary, fixture_bytes);
    try viewer.checkServer(.binary, fixture_bytes);
    session.end(io, .slept);
    try std.testing.expectEqual(.closing, try reader.step(io, .none));
    try viewer.checkServer(.text, "{\"type\":\"ended\",\"reason\":\"slept\"}");
    try viewer.checkServer(.close, "\x03\xe8");
    try viewer.feed(.close, "\x03\xe8");
    try std.testing.expectEqual(.closed, try reader.step(io, .none));
    try std.testing.expectEqual(1, viewer.closes);
}

const fixture_bytes = "\x00\x1b[\xff";

test "terminal WebSocket resumable mode acknowledges an explicit gap and reconnects at the exact cursor" {
    var fixture: Fixture = .{ .content = "abcdefgh" };
    var session = try fixture.session(4);
    defer _ = session.deinit(io) catch unreachable;
    var scratch: [32]u8 = undefined;
    _ = try session.pump(io, &scratch, .none);
    var policy: Policy = .{};
    var loop: Loopback = .{};
    defer loop.deinit();
    const attach: ws.Attach = .{ .terminal_id = id, .admission = policy.admission(owner.principal), .mode = .resumable };
    var connection = try ws.Connection.open(allocator, io, &session, loop.channel(), attach);
    defer connection.deinit(io);
    _ = try textWithCursor(&loop, "ready", 0);
    _ = try connection.step(io, .none);
    const gap = try textWithCursor(&loop, "gap", 4);
    try std.testing.expectEqual(.idle, try connection.step(io, .none));
    try std.testing.expectEqual(null, try loop.readServer());
    try offerAck(&loop, &gap);
    _ = try connection.step(io, .none);
    const observed = try textWithCursor(&loop, "output", 8);
    try loop.checkServer(.binary, "efgh");
    try offerAck(&loop, &observed);
    _ = try connection.step(io, .none);
    loop.eof = true;
    try std.testing.expectEqual(.closed, try connection.step(io, .none));

    fixture.content = "ij";
    _ = try session.pump(io, &scratch, .none);
    var refused: Loopback = .{};
    defer refused.deinit();
    var invalid_attach = attach;
    const stale: ws.Cursor = .{ .terminal_id = id, .incarnation = @splat(0x23), .offset = 8 };
    invalid_attach.start = .{ .resume_at = &stale.encode() };
    try std.testing.expectError(error.InvalidCursor, ws.Connection.open(allocator, io, &session, refused.channel(), invalid_attach));
    try std.testing.expectEqual(1, refused.closes);
    try std.testing.expectEqual(0, refused.sent.items.len);

    var resumed: Loopback = .{};
    defer resumed.deinit();
    var resumed_attach = attach;
    resumed_attach.start = .{ .resume_at = &observed };
    var reconnect = try ws.Connection.open(allocator, io, &session, resumed.channel(), resumed_attach);
    defer reconnect.deinit(io);
    _ = try textWithCursor(&resumed, "ready", 8);
    _ = try reconnect.step(io, .none);
    _ = try textWithCursor(&resumed, "output", 10);
    try resumed.checkServer(.binary, "ij");
    const wrong: ws.Cursor = .{ .terminal_id = id, .incarnation = owner.incarnation, .offset = 11 };
    try offerAck(&resumed, &wrong.encode());
    try std.testing.expectEqual(.closed, try reconnect.step(io, .none));
    try resumed.checkServer(.close, "\x03\xf0");
    try std.testing.expectEqual(0, fixture.detaches);
}

test "terminal WebSocket closes only the viewer after a partial write, protocol refusal, or expired ack" {
    var fixture: Fixture = .{};
    var session = try fixture.session(16);
    defer _ = session.deinit(io) catch unreachable;
    var policy: Policy = .{};
    const attach: ws.Attach = .{ .terminal_id = id, .admission = policy.admission(owner.principal), .mode = .resumable };
    var loop: Loopback = .{};
    defer loop.deinit();
    var connection = try ws.Connection.open(allocator, io, &session, loop.channel(), attach);
    defer connection.deinit(io);
    _ = try textWithCursor(&loop, "ready", 0);
    fixture.content = "kept";
    var scratch: [32]u8 = undefined;
    _ = try session.pump(io, &scratch, .none);
    loop.write_lost = true;
    try std.testing.expectError(error.TimedOut, connection.step(io, .none));
    const sent = loop.sent.items.len;
    try std.testing.expectEqual(.closed, try connection.step(io, .none));
    try std.testing.expectEqual(sent, loop.sent.items.len);
    try std.testing.expectEqual(1, loop.closes);

    var slow: Loopback = .{};
    defer slow.deinit();
    var waiting = try ws.Connection.open(allocator, io, &session, slow.channel(), attach);
    defer waiting.deinit(io);
    _ = try textWithCursor(&slow, "ready", 0);
    _ = try waiting.step(io, .none);
    _ = try textWithCursor(&slow, "output", 4);
    try slow.checkServer(.binary, "kept");
    waiting.outstanding.?.expires = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(-1) });
    try std.testing.expectEqual(.closed, try waiting.step(io, .none));
    try slow.checkServer(.close, "\x03\xf5");

    var bad: Loopback = .{};
    defer bad.deinit();
    var malformed = try ws.Connection.open(allocator, io, &session, bad.channel(), attach);
    defer malformed.deinit(io);
    _ = try textWithCursor(&bad, "ready", 0);
    try bad.incoming.appendSlice(allocator, "\x82\x00");
    try std.testing.expectEqual(.closed, try malformed.step(io, .none));
    try bad.checkServer(.close, "\x03\xea");

    var denied: Loopback = .{};
    defer denied.deinit();
    var revocable: Loopback = .{};
    defer revocable.deinit();
    var open_viewer = try ws.Connection.open(allocator, io, &session, revocable.channel(), attach);
    defer open_viewer.deinit(io);
    _ = try textWithCursor(&revocable, "ready", 0);
    policy.allowed = false;
    try std.testing.expectEqual(.closed, try open_viewer.step(io, .none));
    try revocable.checkServer(.close, "\x03\xf0");
    try std.testing.expectError(error.PermissionDenied, ws.Connection.open(allocator, io, &session, denied.channel(), attach));
    try std.testing.expectEqual(1, denied.closes);
    try std.testing.expectEqual(0, denied.sent.items.len);
    try std.testing.expectEqual(0, fixture.detaches);
}

const NativeOwner = struct {
    fn proc(_: ?*anyopaque, _: Allocator, _: Io, _: capability.Capability, _: std.json.Value) kernel.HostError!void {}

    fn terminalGrant(_: ?*anyopaque, _: Allocator, _: Io, selected: pty.creation.Request) terminal.Error!void {
        if (!std.mem.eql(u8, &selected.id, &id)) return error.PermissionDenied;
    }

    fn birth(_: ?*anyopaque, _: Allocator, _: Io, _: *const std.process.Child) ledger.Error!ledger.Birth {
        return @splat(2);
    }
};

test "terminal WebSocket transports native Linux PTY bytes and isolates a second viewer" {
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
    var policy: Policy = .{};
    const argv = &.{"/usr/bin/cat"};
    const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(4) } };
    const child = try pty.launch.prepare(allocator, io, .{
        .root = &root,
        .ceiling = &ceiling,
        .grants = .{ .context = null, .check = NativeOwner.proc },
        .program = .{ .argv = argv },
        .owner = .{ .context = null, .check = NativeOwner.terminalGrant },
        .birth = .{ .context = null, .birth = NativeOwner.birth },
        .viewer = policy.authorizer(),
    }, .{ .id = id, .size = request.size }, .{ .argv = argv, .timeout = timeout });
    defer child.deinit(io) catch unreachable;
    var session = try mux.Session.init(allocator, io, child.driver(), policy.authorizer(), child.request(), owner, .{});
    defer _ = session.deinit(io) catch unreachable;
    var writer_loop: Loopback = .{};
    defer writer_loop.deinit();
    var writer = try ws.Connection.open(allocator, io, &session, writer_loop.channel(), .{
        .terminal_id = id,
        .admission = policy.admission(owner.principal),
    });
    defer writer.deinit(io);
    try writer_loop.checkServer(.text, "{\"type\":\"ready\",\"access\":\"write\"}");

    var viewer_loop: Loopback = .{};
    defer viewer_loop.deinit();
    var viewer = try ws.Connection.open(allocator, io, &session, viewer_loop.channel(), .{
        .terminal_id = id,
        .admission = policy.admission(@splat(9)),
    });
    defer viewer.deinit(io);
    try viewer_loop.checkServer(.text, "{\"type\":\"ready\",\"access\":\"read\"}");
    try child.activate(io);
    try viewer_loop.feed(.binary, "reader must not type\n");
    _ = try viewer.step(io, .none);
    try writer_loop.feed(.binary, "owned\n\x04");
    _ = try writer.step(io, .none);

    var scratch: [128]u8 = undefined;
    const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while ((try session.pump(io, &scratch, .{ .deadline = until })) != .ended) {
        if (until.durationFromNow(io).raw.nanoseconds <= 0) return error.TestUnexpectedResult;
    }
    _ = try writer.step(io, .none);
    _ = try viewer.step(io, .none);
    try writer_loop.checkServer(.binary, "owned\r\nowned\r\n");
    try viewer_loop.checkServer(.binary, "owned\r\nowned\r\n");
    try std.testing.expectEqual(.closing, try writer.step(io, .none));
    try writer_loop.checkServer(.text, "{\"type\":\"ended\",\"reason\":\"closed\"}");
    try writer_loop.checkServer(.close, "\x03\xe8");
}
