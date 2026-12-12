const std = @import("std");
const node = @import("../platform_node.zig");
const bun = @import("../platform_bun.zig");
const terminal = node.terminal;
const protocol = terminal.protocol;
const allocator = std.testing.allocator;
const io = std.testing.io;
const Io = std.Io;

test {
    _ = @import("terminal_multiplexer_conformance.zig");
    _ = @import("terminal_websocket_conformance.zig");
}

const session_id = "93fb25d8-da5a-47f1-b212-2fd245a27d5a".*;
const identity: terminal.Identity = .{ .pid = 823, .birth = @splat(5) };
const request: terminal.Request = .{ .id = session_id, .child = identity, .size = .{ .cols = 80, .rows = 24 } };

const Fixture = struct {
    grant: terminal.Grant = .{ .write = @splat(1) },
    attached: terminal.Identity = identity,
    rows: []const []const u8 = &.{},
    rotate: bool = false,
    revoke_on_read: bool = false,
    fail_write: bool = false,
    fail_detach: bool = false,
    block_read: bool = false,
    read_started: Io.Event = .unset,
    resume_read: Io.Event = .unset,
    index: usize = 0,
    opens: usize = 0,
    checks: usize = 0,
    verifies: usize = 0,
    writes: usize = 0,
    resizes: usize = 0,
    detaches: usize = 0,
    last: [16]u8 = @splat(0),
    last_len: usize = 0,
    size: terminal.Size = request.size,

    fn context(value: ?*anyopaque) *Fixture {
        return @ptrCast(@alignCast(value.?));
    }

    fn auth(value: ?*anyopaque, _: Io, id: terminal.SessionId, child: terminal.Identity) terminal.Error!terminal.Grant {
        const fixture = context(value);
        if (!std.mem.eql(u8, &id, &session_id) or child.pid != identity.pid or
            !std.mem.eql(u8, &child.birth, &identity.birth)) return error.PermissionDenied;
        fixture.checks += 1;
        return fixture.grant;
    }

    fn open(value: ?*anyopaque, _: std.mem.Allocator, _: Io, selected: terminal.Request, access: terminal.Access) terminal.Error!terminal.Handle {
        const fixture = context(value);
        if (!std.mem.eql(u8, &selected.id, &session_id) or (fixture.grant == .read and access != .read)) return error.PermissionDenied;
        fixture.opens += 1;
        return .{ .context = fixture, .identity = fixture.attached, .verify = verify, .read = read, .write = write, .resize = resize, .detach = detach };
    }

    fn verify(value: *anyopaque, _: Io, id: terminal.SessionId, expected: terminal.Identity) terminal.Error!bool {
        const fixture = context(value);
        fixture.verifies += 1;
        if (fixture.rotate) {
            fixture.rotate = false;
            fixture.grant = .{ .write = @splat(2) };
        }
        return std.mem.eql(u8, &id, &session_id) and fixture.attached.pid == expected.pid and
            std.mem.eql(u8, &fixture.attached.birth, &expected.birth);
    }

    fn read(value: *anyopaque, run_io: Io, buffer: []u8, _: Io.Timeout) terminal.Error!terminal.Read {
        const fixture = context(value);
        if (fixture.block_read) {
            fixture.read_started.set(run_io);
            try fixture.resume_read.wait(run_io);
        }
        if (fixture.index == fixture.rows.len) return .{ .ended = .closed };
        const row = fixture.rows[fixture.index];
        fixture.index += 1;
        if (row.len > buffer.len) return error.DriverFailed;
        @memcpy(buffer[0..row.len], row);
        if (fixture.revoke_on_read) fixture.grant = .deny;
        return .{ .bytes = row.len };
    }

    fn write(value: *anyopaque, _: Io, lease: terminal.Lease, data: []const u8, _: Io.Timeout) terminal.Error!void {
        const fixture = context(value);
        if (fixture.grant != .write or !std.mem.eql(u8, &fixture.grant.write, &lease)) return error.PermissionDenied;
        fixture.writes += 1;
        if (fixture.fail_write or data.len > fixture.last.len) return error.DriverFailed;
        @memcpy(fixture.last[0..data.len], data);
        fixture.last_len = data.len;
    }

    fn resize(value: *anyopaque, _: Io, lease: terminal.Lease, size: terminal.Size, _: Io.Timeout) terminal.Error!void {
        const fixture = context(value);
        if (fixture.grant != .write or !std.mem.eql(u8, &fixture.grant.write, &lease)) return error.PermissionDenied;
        fixture.resizes += 1;
        fixture.size = size;
    }

    fn detach(value: *anyopaque, _: Io) terminal.Error!void {
        const fixture = context(value);
        fixture.detaches += 1;
        if (fixture.fail_detach) return error.CleanupFailed;
    }

    fn attach(fixture: *Fixture, selected: terminal.Request, capacity: usize) terminal.Error!terminal.Attachment {
        return bun.terminal.Attachment.open(allocator, io, .{ .context = fixture, .open = open }, .{ .context = fixture, .check = auth }, selected, capacity);
    }
};

test "headless terminal preserves output bytes, offset gaps and ordered close controls" {
    var fixture: Fixture = .{ .rows = &.{ "\x1b[A", "\x00\xffx", "done" } };
    var attached = try fixture.attach(request, 7);
    defer _ = attached.deinit(allocator, io);
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqual(.write, (try attached.next(io, &buffer, .none)).?.control.ready);
    for (fixture.rows) |row| try std.testing.expectEqualSlices(u8, row, (try attached.next(io, &buffer, .none)).?.bytes);
    try std.testing.expectEqual(.closed, (try attached.next(io, &buffer, .none)).?.control.ended);
    try std.testing.expectEqual(.ended, (try attached.next(io, &buffer, .none)).?.close);
    try std.testing.expectEqual(null, try attached.next(io, &buffer, .none));
    const page = try attached.replay(io, 0, &buffer);
    try std.testing.expect(page.gap);
    try std.testing.expectEqual(3, page.offset);
    try std.testing.expectEqual(10, page.next);
    try std.testing.expectEqualSlices(u8, "\x00\xffxdone", page.data);
    const tail = try attached.replay(io, 8, &buffer);
    try std.testing.expect(!tail.gap);
    try std.testing.expectEqualSlices(u8, "ne", tail.data);
    try std.testing.expectError(error.InvalidCursor, attached.replay(io, 11, &buffer));
    try std.testing.expectEqual(10, attached.report.bytes_out);
    try std.testing.expectEqual(1, fixture.detaches);
}

test "headless terminal drops reader and stale lease input before write or resize" {
    var writer: Fixture = .{};
    var attached = try writer.attach(request, 0);
    defer _ = attached.deinit(allocator, io);
    var buffer: [16]u8 = undefined;
    try std.testing.expectEqual(.dropped, try attached.input(allocator, io, .{ .binary = "early" }, .none));
    _ = try attached.next(io, &buffer, .none);
    writer.rotate = true;
    try std.testing.expectEqual(.dropped, try attached.input(allocator, io, .{ .binary = "old" }, .none));
    try std.testing.expectEqual(0, writer.writes);
    try std.testing.expectEqual(.accepted, try attached.input(allocator, io, .{ .binary = "\x00\xff" }, .none));
    try std.testing.expectEqualSlices(u8, "\x00\xff", writer.last[0..writer.last_len]);
    try std.testing.expectEqual(.accepted, try attached.input(allocator, io, .{ .text = "{\"type\":\"resize\",\"cols\":120,\"rows\":40}" }, .none));
    try std.testing.expectEqual(120, writer.size.cols);
    try std.testing.expectEqual(2, attached.report.bytes_in);
    try std.testing.expectEqual(3, attached.report.bytes_dropped);

    var reader: Fixture = .{ .grant = .read };
    var viewing = try reader.attach(request, 0);
    defer _ = viewing.deinit(allocator, io);
    try std.testing.expectEqual(.read, (try viewing.next(io, &buffer, .none)).?.control.ready);
    reader.grant = .{ .write = @splat(8) };
    try std.testing.expectEqual(.dropped, try viewing.input(allocator, io, .{ .binary = "\x1b[0n" }, .none));
    try std.testing.expectEqual(.dropped, try viewing.input(allocator, io, .{ .text = "{\"type\":\"resize\",\"cols\":1,\"rows\":1}" }, .none));
    try std.testing.expectEqual(0, reader.writes);
    try std.testing.expectEqual(0, reader.resizes);
    try std.testing.expectEqual(4, viewing.report.bytes_dropped);
    try std.testing.expectEqual(.closed, try viewing.input(allocator, io, .{ .text = "{}" }, .none));
    try std.testing.expectEqual(.unsupported, (try viewing.next(io, &buffer, .none)).?.close);
}

test "headless terminal refuses unauthorized and reused children and does not emit revoked output" {
    var denied: Fixture = .{ .grant = .deny };
    try std.testing.expectError(error.PermissionDenied, denied.attach(request, 0));
    try std.testing.expectEqual(0, denied.opens);
    var wrong: Fixture = .{ .attached = .{ .pid = identity.pid, .birth = @splat(9) } };
    try std.testing.expectError(error.ChildIdentityMismatch, wrong.attach(request, 0));
    try std.testing.expectEqual(1, wrong.detaches);
    var malformed = request;
    malformed.size.cols = 1001;
    try std.testing.expectError(error.InvalidSession, wrong.attach(malformed, 0));
    try std.testing.expectEqual(1, wrong.opens);

    var replaced: Fixture = .{};
    var stale = try replaced.attach(request, 0);
    defer _ = stale.deinit(allocator, io);
    var buffer: [16]u8 = @splat(8);
    _ = try stale.next(io, &buffer, .none);
    replaced.attached.birth = @splat(6);
    try std.testing.expectError(error.ChildIdentityMismatch, stale.input(allocator, io, .{ .binary = "stale" }, .none));
    try std.testing.expectEqual(0, replaced.writes);
    try std.testing.expectEqual(.no_access, (try stale.next(io, &buffer, .none)).?.close);

    var fixture: Fixture = .{ .revoke_on_read = true, .rows = &.{"opaque"} };
    var attached = try fixture.attach(request, 10);
    defer _ = attached.deinit(allocator, io);
    _ = try attached.next(io, &buffer, .none);
    try std.testing.expectEqual(.revoked, (try attached.next(io, &buffer, .none)).?.control.ended);
    try std.testing.expect(std.mem.allEqual(u8, &buffer, 0));
    try std.testing.expectEqual(.no_access, (try attached.next(io, &buffer, .none)).?.close);
    try std.testing.expectError(error.PermissionDenied, attached.replay(io, 0, &buffer));
    try std.testing.expectEqual(0, attached.report.bytes_out);
    try std.testing.expectEqual(1, fixture.detaches);
}

test "headless terminal cancels a blocked reader and detaches its scope once" {
    var fixture: Fixture = .{ .block_read = true };
    var attached = try fixture.attach(request, 0);
    defer _ = attached.deinit(allocator, io);
    var buffer: [8]u8 = undefined;
    _ = try attached.next(io, &buffer, .none);
    var task = try io.concurrent(terminal.Attachment.next, .{ &attached, io, &buffer, @as(Io.Timeout, .none) });
    defer _ = task.cancel(io) catch |err| cleanup: {
        if (err != error.Canceled) std.log.err("closing terminal fixture: {t}", .{err});
        break :cleanup null;
    };
    try fixture.read_started.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } });
    try std.testing.expectError(error.Canceled, task.cancel(io));
    try std.testing.expectEqual(.failed, (try attached.next(io, &buffer, .none)).?.close);
    attached.disconnect(io);
    try std.testing.expectEqual(1, fixture.detaches);
}

test "headless terminal delivers input once and reports detach errors" {
    var fixture: Fixture = .{ .fail_write = true, .fail_detach = true };
    var attached = try fixture.attach(request, 0);
    var buffer: [8]u8 = undefined;
    _ = try attached.next(io, &buffer, .none);
    try std.testing.expectError(error.DriverFailed, attached.input(allocator, io, .{ .binary = "maybe" }, .none));
    try std.testing.expectEqual(.closed, try attached.input(allocator, io, .{ .binary = "maybe" }, .none));
    try std.testing.expectEqual(.failed, (try attached.next(io, &buffer, .none)).?.close);
    attached.disconnect(io);
    const report = attached.deinit(allocator, io);
    try std.testing.expectEqual(error.CleanupFailed, report.cleanup_error.?);
    try std.testing.expectEqual(1, fixture.writes);
    try std.testing.expectEqual(1, fixture.detaches);
}

test "headless terminal wire uses pinned frame and resize bounds and reconnect codes" {
    const size = try protocol.decodeResize(allocator, "{\"type\":\"resize\",\"cols\":0,\"cols\":1000.0,\"rows\":5e2}");
    try std.testing.expectEqual(protocol.Size{ .cols = 1000, .rows = 500 }, size);
    try std.testing.expectError(error.UnsupportedControl, protocol.decodeResize(allocator, "{\"type\":\"resize\",\"cols\":1,\"rows\":1.5}"));
    const oversized: [protocol.max_frame_bytes + 1]u8 = @splat('x');
    try std.testing.expectError(error.FrameTooBig, protocol.decodeResize(allocator, &oversized));
    var fixture: Fixture = .{};
    var attached = try fixture.attach(request, 0);
    defer _ = attached.deinit(allocator, io);
    var bytes: [8]u8 = undefined;
    _ = try attached.next(io, &bytes, .none);
    try std.testing.expectEqual(.closed, try attached.input(allocator, io, .{ .binary = &oversized }, .none));
    try std.testing.expectEqual(.too_big, (try attached.next(io, &bytes, .none)).?.close);
    try std.testing.expectEqual(0, fixture.writes);
    try std.testing.expect(protocol.isFinal(1008));
    try std.testing.expect(!protocol.isFinal(1011));
    try std.testing.expectEqual(1000, protocol.reconnectDelay(1).?);
    try std.testing.expectEqual(30_000, protocol.reconnectDelay(10).?);
    try std.testing.expectEqual(null, protocol.reconnectDelay(11));
    var buffer: [128]u8 = undefined;
    var fixed: Io.Writer = .fixed(&buffer);
    try (protocol.ServerControl{ .ended = .slept }).encode(&fixed);
    try std.testing.expectEqualStrings("{\"type\":\"ended\",\"reason\":\"slept\"}", fixed.buffered());
}
