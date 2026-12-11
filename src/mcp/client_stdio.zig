//! Bounded outbound MCP stdio over an authorized byte channel.
const std = @import("std");
const json = @import("../rpc/json.zig");
const rpc = @import("client_rpc.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = rpc.Error;
const max_frame = 16 * 1024 * 1024;

pub const Channel = struct {
    context: *anyopaque,
    /// Zero means EOF. Read and write enforce the remaining deadline.
    read: *const fn (*anyopaque, Io, []u8, u64) Error!usize,
    /// Write the entire newline-terminated frame. A failure closes the link.
    write: *const fn (*anyopaque, Io, []const u8, u64) Error!void,
    /// Optionally enqueue a cancellation without waiting or writing a partial frame.
    try_send: ?*const fn (*anyopaque, Io, []const u8) bool = null,
    close: *const fn (*anyopaque, Io) void,
};

test {
    _ = @import("client_stdio_conformance.zig");
}

pub const Clock = struct {
    context: ?*anyopaque,
    milliseconds: *const fn (?*anyopaque, Io) u64,
};

pub const Limits = struct {
    inbound: usize = 1024 * 1024,
    outbound: usize = 1024 * 1024,
};

pub const Session = struct {
    allocator: Allocator,
    io: Io,
    channel: Channel,
    clock: Clock,
    limits: Limits,
    input: [4096]u8 = undefined,
    low: usize = 0,
    high: usize = 0,
    pending: std.ArrayList(u8) = .empty,
    ended: bool = false,
    closed: bool = false,

    /// Each channel carries one negotiated MCP client. Requests and
    /// notifications are serialized by the owning McpClient.
    pub fn init(allocator: Allocator, io: Io, channel: Channel, clock: Clock, limits: Limits) Error!Session {
        if (limits.inbound == 0 or limits.inbound > max_frame or limits.outbound == 0 or limits.outbound > max_frame)
            return error.ProtocolError;
        return .{ .allocator = allocator, .io = io, .channel = channel, .clock = clock, .limits = limits };
    }

    pub fn transport(session: *Session) rpc.Transport {
        return .{ .context = session, .exchange = exchange, .notify = notify, .close = close };
    }

    pub fn deinit(session: *Session) void {
        session.closeChannel();
        session.pending.deinit(session.allocator);
        session.* = undefined;
    }

    fn expire(session: *const Session, timeout: u64) Error!u64 {
        if (timeout == 0) return error.ProtocolError;
        return std.math.add(u64, session.clock.milliseconds(session.clock.context, session.io), timeout) catch error.ProtocolError;
    }

    fn remaining(session: *const Session, deadline: u64) Error!u64 {
        try session.io.checkCancel();
        if (session.closed) return error.ConnectionClosed;
        const left = deadline -| session.clock.milliseconds(session.clock.context, session.io);
        if (left == 0) return error.Timeout;
        return left;
    }

    fn exchange(context: *anyopaque, allocator: Allocator, io: Io, request: rpc.Request) Error![]u8 {
        const session: *Session = @ptrCast(@alignCast(context));
        if (!session.sameIo(io) or request.id > json.max_safe_integer) return error.ProtocolError;
        const deadline = try session.expire(request.timeout_ms);
        try session.writeFrame(request.bytes, deadline);
        return session.waitReply(allocator, request.id, deadline) catch |err| {
            switch (err) {
                error.Timeout, error.Canceled => if (!std.mem.eql(u8, request.method, "initialize")) session.cancel(request.id),
                else => session.closeChannel(),
            }
            return err;
        };
    }

    fn notify(context: *anyopaque, io: Io, bytes: []const u8, timeout: u64) Error!void {
        const session: *Session = @ptrCast(@alignCast(context));
        if (!session.sameIo(io)) return error.ProtocolError;
        return session.writeFrame(bytes, try session.expire(timeout));
    }

    fn close(context: *anyopaque, io: Io) void {
        const session: *Session = @ptrCast(@alignCast(context));
        if (session.sameIo(io)) session.closeChannel();
    }

    fn sameIo(session: *const Session, io: Io) bool {
        return session.io.userdata == io.userdata and session.io.vtable == io.vtable;
    }

    fn closeChannel(session: *Session) void {
        if (session.closed) return;
        session.closed = true;
        const protection = session.io.swapCancelProtection(.blocked);
        defer _ = session.io.swapCancelProtection(protection);
        session.channel.close(session.channel.context, session.io);
    }

    fn writeFrame(session: *Session, line: []const u8, deadline: u64) Error!void {
        if (line.len == 0 or line.len >= session.limits.outbound or std.mem.indexOfScalar(u8, line, '\n') != null or
            !std.unicode.utf8ValidateSlice(line)) return error.ProtocolError;
        const frame = try session.allocator.alloc(u8, line.len + 1);
        defer session.allocator.free(frame);
        @memcpy(frame[0..line.len], line);
        frame[line.len] = '\n';
        const left = try session.remaining(deadline);
        session.channel.write(session.channel.context, session.io, frame, left) catch |err| {
            session.closeChannel();
            return err;
        };
    }

    fn cancel(session: *Session, id: u64) void {
        if (session.closed or session.ended) return;
        const send = session.channel.try_send orelse return;
        var buffer: [150]u8 = undefined;
        const frame = rpc.cancellation(buffer[0 .. buffer.len - 1], id) catch return;
        if (frame.len + 1 > session.limits.outbound) return;
        buffer[frame.len] = '\n';
        const protection = session.io.swapCancelProtection(.blocked);
        defer _ = session.io.swapCancelProtection(protection);
        _ = send(session.channel.context, session.io, buffer[0 .. frame.len + 1]);
    }

    fn waitReply(session: *Session, allocator: Allocator, id: u64, deadline: u64) Error![]u8 {
        while (true) {
            const frame = try session.nextFrame(deadline);
            defer session.pending.clearRetainingCapacity();
            const reply = try session.handleFrame(allocator, frame, id, deadline);
            if (reply) |bytes| {
                if (session.ended) session.closeChannel();
                return bytes;
            }
        }
    }

    fn nextFrame(session: *Session, deadline: u64) Error![]const u8 {
        while (true) {
            const left = try session.remaining(deadline);
            if (session.low == session.high) {
                if (session.ended) return error.ConnectionClosed;
                const count = try session.channel.read(session.channel.context, session.io, &session.input, left);
                if (count > session.input.len) return error.ProtocolError;
                if (count == 0) {
                    session.ended = true;
                    if (session.pending.items.len == 0) return error.ConnectionClosed;
                    return session.receivedLine();
                }
                session.low = 0;
                session.high = count;
            }
            const bytes = session.input[session.low..session.high];
            const newline = std.mem.indexOfScalar(u8, bytes, '\n');
            const part = bytes[0 .. newline orelse bytes.len];
            // A CR is permitted beyond the payload limit only as part of CRLF.
            const size = session.pending.items.len + part.len;
            const cr = if (part.len != 0) part[part.len - 1] == '\r' else session.pending.items.len != 0 and session.pending.items[session.pending.items.len - 1] == '\r';
            if (size > session.limits.inbound + @as(usize, @intFromBool(cr))) return error.ProtocolError;
            try session.pending.appendSlice(session.allocator, part);
            session.low += part.len;
            if (newline != null) {
                session.low += 1;
                return session.receivedLine();
            }
        }
    }

    fn receivedLine(session: *const Session) []const u8 {
        const bytes = session.pending.items;
        return if (std.mem.endsWith(u8, bytes, "\r")) bytes[0 .. bytes.len - 1] else bytes;
    }

    fn handleFrame(session: *Session, allocator: Allocator, bytes: []const u8, id: u64, deadline: u64) Error!?[]u8 {
        var arena = std.heap.ArenaAllocator.init(session.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const value = (try rpc.inbound(scratch, bytes, session.limits.inbound)) orelse return null;
        const items = if (value == .array) value.array.items else &.{value};
        var selected: ?json.Json = null;
        for (items) |item| {
            if (item != .object or !item.object.contains("jsonrpc")) continue;
            switch (try rpc.classify(item.object)) {
                .notification => {},
                .reply => |reply| {
                    const actual = reply.id orelse continue;
                    if (actual == id and selected == null) selected = item;
                },
                .request => |request_message| {
                    const response = try request_message.response(scratch);
                    // A timed-out peer response would strand its request.
                    session.writeFrame(response, deadline) catch |err| {
                        session.closeChannel();
                        return err;
                    };
                },
            }
        }
        const reply = selected orelse return null;
        const frame = try std.json.Stringify.valueAlloc(allocator, reply, .{});
        errdefer allocator.free(frame);
        if (frame.len > session.limits.inbound) return error.ProtocolError;
        return frame;
    }
};
