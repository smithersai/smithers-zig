//! The native HTTP accept scope retains the one socket descriptor owner.
const std = @import("std");
const builtin = @import("builtin");
const ws = @import("../platform_node/terminal.zig").websocket;

const Io = std.Io;
const linux = std.os.linux;

pub const supported = builtin.os.tag == .linux or builtin.os.tag == .macos;

pub const Socket = struct {
    stream: Io.net.Stream,
    prefetched: []const u8 = "",
    head: [256]u8 = undefined,
    head_length: usize = 0,
    state: enum { before_upgrade, active, closed } = .before_upgrade,

    pub fn channel(socket: *Socket) ws.Channel {
        return .{ .context = socket, .read = read, .write = write, .close = close };
    }

    pub fn activate(socket: *Socket, io: Io, prefetched: []const u8) ws.ChannelError!void {
        if (socket.state != .before_upgrade) return error.ChannelFailed;
        socket.prefetched = prefetched;
        socket.state = .active;
        const until: Io.Clock.Timestamp = .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
        try socket.writeRaw(io, socket.head[0..socket.head_length], until);
        socket.head_length = 0;
    }

    fn read(context: *anyopaque, io: Io, output: []u8, until: Io.Clock.Timestamp) ws.ChannelError!ws.Read {
        if (comptime !supported) return error.ChannelFailed;
        const socket: *Socket = @ptrCast(@alignCast(context));
        if (socket.state != .active) return error.ChannelFailed;
        try io.checkCancel();
        if (socket.prefetched.len != 0) {
            const count = @min(socket.prefetched.len, output.len);
            @memcpy(output[0..count], socket.prefetched[0..count]);
            socket.prefetched = socket.prefetched[count..];
            return .{ .bytes = count };
        }
        const fd = socket.stream.socket.handle;
        while (true) {
            try io.checkCancel();
            if (until.durationFromNow(io).raw.nanoseconds <= 0) return .pending;
            const amount, const status = switch (comptime builtin.os.tag) {
                .linux => received: {
                    const result = linux.recvfrom(fd, output.ptr, output.len, linux.MSG.DONTWAIT, null, null);
                    break :received .{ result, linux.errno(result) };
                },
                .macos => received: {
                    const result = std.c.recv(fd, output.ptr, output.len, std.c.MSG.DONTWAIT);
                    break :received .{ result, std.posix.errno(result) };
                },
                else => unreachable,
            };
            switch (status) {
                .SUCCESS => return if (amount == 0) .eof else .{ .bytes = @intCast(amount) },
                .AGAIN => try pause(io, until),
                .INTR => continue,
                else => return error.ChannelFailed,
            }
        }
    }

    fn write(context: *anyopaque, io: Io, chunks: []const []const u8, until: Io.Clock.Timestamp) ws.ChannelError!void {
        const socket: *Socket = @ptrCast(@alignCast(context));
        switch (socket.state) {
            .closed => return error.ChannelFailed,
            .active => for (chunks) |bytes| try socket.writeRaw(io, bytes, until),
            .before_upgrade => {
                for (chunks) |bytes| {
                    if (bytes.len > socket.head.len - socket.head_length) return error.ChannelFailed;
                    @memcpy(socket.head[socket.head_length..][0..bytes.len], bytes);
                    socket.head_length += bytes.len;
                }
            },
        }
    }

    fn close(context: *anyopaque, _: Io) void {
        const socket: *Socket = @ptrCast(@alignCast(context));
        socket.state = .closed;
        socket.prefetched = "";
    }

    fn writeRaw(socket: *Socket, io: Io, bytes: []const u8, until: Io.Clock.Timestamp) ws.ChannelError!void {
        if (comptime !supported) return error.ChannelFailed;
        const fd = socket.stream.socket.handle;
        var pending = bytes;
        while (pending.len != 0) {
            try io.checkCancel();
            if (until.durationFromNow(io).raw.nanoseconds <= 0) return error.TimedOut;
            const amount, const status = switch (comptime builtin.os.tag) {
                .linux => sent: {
                    const result = linux.sendto(fd, pending.ptr, pending.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
                    break :sent .{ result, linux.errno(result) };
                },
                .macos => sent: {
                    const result = std.c.send(fd, pending.ptr, pending.len, std.c.MSG.DONTWAIT | std.c.MSG.NOSIGNAL);
                    break :sent .{ result, std.posix.errno(result) };
                },
                else => unreachable,
            };
            switch (status) {
                .SUCCESS => {
                    if (amount == 0) return error.ChannelFailed;
                    pending = pending[@intCast(amount)..];
                },
                .AGAIN => try pause(io, until),
                .INTR => continue,
                else => return error.ChannelFailed,
            }
        }
    }
};

fn pause(io: Io, until: Io.Clock.Timestamp) Io.Cancelable!void {
    const remaining = until.durationFromNow(io).raw.nanoseconds;
    if (remaining > 0) try io.sleep(.fromNanoseconds(@min(remaining, 2 * std.time.ns_per_ms)), .awake);
}
