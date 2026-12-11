//! Deadline-bounded I/O for an already admitted numeric TCP connection.
const std = @import("std");
const rpc = @import("client_rpc.zig");

const Io = std.Io;
const Error = rpc.Error;
const Socket = Io.net.Stream;

pub fn check(io: Io, deadline: Io.Clock.Timestamp) Error!void {
    try io.checkCancel();
    if (deadline.clock != .awake) return error.ProtocolError;
    if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.Timeout;
}

pub fn connect(_: ?*anyopaque, io: Io, address: Io.net.IpAddress, deadline: Io.Clock.Timestamp) Error!Socket {
    return timed(openIp, io, deadline, .{ io, address }, closeSocket);
}

fn openIp(io: Io, address: Io.net.IpAddress) Error!Socket {
    // Zig Threaded does not yet implement ConnectOptions.timeout on POSIX.
    return address.connect(io, .{ .mode = .stream, .protocol = .tcp }) catch |err| switch (err) {
        error.Canceled, error.Timeout => |specific| return specific,
        else => return error.ConnectionClosed,
    };
}

fn closeSocket(io: Io, socket: Socket) void {
    socket.close(io);
}

fn keepCount(_: Io, _: usize) void {}

pub fn timed(comptime run: anytype, io: Io, deadline: Io.Clock.Timestamp, args: std.meta.ArgsTuple(@TypeOf(run)), comptime abandon: anytype) @typeInfo(@TypeOf(run)).@"fn".return_type.? {
    const Args = std.meta.ArgsTuple(@TypeOf(run));
    const Result = @typeInfo(@TypeOf(run)).@"fn".return_type.?;
    const Task = struct {
        fn execute(event: *Io.Event, runtime: Io, values: Args) Result {
            defer event.set(runtime);
            return @call(.auto, run, values);
        }
    };
    try check(io, deadline);
    var completed: Io.Event = .unset;
    var future = io.concurrent(Task.execute, .{ &completed, io, args }) catch return error.ConnectionClosed;
    completed.waitTimeout(io, .{ .deadline = deadline }) catch |err| {
        if (future.cancel(io)) |value| abandon(io, value) else |_| {}
        return err;
    };
    const value = try future.await(io);
    errdefer abandon(io, value);
    try check(io, deadline);
    return value;
}

pub const Channel = struct {
    io: Io,
    socket: Socket,
    deadline: Io.Clock.Timestamp,
    reader: Io.Reader,
    writer: Io.Writer,
    read_error: ?Error = null,
    write_error: ?Error = null,
    bytes_received: usize = 0,
    input_limit: usize,

    pub fn init(io: Io, socket: Socket, deadline: Io.Clock.Timestamp, read_buffer: []u8, write_buffer: []u8, input_limit: usize) Channel {
        return .{
            .io = io,
            .socket = socket,
            .deadline = deadline,
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = read_buffer, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = drain }, .buffer = write_buffer },
            .input_limit = input_limit,
        };
    }

    fn stream(reader: *Io.Reader, output: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const channel: *Channel = @alignCast(@fieldParentPtr("reader", reader));
        if (limit == .nothing) return 0;
        const destination = limit.slice(try output.writableSliceGreedy(1));
        const allowance = channel.input_limit - channel.bytes_received;
        if (allowance == 0) {
            channel.read_error = error.ProtocolError;
            return error.ReadFailed;
        }
        const block = destination[0..@min(destination.len, allowance)];
        const count = timed(readSocket, channel.io, channel.deadline, .{ channel.io, channel.socket, block }, keepCount) catch |err| {
            channel.read_error = err;
            return error.ReadFailed;
        };
        if (count == 0) return error.EndOfStream;
        if (count > block.len) {
            channel.read_error = error.ProtocolError;
            return error.ReadFailed;
        }
        channel.bytes_received += count;
        output.advance(count);
        return count;
    }

    fn drain(writer: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const channel: *Channel = @alignCast(@fieldParentPtr("writer", writer));
        const count = timed(writeSocket, channel.io, channel.deadline, .{ channel.io, channel.socket, writer.buffered(), data, splat }, keepCount) catch |err| {
            channel.write_error = err;
            return error.WriteFailed;
        };
        return writer.consume(count);
    }
};

fn readSocket(io: Io, socket: Socket, buffer: []u8) Error!usize {
    var blocks = [_][]u8{buffer};
    return socket.read(io, &blocks) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        else => error.ConnectionClosed,
    };
}

fn writeSocket(io: Io, socket: Socket, header: []const u8, data: []const []const u8, splat: usize) Error!usize {
    const result = try io.operate(.{ .net_write = .{ .socket_handle = socket.socket.handle, .header = header, .data = data, .splat = splat } });
    const count = result.net_write catch return error.ConnectionClosed;
    if (count == 0) return error.ConnectionClosed;
    return count;
}
