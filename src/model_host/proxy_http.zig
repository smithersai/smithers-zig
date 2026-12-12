//! std.http delivery for the model proxy. The listener owns each connection.
const std = @import("std");
const observation = @import("../model/proxy_observation.zig");
const proxy = @import("../model/proxy_server.zig");
const wire = @import("../model/proxy_wire.zig");
const trace = @import("../observability/http_trace.zig");

const Io = std.Io;
const Http = std.http;
const Request = Http.Server.Request;

/// Serves the parsed request and makes the response connection-close. The
/// caller closes the stream on exit, including cancellation or a partial body.
pub fn serve(options: proxy.Options, allocator: std.mem.Allocator, io: Io, request: *Request) proxy.Error!u16 {
    var connection: Connection = .{ .request = request };
    var request_id: ?[]const u8 = null;
    var ambiguous_id = false;
    var trace_headers: trace.Decoder = .{};
    var headers = request.iterateHeaders();
    while (headers.next()) |header| {
        trace_headers.add(header);
        if (std.ascii.eqlIgnoreCase(header.name, wire.request_id_header)) {
            if (request_id != null) ambiguous_id = true;
            request_id = header.value;
        }
    }
    const parent = if (trace_headers.decode()) |remote| remote.context else null;
    var configured = options;
    var http = if (options.observations) |services|
        if (services.parent == null) observation.HttpSpan.begin(services, io, .server, parent, request.head.method) else null
    else
        null;
    defer if (http) |*span| span.finish();
    if (http) |*span| configured.observations.?.parent = span.span.current();
    const result = proxy.serve(configured, allocator, io, .{
        .context = &connection,
        .method = request.head.method,
        .request_id = if (ambiguous_id) null else request_id,
        .trace_parent = parent,
        .content_length = request.head.content_length,
        .read = Connection.read,
    }, .{
        .context = &connection,
        .begin = Connection.begin,
        .write = Connection.write,
        .heartbeat = Connection.heartbeat,
        .finish = Connection.finish,
        .wait_peer = Connection.waitPeer,
    });
    if (http) |*span| {
        span.status = connection.status;
        if (result) |_| {
            span.outcome = .success;
        } else |err| {
            span.outcome = if (err == error.Canceled) .interrupted else .failed;
        }
    }
    return result;
}

const Connection = struct {
    request: *Request,
    input: ?*Io.Reader = null,
    input_buffer: [8192]u8 = undefined,
    output: ?Http.BodyWriter = null,
    status: ?u16 = null,

    fn read(pointer: ?*anyopaque, io: Io, buffer: []u8) (Io.Cancelable || error{ModelProxyRead})!usize {
        const connection: *Connection = @ptrCast(@alignCast(pointer.?));
        const input = connection.input orelse started: {
            const reader = connection.request.readerExpectContinue(&connection.input_buffer) catch {
                try io.checkCancel();
                return error.ModelProxyRead;
            };
            connection.input = reader;
            break :started reader;
        };
        const data = input.peekGreedy(1) catch |err| {
            try io.checkCancel();
            if (err == error.EndOfStream and connection.request.server.reader.state == .ready) return 0;
            return error.ModelProxyRead;
        };
        const count = @min(buffer.len, data.len);
        @memcpy(buffer[0..count], data[0..count]);
        input.toss(count);
        return count;
    }

    fn begin(pointer: ?*anyopaque, io: Io, head: proxy.Head) proxy.Error!void {
        const connection: *Connection = @ptrCast(@alignCast(pointer.?));
        if (connection.output != null or head.status < 200 or head.status > 599) return error.ModelProxyWrite;
        var headers: [4]Http.Header = undefined;
        if (head.headers.len > headers.len) return error.ModelProxyWrite;
        for (head.headers, headers[0..head.headers.len]) |header, *out| out.* = .{ .name = header.name, .value = header.value };
        // A rejected request must not solicit a body that will be discarded.
        connection.request.head.expect = null;
        const version = connection.request.head.version;
        connection.output = connection.request.respondStreaming(&.{}, .{ .respond_options = .{
            .version = version,
            .status = @fromBackingInt(@as(u10, @intCast(head.status))),
            .keep_alive = false,
            .extra_headers = headers[0..head.headers.len],
            .transfer_encoding = if (version == .@"HTTP/1.0") .none else null,
        } }) catch return writeFailure(io);
        connection.status = head.status;
        try flush(&connection.output.?, io);
    }

    fn write(pointer: ?*anyopaque, io: Io, bytes: []const u8) proxy.Error!void {
        const connection: *Connection = @ptrCast(@alignCast(pointer.?));
        const output = if (connection.output) |*body| body else return error.ModelProxyWrite;
        output.writer.writeAll(bytes) catch return writeFailure(io);
        try flush(output, io);
    }

    fn heartbeat(pointer: ?*anyopaque, io: Io) proxy.Error!void {
        return write(pointer, io, "\n");
    }

    fn waitPeer(pointer: ?*anyopaque, io: Io) proxy.Error!void {
        const connection: *Connection = @ptrCast(@alignCast(pointer.?));
        // Request admission has consumed its body and the response is
        // connection-close. The body producer only touches the writer now.
        const reader = connection.request.server.reader.in;
        _ = reader.peekGreedy(1) catch |err| {
            try io.checkCancel();
            if (err == error.EndOfStream) return;
            return error.ModelProxyWrite;
        };
        // A pipelined request may already be buffered. Leave it in place
        // and let bounded heartbeat writes monitor the response side.
    }

    fn finish(pointer: ?*anyopaque, io: Io) proxy.Error!void {
        const connection: *Connection = @ptrCast(@alignCast(pointer.?));
        const output = if (connection.output) |*body| body else return error.ModelProxyWrite;
        output.end() catch return writeFailure(io);
    }

    fn flush(output: *Http.BodyWriter, io: Io) proxy.Error!void {
        output.flush() catch return writeFailure(io);
    }
};

fn writeFailure(io: Io) proxy.Error {
    io.checkCancel() catch return error.Canceled;
    return error.ModelProxyWrite;
}

test {
    _ = @import("proxy_http_conformance.zig");
}
