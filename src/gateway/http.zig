//! Scoped native HTTP/1 transport for the headless gateway.
const std = @import("std");
const gateway = @import("../gateway.zig");
const http_trace = @import("../observability/http_trace.zig");
const trace = @import("../observability/trace.zig");
const Io = std.Io;
const Http = std.http;

pub const terminal_upgrade = @import("terminal_upgrade.zig");

pub const Stage = enum { bind, accept, head, body, dispatch, write, deadline, tracing };
pub const Observer = struct {
    context: ?*anyopaque,
    failed: *const fn (?*anyopaque, Stage, anyerror) void,
};

pub const Options = struct {
    request_timeout: Io.Duration = .fromSeconds(300),
    kernel_backlog: u31 = 64,
    observer: ?Observer = null,
    tracing: ?Tracing = null,
    terminal: ?terminal_upgrade.Endpoint = null,
};

pub const Tracing = struct {
    tracer: trace.Tracer,
    /// Use local policy when trace identities from peers should be ignored.
    policy: http_trace.Policy = .propagated,
};

pub const Server = struct {
    gateway: gateway.Gateway,
    socket: Io.net.Server,
    options: Options,

    pub const Start = union(enum) { ready: Server, refused: gateway.GatewayError };

    pub fn listen(io: Io, host: gateway.Gateway, options: Options) Io.Cancelable!Start {
        if (host.options.bindRefusal(host.health.runtime_bridge != null)) |refusal| return .{ .refused = refusal };
        if (options.request_timeout.nanoseconds <= 0 or options.kernel_backlog == 0)
            return bindingFailed("The native gateway requires a positive request timeout and listen backlog");
        const name = host.options.host;
        const bind_address: Io.net.IpAddress = if (std.mem.eql(u8, name, "localhost"))
            .{ .ip4 = .loopback(host.options.port) }
        else
            Io.net.IpAddress.parse(name, host.options.port) catch |err| {
                report(options.observer, .bind, err);
                return bindingFailed("The native gateway bind address must be an IP literal or localhost");
            };
        const socket = bind_address.listen(io, .{ .kernel_backlog = options.kernel_backlog }) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            report(options.observer, .bind, err);
            return bindingFailed("The gateway socket could not be bound");
        };
        return .{ .ready = .{ .gateway = host, .socket = socket, .options = options } };
    }

    pub fn address(server: *const Server) Io.net.IpAddress {
        return server.socket.socket.address;
    }

    pub fn close(server: *Server, io: Io) void {
        server.socket.deinit(io);
        server.* = undefined;
    }

    /// The caller owns accept-loop concurrency and must join all requests
    /// before closing the server. A connection serves exactly one request.
    pub fn serveOne(server: *Server, allocator: std.mem.Allocator, io: Io) !void {
        const stream = try server.accept(io);
        return server.serveAccepted(allocator, io, stream);
    }

    /// Bound request concurrency. Fatal accept or I/O capacity errors stop all
    /// sibling workers and join their request scopes before returning.
    pub fn run(server: *Server, allocator: std.mem.Allocator, io: Io, max_connections: usize) !void {
        const max_workers = 64;
        if (max_connections == 0 or max_connections > max_workers) return error.InvalidConcurrency;
        const Result = union(enum) { worker: anyerror!void };
        var results: [max_workers]Result = undefined;
        var tasks = Io.Select(Result).init(io, &results);
        defer tasks.cancelDiscard();
        for (0..max_connections) |_| try tasks.concurrent(.worker, acceptLoop, .{ server, allocator, io });
        return (try tasks.await()).worker;
    }

    fn acceptLoop(server: *Server, allocator: std.mem.Allocator, io: Io) !void {
        while (true) {
            const stream = server.accept(io) catch |err| switch (err) {
                error.ConnectionAborted => continue,
                else => return err,
            };
            server.serveAccepted(allocator, io, stream) catch |err| switch (err) {
                error.Canceled, error.ConcurrencyUnavailable, error.OutOfMemory => return err,
                // The connection has closed and its failure was observed in
                // its own scope. A malformed peer cannot stop the listener.
                else => continue,
            };
        }
    }

    fn accept(server: *Server, io: Io) !Io.net.Stream {
        return server.socket.accept(io) catch |err| {
            if (err != error.Canceled) report(server.options.observer, .accept, err);
            return err;
        };
    }

    fn serveAccepted(server: *Server, allocator: std.mem.Allocator, io: Io, stream: Io.net.Stream) !void {
        defer stream.close(io);
        const Result = union(enum) { handled: anyerror!void, deadline: Io.Cancelable!void };
        var results: [2]Result = undefined;
        var race = Io.Select(Result).init(io, &results);
        defer race.cancelDiscard();
        const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = server.options.request_timeout } };
        try race.concurrent(.deadline, Io.Timeout.sleep, .{ timeout.toDeadline(io), io });
        try race.concurrent(.handled, handle, .{ server, allocator, io, stream });
        switch (try race.await()) {
            .handled => |result| try result,
            .deadline => |timer| {
                try timer;
                report(server.options.observer, .deadline, error.RequestTimeout);
                return error.RequestTimeout;
            },
        }
    }

    fn handle(server: *const Server, allocator: std.mem.Allocator, io: Io, socket: Io.net.Stream) !void {
        var in_buffer: [16 * 1024]u8 = undefined;
        var out_buffer: [4096]u8 = undefined;
        var input = socket.reader(io, &in_buffer);
        var output = socket.writer(io, &out_buffer);
        var protocol = Http.Server.init(&input.interface, &output.interface);
        var request = protocol.receiveHead() catch |err| {
            if (input.err) |cause| if (cause == error.Canceled) return error.Canceled;
            const cause = @as(?anyerror, input.err) orelse err;
            report(server.options.observer, .head, cause);
            switch (err) {
                error.HttpHeadersInvalid => try bareResponse(&output.interface, .bad_request),
                error.HttpHeadersOversize => try bareResponse(&output.interface, .request_header_fields_too_large),
                else => return cause,
            }
            return;
        };
        return serveHead(server.gateway, server.options, allocator, io, &request, .{ .input = &input.err, .output = &output.err, .stream = socket });
    }
};

const WireErrors = struct {
    input: ?*const ?Io.net.Stream.Reader.Error = null,
    output: ?*const ?Io.net.Stream.Writer.Error = null,
    stream: ?Io.net.Stream = null,

    fn checkCancel(wire: WireErrors) Io.Cancelable!void {
        if (wire.input) |input| if (input.*) |err| if (err == error.Canceled) return error.Canceled;
        if (wire.output) |output| if (output.*) |err| if (err == error.Canceled) return error.Canceled;
    }
};

fn serveHead(host: gateway.Gateway, options: Options, allocator: std.mem.Allocator, io: Io, request: *Http.Server.Request, wire: WireErrors) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var conn: Connection = .{ .request = request, .observer = options.observer };
    var decoder: http_trace.Decoder = .{};
    const collect_peer = if (options.tracing) |tracing| tracing.policy == .propagated else false;
    var ingress = conn.ingress(scratch, if (collect_peer) &decoder else null) catch |err| switch (err) {
        error.AmbiguousRequest => {
            report(options.observer, .head, err);
            return Connection.send(&conn, io, .{ .status = .bad_request });
        },
        error.UnsupportedExpectation => {
            report(options.observer, .head, err);
            return Connection.send(&conn, io, .{ .status = .expectation_failed });
        },
        error.UnsupportedEncoding => {
            report(options.observer, .head, err);
            return Connection.send(&conn, io, .{ .status = .unsupported_media_type });
        },
        else => return err,
    };
    var exchange: ?http_trace.Exchange = null;
    if (options.tracing) |tracing| {
        if (tracing.policy != .disabled) {
            exchange = http_trace.beginServerRemote(tracing.tracer, null, ingress.method, decoder.decode(), .{
                .policy = tracing.policy,
            }) catch |err| block: {
                if (err != error.Canceled) report(options.observer, .tracing, err);
                break :block null;
            };
        }
    }
    defer if (exchange) |*active| active.deinit();
    if (exchange) |*active| ingress.trace_context = active.current();

    const result = if (options.terminal != null and terminal_upgrade.matches(ingress.target))
        dispatchTerminal(host, options.terminal.?, scratch, io, ingress, &conn, wire)
    else
        dispatchHead(host, scratch, io, ingress, &conn, wire);
    if (exchange) |*active| completeTrace(active, options.tracing.?.tracer.io, options.observer, conn.status, result);
    return result;
}

fn dispatchTerminal(host: gateway.Gateway, endpoint: terminal_upgrade.Endpoint, allocator: std.mem.Allocator, io: Io, ingress: gateway.Request, conn: *Connection, wire: WireErrors) !void {
    terminal_upgrade.serve(endpoint, host.options, allocator, io, ingress, conn.request, wire.stream, &conn.status) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        try wire.checkCancel();
        report(conn.observer, if (conn.status == null) .dispatch else .write, err);
        if (conn.status == null) try Connection.send(conn, io, .{ .status = .internal_server_error });
        return err;
    };
}

fn dispatchHead(host: gateway.Gateway, allocator: std.mem.Allocator, io: Io, ingress: gateway.Request, conn: *Connection, wire: WireErrors) !void {
    host.handle(allocator, io, ingress, .{ .context = conn, .send = Connection.send, .stream = Connection.startStream }) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        try wire.checkCancel();
        const write_error = if (wire.output) |output| @as(?anyerror, output.*) else null;
        report(conn.observer, if (conn.status != null) .write else .dispatch, write_error orelse err);
        if (conn.status == null) try Connection.send(conn, io, .{ .status = .internal_server_error });
        return err;
    };
    if (conn.status == null) {
        report(conn.observer, .dispatch, error.MissingGatewayResponse);
        try Connection.send(conn, io, .{ .status = .internal_server_error });
        return error.MissingGatewayResponse;
    }
}

fn completeTrace(exchange: *http_trace.Exchange, io: Io, observer: ?Observer, status: ?Http.Status, result: anyerror!void) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    const finalized = if (result) |_| exchange.response(status orelse .internal_server_error) else |err| block: {
        if (err != error.Canceled and status == .internal_server_error) break :block exchange.response(.internal_server_error);
        if (status) |attempted| exchange.recordResponseStatus(attempted) catch |failure| report(observer, .tracing, failure);
        if (err == error.Canceled) break :block exchange.finish(.interrupted);
        break :block exchange.finish(.{ .failure = &.{.{ .name = @errorName(err), .message = @errorName(err) }} });
    };
    _ = finalized catch |err| report(observer, .tracing, err);
}

const Connection = struct {
    request: *Http.Server.Request,
    observer: ?Observer,
    input: ?*Io.Reader = null,
    body_buffer: [4096]u8 = undefined,
    status: ?Http.Status = null,

    fn ingress(conn: *Connection, allocator: std.mem.Allocator, decoder: ?*http_trace.Decoder) !gateway.Request {
        const head = conn.request.head;
        if (head.transfer_compression != .identity) return error.UnsupportedEncoding;
        var request: gateway.Request = .{
            .method = head.method,
            .target = try allocator.dupe(u8, head.target),
            .host = null,
            .content_length = head.content_length,
            .scheme = .http,
            .body = .{ .context = conn, .read = read },
        };
        var content_length = false;
        var transfer_encoding = false;
        var expect = false;
        var headers = conn.request.iterateHeaders();
        while (headers.next()) |header| {
            if (decoder) |trace_decoder| trace_decoder.add(header);
            if (std.ascii.eqlIgnoreCase(header.name, "host")) {
                try setHeader(allocator, &request.host, header.value);
            } else if (std.ascii.eqlIgnoreCase(header.name, "origin")) {
                try setHeader(allocator, &request.origin, header.value);
            } else if (std.ascii.eqlIgnoreCase(header.name, "authorization")) {
                try setHeader(allocator, &request.authorization, header.value);
            } else if (std.ascii.eqlIgnoreCase(header.name, "content-length")) {
                if (content_length or transfer_encoding or header.value.len == 0) return error.AmbiguousRequest;
                for (header.value) |byte| if (!std.ascii.isDigit(byte)) return error.AmbiguousRequest;
                content_length = true;
            } else if (std.ascii.eqlIgnoreCase(header.name, "transfer-encoding")) {
                if (transfer_encoding or content_length or !std.ascii.eqlIgnoreCase(header.value, "chunked")) return error.AmbiguousRequest;
                transfer_encoding = true;
            } else if (std.ascii.eqlIgnoreCase(header.name, "expect")) {
                if (expect or !std.mem.eql(u8, header.value, "100-continue")) return error.UnsupportedExpectation;
                expect = true;
            }
        }
        return request;
    }

    fn read(context: ?*anyopaque, io: Io, buffer: []u8) gateway.BodyError!usize {
        const conn: *Connection = @ptrCast(@alignCast(context orelse return error.Unreadable));
        const input = conn.input orelse initialized: {
            const reader = conn.request.readerExpectContinue(&conn.body_buffer) catch |err| return conn.bodyFailed(io, err);
            conn.input = reader;
            break :initialized reader;
        };
        const bytes = input.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => {
                if (conn.request.server.reader.state == .ready) return 0;
                return conn.bodyFailed(io, error.IncompleteHttpBody);
            },
            else => return conn.bodyFailed(io, err),
        };
        const len = @min(bytes.len, buffer.len);
        @memcpy(buffer[0..len], bytes[0..len]);
        input.toss(len);
        return len;
    }

    fn bodyFailed(conn: *Connection, io: Io, err: anyerror) gateway.BodyError {
        io.checkCancel() catch return error.Canceled;
        report(conn.observer, .body, err);
        return error.Unreadable;
    }

    fn send(context: ?*anyopaque, _: Io, reply: gateway.Reply) !void {
        const conn: *Connection = @ptrCast(@alignCast(context orelse return error.InvalidResponse));
        var headers: [2]Http.Header = undefined;
        const options = try conn.responseOptions(reply, &headers);
        try conn.request.respond(reply.body, options);
    }

    fn startStream(context: ?*anyopaque, io: Io, reply: gateway.Reply, producer: gateway.Producer) !void {
        const conn: *Connection = @ptrCast(@alignCast(context orelse return error.InvalidResponse));
        if (reply.body.len != 0) return error.InvalidResponse;
        var headers: [2]Http.Header = undefined;
        const options = try conn.responseOptions(reply, &headers);
        var stream_options = options;
        if (stream_options.version == .@"HTTP/1.0") stream_options.transfer_encoding = .none;
        var body = try conn.request.respondStreaming(&.{}, .{ .respond_options = stream_options });
        try body.flush();
        if (!body.isEliding()) try producer.produce(producer.context, io, .{ .context = &body, .write = chunk });
        try body.end();
    }

    fn responseOptions(conn: *Connection, reply: gateway.Reply, headers: *[2]Http.Header) !Http.Server.Request.RespondOptions {
        if (conn.status != null or @backingInt(reply.status) < 200) return error.InvalidResponse;
        var len: usize = 0;
        if (reply.content_type) |value| {
            if (!safeHeader(value)) return error.InvalidResponse;
            headers[len] = .{ .name = "content-type", .value = value };
            len += 1;
        }
        if (reply.cache_control) |value| {
            if (!safeHeader(value)) return error.InvalidResponse;
            headers[len] = .{ .name = "cache-control", .value = value };
            len += 1;
        }
        // Admission refused the request before reading its body. Do not invite
        // the upload by emitting a late 100 Continue with the final response.
        conn.request.head.expect = null;
        conn.status = reply.status;
        return .{ .version = conn.request.head.version, .status = reply.status, .extra_headers = headers[0..len], .keep_alive = false };
    }
};

fn chunk(context: ?*anyopaque, _: Io, bytes: []const u8) !void {
    const body: *Http.BodyWriter = @ptrCast(@alignCast(context orelse return error.InvalidResponse));
    try body.writer.writeAll(bytes);
    try body.flush();
}

fn setHeader(allocator: std.mem.Allocator, target: *?[]const u8, value: []const u8) !void {
    if (target.* != null or !safeHeader(value)) return error.AmbiguousRequest;
    target.* = try allocator.dupe(u8, value);
}

fn safeHeader(value: []const u8) bool {
    for (value) |byte| if (byte < 0x20 or byte > 0x7e) return false;
    return true;
}

fn bareResponse(writer: *Io.Writer, status: Http.Status) !void {
    try writer.print("HTTP/1.1 {d} {s}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", .{ @backingInt(status), status.phrase() orelse "" });
    try writer.flush();
}

fn report(observer: ?Observer, stage: Stage, err: anyerror) void {
    if (observer) |service| service.failed(service.context, stage, err);
}

fn bindingFailed(message: []const u8) Server.Start {
    return .{ .refused = .{ .code = .bind_failed, .message = message } };
}

test {
    _ = @import("http_conformance.zig");
    _ = @import("terminal_upgrade_conformance.zig");
}

test "native gateway tracing keeps request authority and telemetry failures independent" {
    try @import("trace_conformance.zig").syntheticTransport(serveHead);
}
