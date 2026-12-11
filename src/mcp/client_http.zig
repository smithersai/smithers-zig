//! Outbound MCP Streamable HTTP over a caller's guarded egress transport.
const std = @import("std");
const json = @import("../rpc/json.zig");
const secret = @import("../secrets/binding.zig");
const rpc = @import("client_rpc.zig");
const events = @import("client_events.zig");
const cancellation = @import("client_http_cancel.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = rpc.Error;
const Redacted = secret.Redacted;
const close_ms = 1000;
const max_token = 16 * 1024;
const max_url = 64 * 1024;
const max_session = 4096;
const max_frame = 16 * 1024 * 1024;
const max_stream = 64 * 1024 * 1024;

pub const Headers = struct {
    session: ?Redacted,
    protocol: ?[]const u8,
};

pub const Token = struct {
    context: ?*anyopaque,
    /// Returns the refreshed bearer from storage valid for this message.
    get: *const fn (?*anyopaque, Allocator, Io, Io.Timeout) Error!Redacted,
};

pub const Request = struct {
    endpoint: Redacted,
    method: enum { post, delete },
    headers: Headers,
    bearer: ?Redacted,
    /// POST uses application/json and accepts application/json and text/event-stream.
    body: []const u8,
    deadline: Io.Timeout,
    redirect: enum { manual } = .manual,
    tracing: enum { redacted } = .redacted,
};

pub const Body = struct {
    context: ?*anyopaque,
    /// Zero is EOF. Each read respects the shared exchange deadline.
    read: *const fn (?*anyopaque, Io, []u8, Io.Timeout) Error!usize,
    /// Release the owned response, aborting an unread stream immediately.
    finish: *const fn (?*anyopaque, Io, bool) void,
};

pub const Response = struct {
    status: u16,
    content_type: ?[]const u8 = null,
    session: ?Redacted = null,
    body: ?Body = null,
};

pub const Cancellation = struct {
    endpoint: Redacted,
    headers: Headers,
    authorization: ?Token,
    body: []const u8,
    deadline: Io.Timeout,
};

pub const Transport = struct {
    context: ?*anyopaque,
    /// Enforce the host's destination grants and pinning. Never follow a
    /// redirect or retain request material. Response headers borrow through
    /// release of the body or the request allocator, whichever comes first.
    send: *const fn (?*anyopaque, Allocator, Io, Request) Error!Response,
    /// May copy and enqueue bounded cancellation within the caller's egress
    /// scope. This call never waits or performs a credential lookup. Its host
    /// owns cancellation lifetime when overriding the session's native queue.
    cancel: ?*const fn (?*anyopaque, Io, Cancellation) bool = null,
};

pub const Limits = struct {
    frame: usize = 1024 * 1024,
    outbound: usize = 1024 * 1024,
    stream: usize = 16 * 1024 * 1024,
    server_requests: usize = 32,

    fn valid(limits: Limits) bool {
        return limits.frame > 0 and limits.frame <= max_frame and
            limits.outbound > 0 and limits.outbound <= max_frame and
            limits.stream > 0 and limits.stream <= max_stream and
            limits.server_requests > 0 and limits.server_requests <= 4096;
    }
};

pub const Diagnostics = struct {
    context: ?*anyopaque,
    close_failed: *const fn (?*anyopaque, Error) void,
};

pub const Options = struct {
    endpoint: []const u8,
    authorization: ?Token = null,
    limits: Limits = .{},
    diagnostics: ?Diagnostics = null,
    /// Queue capacity when egress provides no cancellation override. Zero disables it.
    cancellation_capacity: usize = cancellation.default_capacity,
};

pub const Session = struct {
    allocator: Allocator,
    io: Io,
    egress: Transport,
    settings: Options,
    endpoint: []u8,
    background: ?*cancellation.Queue = null,
    session_id: ?[]u8 = null,
    protocol: ?[]u8 = null,
    terminal: ?Error = null,
    closed: bool = false,
    operation: Io.Mutex = .init,
    lifetime: Io.Mutex = .init,
    closing: bool = false,
    waiter: ?*Io.Event = null,

    /// Keep the session and egress alive until the owning McpClient and all
    /// callers have joined. Concurrent-capable I/O shares the supplied allocator,
    /// authorization and egress ports across scoped calls and advisory cancellation.
    pub fn init(allocator: Allocator, io: Io, egress: Transport, settings: Options) Error!Session {
        if (!settings.limits.valid() or !admitEndpoint(settings.endpoint, settings.authorization != null))
            return error.ProtocolError;
        if (settings.cancellation_capacity > cancellation.maximum_capacity) return error.ProtocolError;
        const endpoint = try allocator.dupe(u8, settings.endpoint);
        errdefer allocator.free(endpoint);
        const queue = if (egress.cancel == null and settings.cancellation_capacity != 0)
            try cancellation.Queue.init(allocator, io, egress, Redacted.init(endpoint), settings.authorization, settings.cancellation_capacity)
        else
            null;
        var owned = settings;
        owned.endpoint = endpoint;
        return .{ .allocator = allocator, .io = io, .egress = egress, .settings = owned, .endpoint = endpoint, .background = queue };
    }

    pub fn transport(session: *Session) rpc.Transport {
        return .{ .context = session, .exchange = exchange, .notify = notify, .close = close };
    }

    pub fn deinit(session: *Session) void {
        session.end();
        if (session.background) |queue| queue.destroy();
        if (session.session_id) |value| session.clearSecret(value);
        if (session.protocol) |text| session.allocator.free(text);
        session.clearSecret(session.endpoint);
        session.* = undefined;
    }

    fn exchange(context: *anyopaque, allocator: Allocator, io: Io, request: rpc.Request) Error![]u8 {
        const session: *Session = @ptrCast(@alignCast(context));
        if (!session.sameIo(io) or request.id > json.max_safe_integer) return error.ProtocolError;
        try session.operation.lock(io);
        defer session.operation.unlock(io);
        try session.active();
        const timeout = try deadline(io, request.timeout_ms);
        var dispatched = false;
        return session.bounded(receive, .{ session, allocator, request, timeout, &dispatched }, allocator, timeout, true, freeFrame) catch |err| {
            if (err == error.ProtocolError) session.latch(err);
            if ((err == error.Timeout or err == error.Canceled) and dispatched and
                !std.mem.eql(u8, request.method, "initialize")) session.cancel(request.id, request.timeout_ms);
            return err;
        };
    }

    fn notify(context: *anyopaque, io: Io, bytes: []const u8, timeout_ms: u64) Error!void {
        const session: *Session = @ptrCast(@alignCast(context));
        if (!session.sameIo(io)) return error.ProtocolError;
        try session.operation.lock(io);
        defer session.operation.unlock(io);
        try session.active();
        const timeout = try deadline(io, timeout_ms);
        session.bounded(deliver, .{ session, bytes, timeout }, session.allocator, timeout, true, keepVoid) catch |err| {
            if (err == error.ProtocolError) session.latch(err);
            return err;
        };
    }

    fn close(context: *anyopaque, io: Io) void {
        const session: *Session = @ptrCast(@alignCast(context));
        if (session.sameIo(io)) session.end();
    }

    fn active(session: *Session) Error!void {
        if (session.closed or session.isClosing()) return error.ConnectionClosed;
        session.observeBackground();
        if (session.terminal) |err| return err;
        try session.io.checkCancel();
    }

    fn observeBackground(session: *Session) void {
        const queue = session.background orelse return;
        const signal = queue.terminal() orelse return;
        switch (signal) {
            .expired => {
                session.forgetSession();
                if (session.terminal == null) session.terminal = error.ConnectionClosed;
            },
            .redirected => {
                session.forgetSession();
                if (session.terminal == null) session.terminal = error.ProtocolError;
            },
            .protocol => if (session.terminal == null) {
                session.terminal = error.ProtocolError;
            },
        }
    }

    fn latch(session: *Session, err: Error) void {
        if (session.terminal == null) session.terminal = err;
        if (session.background) |queue| queue.stop();
        session.observeBackground();
    }

    fn isClosing(session: *Session) bool {
        session.lifetime.lockUncancelable(session.io);
        defer session.lifetime.unlock(session.io);
        return session.closing;
    }

    fn watch(session: *Session, wake: *Io.Event) Error!void {
        session.lifetime.lockUncancelable(session.io);
        defer session.lifetime.unlock(session.io);
        if (session.closing) return error.ConnectionClosed;
        session.waiter = wake;
    }

    fn unwatch(session: *Session) void {
        session.lifetime.lockUncancelable(session.io);
        defer session.lifetime.unlock(session.io);
        session.waiter = null;
    }

    fn startClosing(session: *Session) void {
        session.lifetime.lockUncancelable(session.io);
        defer session.lifetime.unlock(session.io);
        session.closing = true;
        if (session.background) |queue| queue.seal();
        if (session.waiter) |event| event.set(session.io);
    }

    fn bounded(session: *Session, comptime run: anytype, args: std.meta.ArgsTuple(@TypeOf(run)), allocator: Allocator, timeout: Io.Timeout, watch_close: bool, comptime discard: anytype) @typeInfo(@TypeOf(run)).@"fn".return_type.? {
        const Args = std.meta.ArgsTuple(@TypeOf(run));
        const Result = @typeInfo(@TypeOf(run)).@"fn".return_type.?;
        const Task = struct {
            fn execute(event: *Io.Event, runtime: Io, values: Args) Result {
                defer event.set(runtime);
                return @call(.auto, run, values);
            }
        };
        const io = session.io;
        var wake: Io.Event = .unset;
        if (watch_close) try session.watch(&wake);
        defer if (watch_close) session.unwatch();
        var task = io.concurrent(Task.execute, .{ &wake, io, args }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => {
                const result = @call(.auto, run, args);
                if (watch_close and session.isClosing()) {
                    if (result) |value| discard(allocator, value) else |_| {}
                    return error.ConnectionClosed;
                }
                return result;
            },
        };
        wake.waitTimeout(io, timeout) catch |err| {
            if (task.cancel(io)) |value| discard(allocator, value) else |_| {}
            return if (watch_close and session.isClosing()) error.ConnectionClosed else err;
        };
        if (watch_close and session.isClosing()) {
            if (task.cancel(io)) |value| discard(allocator, value) else |_| {}
            return error.ConnectionClosed;
        }
        return task.await(io);
    }

    fn sameIo(session: *const Session, io: Io) bool {
        return session.io.vtable == io.vtable and session.io.userdata == io.userdata;
    }

    fn headers(session: *const Session) Headers {
        return .{
            .session = if (session.session_id) |value| Redacted.init(value) else null,
            .protocol = session.protocol,
        };
    }

    fn clearSecret(session: *const Session, bytes: []u8) void {
        std.crypto.secureZero(u8, bytes);
        session.allocator.free(bytes);
    }

    fn forgetSession(session: *Session) void {
        if (session.session_id) |value| session.clearSecret(value);
        session.session_id = null;
    }

    fn prepare(session: *Session, allocator: Allocator, method: @FieldType(Request, "method"), bytes: []const u8, timeout: Io.Timeout) Error!Request {
        try checkDeadline(session.io, timeout);
        if (method == .post and (bytes.len == 0 or bytes.len > session.settings.limits.outbound or !std.unicode.utf8ValidateSlice(bytes)))
            return error.ProtocolError;
        const bearer = if (session.settings.authorization) |provider|
            try provider.get(provider.context, allocator, session.io, timeout)
        else
            null;
        if (bearer) |value| if (!visible(value.reveal(), max_token)) return error.ProtocolError;
        try checkDeadline(session.io, timeout);
        return .{
            .endpoint = Redacted.init(session.endpoint),
            .method = method,
            .headers = session.headers(),
            .bearer = bearer,
            .body = bytes,
            .deadline = timeout,
        };
    }

    fn post(session: *Session, allocator: Allocator, bytes: []const u8, timeout: Io.Timeout, dispatched: ?*bool) Error!Response {
        try session.active();
        const request = try session.prepare(allocator, .post, bytes, timeout);
        try session.active();
        if (dispatched) |sent| sent.* = true;
        const response = try session.egress.send(session.egress.context, allocator, session.io, request);
        errdefer finish(session.io, response.body, false);
        if (response.status == 404 and request.headers.session != null) {
            session.forgetSession();
            session.latch(error.ConnectionClosed);
            return error.ConnectionClosed;
        }
        if (response.status == 0 or (response.status >= 300 and response.status < 400)) {
            session.forgetSession();
            session.latch(error.ProtocolError);
            return error.ProtocolError;
        }
        if (response.status < 200 or response.status > 299) return error.ProtocolError;
        return response;
    }

    fn deliver(session: *Session, bytes: []const u8, timeout: Io.Timeout) Error!void {
        var arena = std.heap.ArenaAllocator.init(session.allocator);
        defer arena.deinit();
        const response = try session.post(arena.allocator(), bytes, timeout, null);
        var complete = false;
        defer finish(session.io, response.body, complete);
        if (response.status != 202) return error.ProtocolError;
        if (response.body) |body| {
            var first: [1]u8 = undefined;
            if (try session.read(body, &first, timeout) != 0) return error.ProtocolError;
        }
        complete = true;
    }

    fn read(session: *const Session, stream: Body, bytes: []u8, timeout: Io.Timeout) Error!usize {
        try checkDeadline(session.io, timeout);
        const count = try stream.read(stream.context, session.io, bytes, timeout);
        if (count > bytes.len) return error.ProtocolError;
        return count;
    }

    fn receive(session: *Session, allocator: Allocator, request: rpc.Request, timeout: Io.Timeout, dispatched: *bool) Error![]u8 {
        var arena = std.heap.ArenaAllocator.init(session.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const response = try session.post(scratch, request.bytes, timeout, dispatched);
        var complete = false;
        defer finish(session.io, response.body, complete);
        const initialize = std.mem.eql(u8, request.method, "initialize");
        if (initialize) {
            if (response.session) |header| {
                const value = header.reveal();
                if (!visible(value, max_session)) return error.ProtocolError;
                const copy = try session.allocator.dupe(u8, value);
                session.forgetSession();
                session.session_id = copy;
            }
        }
        const stream = response.body orelse return error.ConnectionClosed;
        const header = response.content_type orelse return error.ProtocolError;
        const separator = std.mem.findScalar(u8, header, ';') orelse header.len;
        const media = std.mem.trim(u8, header[0..separator], " \t");
        var received: Messages = .{ .id = request.id, .initialize = initialize, .timeout = timeout };
        if (std.ascii.eqlIgnoreCase(media, "application/json")) {
            var body: std.ArrayList(u8) = .empty;
            defer body.deinit(scratch);
            var block: [8192]u8 = undefined;
            while (true) {
                const count = try session.read(stream, &block, timeout);
                if (count == 0) break;
                if (count > session.settings.limits.frame - body.items.len) return error.ProtocolError;
                try body.appendSlice(scratch, block[0..count]);
            }
            complete = true;
            return (try session.inspect(allocator, &received, body.items)) orelse error.ConnectionClosed;
        }
        if (!std.ascii.eqlIgnoreCase(media, "text/event-stream")) return error.ProtocolError;
        return session.receiveEvents(allocator, &received, stream);
    }

    fn receiveEvents(session: *Session, allocator: Allocator, received: *Messages, stream: Body) Error![]u8 {
        var decoder = events.Decoder.init(session.allocator, session.settings.limits.frame, session.settings.limits.stream);
        defer decoder.deinit();
        var block: [8192]u8 = undefined;
        while (true) {
            const count = try session.read(stream, &block, received.timeout);
            if (count == 0) return error.ConnectionClosed;
            decoder.admit(count) catch return error.ProtocolError;
            var rest: []const u8 = block[0..count];
            while (decoder.next(&rest) catch |err| return frameError(err)) |bytes| {
                if (try session.inspect(allocator, received, bytes)) |answer| return answer;
            }
        }
    }

    fn inspect(session: *Session, allocator: Allocator, received: *Messages, raw: []const u8) Error!?[]u8 {
        var arena = std.heap.ArenaAllocator.init(session.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const bytes = if (std.mem.startsWith(u8, raw, "\xef\xbb\xbf")) raw[3..] else raw;
        const document = (try rpc.inbound(scratch, bytes, session.settings.limits.frame)) orelse return error.ProtocolError;
        const items = if (document == .array) document.array.items else &.{document};
        var tagged = false;
        var selected: ?json.Json = null;
        var protocol: ?[]const u8 = null;
        for (items) |item| {
            if (item != .object or !item.object.contains("jsonrpc")) continue;
            tagged = true;
            switch (try rpc.classify(item.object)) {
                .notification => {},
                .request => |server| {
                    if (received.served == session.settings.limits.server_requests) return error.ProtocolError;
                    received.served += 1;
                    const response = try server.response(scratch);
                    try session.deliver(response, received.timeout);
                },
                .reply => |reply| {
                    const id = reply.id orelse continue;
                    if (id != received.id) return error.ProtocolError;
                    if (selected != null) continue;
                    selected = item;
                    if (received.initialize and reply.body == .result and reply.body.result == .object) {
                        const result = reply.body.result.object;
                        if (result.get("protocolVersion")) |value| if (value == .string) {
                            protocol = value.string;
                        };
                    }
                },
            }
        }
        if (!tagged) return error.ProtocolError;
        const answer = selected orelse return null;
        const response = try std.json.Stringify.valueAlloc(allocator, answer, .{});
        errdefer allocator.free(response);
        if (response.len > session.settings.limits.frame) return error.ProtocolError;
        if (protocol) |text| {
            if (!visible(text, 128)) return error.ProtocolError;
            const copy = try session.allocator.dupe(u8, text);
            if (session.protocol) |prior| session.allocator.free(prior);
            session.protocol = copy;
        }
        return response;
    }

    fn cancel(session: *Session, id: u64, timeout_ms: u64) void {
        if (session.closed or session.isClosing() or session.terminal != null) return;
        session.observeBackground();
        if (session.terminal != null) return;
        var buffer: [150]u8 = undefined;
        const frame = rpc.cancellation(&buffer, id) catch return;
        if (frame.len > session.settings.limits.outbound) return;
        const timeout = deadline(session.io, timeout_ms) catch return;
        const protection = session.io.swapCancelProtection(.blocked);
        defer _ = session.io.swapCancelProtection(protection);
        const work: Cancellation = .{
            .endpoint = Redacted.init(session.endpoint),
            .headers = session.headers(),
            .authorization = session.settings.authorization,
            .body = frame,
            .deadline = timeout,
        };
        if (session.egress.cancel) |offer| {
            _ = offer(session.egress.context, session.io, work);
        } else if (session.background) |queue| {
            _ = queue.offer(work);
        }
    }

    fn end(session: *Session) void {
        session.startClosing();
        session.operation.lockUncancelable(session.io);
        defer session.operation.unlock(session.io);
        if (session.closed) return;
        session.closed = true;
        if (session.background) |queue| queue.stop();
        session.observeBackground();
        if (session.session_id == null) return;
        defer session.forgetSession();
        const protection = session.io.swapCancelProtection(.blocked);
        defer _ = session.io.swapCancelProtection(protection);
        const timeout = deadline(session.io, close_ms) catch return;
        session.bounded(delete, .{ session, timeout }, session.allocator, timeout, false, keepVoid) catch |err| {
            if (session.settings.diagnostics) |port| port.close_failed(port.context, err);
        };
    }

    fn delete(session: *Session, timeout: Io.Timeout) Error!void {
        var arena = std.heap.ArenaAllocator.init(session.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const request = try session.prepare(scratch, .delete, &.{}, timeout);
        const response = try session.egress.send(session.egress.context, scratch, session.io, request);
        finish(session.io, response.body, response.body == null);
    }
};

fn freeFrame(allocator: Allocator, bytes: []u8) void {
    allocator.free(bytes);
}

fn keepVoid(_: Allocator, _: void) void {}

const Messages = struct {
    id: u64,
    initialize: bool,
    timeout: Io.Timeout,
    served: usize = 0,
};

fn frameError(err: events.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.FrameLimit => error.ProtocolError,
    };
}

fn admitEndpoint(endpoint: []const u8, authenticated: bool) bool {
    if (endpoint.len == 0 or endpoint.len > max_url) return false;
    for (endpoint) |byte| if (byte <= ' ' or byte == 0x7f or byte == '\\') return false;
    const uri = std.Uri.parse(endpoint) catch return false;
    if (uri.user != null or uri.password != null or uri.fragment != null) return false;
    const name = uri.host orelse return false;
    if (name.isEmpty()) return false;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) return true;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "http")) return false;
    if (!authenticated) return true;
    var buffer: [253]u8 = undefined;
    const host = name.toRaw(&buffer) catch return false;
    if (std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "[::1]")) return true;
    const ip = Io.net.Ip4Address.parse(host, 0) catch return false;
    return ip.bytes[0] == 127;
}

fn deadline(io: Io, milliseconds: u64) Error!Io.Timeout {
    if (milliseconds == 0 or milliseconds > json.max_safe_integer) return error.ProtocolError;
    const duration: Io.Clock.Duration = .{ .clock = .awake, .raw = .fromMilliseconds(@intCast(milliseconds)) };
    return .{ .deadline = .fromNow(io, duration) };
}

fn checkDeadline(io: Io, timeout: Io.Timeout) Error!void {
    try io.checkCancel();
    if (timeout.deadline.durationFromNow(io).raw.nanoseconds <= 0) return error.Timeout;
}

fn visible(value: []const u8, limit: usize) bool {
    if (value.len == 0 or value.len > limit) return false;
    for (value) |byte| if (byte <= ' ' or byte > 0x7e) return false;
    return true;
}

fn finish(io: Io, body: ?Body, complete: bool) void {
    const stream = body orelse return;
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    stream.finish(stream.context, io, complete);
}

test {
    _ = @import("client_http_conformance.zig");
    _ = @import("client_http_cancel_conformance.zig");
}
