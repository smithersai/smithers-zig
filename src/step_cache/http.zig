//! Bounded HTTP transport using the caller's Zig standard-library client.
const std = @import("std");
const remote = @import("remote.zig");
const model = @import("model.zig");

const Error = model.CacheStoreError;

pub fn fromClient(client: *std.http.Client) remote.HttpClient {
    return .{ .context = client, .send_fn = send };
}

fn send(context: ?*const anyopaque, arena: std.mem.Allocator, io: std.Io, request: remote.Request) Error!remote.Response {
    const client: *std.http.Client = @ptrCast(@alignCast(@constCast(context orelse return error.InvalidCache)));
    if (client.io.userdata != io.userdata or client.io.vtable != io.vtable) return error.InvalidCache;
    const Outcome = union(enum) { request: Error!remote.Response, deadline: std.Io.Cancelable!void };
    var slots: [2]Outcome = undefined;
    var select: std.Io.Select(Outcome) = .init(io, &slots);
    // Both flows allocate at most from the operation arena, which lives until
    // the selected result is handled and all tasks are joined.
    defer select.cancelDiscard();
    select.concurrent(.deadline, waitDeadline, .{ io, request.deadline }) catch return error.PersistenceFailed;
    select.concurrent(.request, fetch, .{ client, arena, request }) catch return error.PersistenceFailed;
    const outcome = try select.await();
    // The losing flow may still write its own explanation, so join it first.
    select.cancelDiscard();
    switch (outcome) {
        .request => |response| return response,
        .deadline => |expired| {
            try expired;
            return refuse(request, .deadline);
        },
    }
}

fn refuse(request: remote.Request, refusal: remote.Refusal) Error {
    if (request.refusal) |slot| slot.* = refusal;
    return error.PersistenceFailed;
}

fn waitDeadline(io: std.Io, timeout: std.Io.Timeout) std.Io.Cancelable!void {
    return timeout.sleep(io);
}

fn fetch(client: *std.http.Client, arena: std.mem.Allocator, request: remote.Request) Error!remote.Response {
    const uri = std.Uri.parse(request.url) catch return error.InvalidCache;
    var headers: std.http.Client.Request.Headers = .{
        .accept_encoding = .{ .override = "identity" },
        .content_type = if (request.body == null) .omit else .{ .override = "application/json" },
    };
    const forwarded = try forwardHeaders(arena, request, &headers);
    var active = client.request(request.method, uri, .{
        .redirect_behavior = .unhandled,
        .keep_alive = false,
        .headers = headers,
        // The standard client drops privileged headers instead of sending them.
        // These cannot follow a redirect, because none is followed.
        .extra_headers = forwarded,
    }) catch |err| return requestFailed(request, err);
    defer {
        // An early return must close unread bytes without draining the socket.
        if (active.connection) |connection| connection.closing = true;
        active.deinit();
    }
    if (request.body) |body| {
        active.transfer_encoding = .{ .content_length = body.len };
        var outgoing = active.sendBody(&.{}) catch |err| return requestFailed(request, err);
        outgoing.writer.writeAll(body) catch |err| return requestFailed(request, err);
        outgoing.end() catch |err| return requestFailed(request, err);
        const connection = active.connection orelse return refuse(request, .{ .request = .{ .tag = .TransportError } });
        connection.flush() catch |err| return requestFailed(request, err);
    } else {
        active.sendBodiless() catch |err| return requestFailed(request, err);
    }
    var response = active.receiveHead(&.{}) catch |err| return requestFailed(request, err);
    const status = @backingInt(response.head.status);
    if (request.method != .GET or status < 200 or status >= 300) return .{ .status = status };
    // These statuses have no body at all, which differs from an empty one.
    if (status == 204 or status == 205) return refuse(request, .{ .body = .{ .tag = .EmptyBodyError } });
    if (response.head.content_encoding != .identity) return refuse(request, .{ .body = .{ .tag = .DecodeError } });
    if (response.head.content_length) |size| if (size > request.max_response_bytes) return refuse(request, .{ .oversized = size });
    var transfer: [1024]u8 = undefined;
    const reader = response.reader(&transfer);
    const body = reader.allocRemaining(arena, .limited(request.max_response_bytes)) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.StreamTooLong => refuse(request, .{ .oversized = request.max_response_bytes + 1 }),
        error.ReadFailed => refuse(request, .{ .body = .{ .tag = .DecodeError } }),
    };
    // The standard reader ends quietly when a peer closes before its length.
    if (response.head.content_length) |size| if (body.len < size) return refuse(request, .{ .body = .{ .tag = .DecodeError } });
    return .{ .status = status, .body = body };
}

const Reserved = enum { content_type, user_agent, owned, refused };
const reserved: std.StaticStringMapWithEql(Reserved, std.ascii.eqlIgnoreCase) = .initComptime(.{
    .{ "content-type", .content_type },
    .{ "user-agent", .user_agent },
    .{ "host", .owned },
    .{ "connection", .owned },
    .{ "content-length", .owned },
    .{ "accept-encoding", .owned },
    .{ "transfer-encoding", .refused },
    .{ "keep-alive", .refused },
    .{ "upgrade", .refused },
    .{ "expect", .refused },
});

/// Folds configured headers into the client's own, so none is sent twice.
/// The transport alone decides the host, the framing and the encoding, and as
/// Fetch does it refuses a request that would renegotiate its connection.
fn forwardHeaders(arena: std.mem.Allocator, request: remote.Request, own: *std.http.Client.Request.Headers) Error![]const std.http.Header {
    var forwarded: std.ArrayList(std.http.Header) = .empty;
    for (request.headers) |header| {
        const kind = reserved.get(header.name);
        if (kind == .owned) continue;
        if (kind == .refused) return refuse(request, .{ .request = .{ .tag = .TransportError } });
        const value = latin1(arena, header.value) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Unrepresentable => refuse(request, .{ .request = .{ .tag = .TransportError } }),
        };
        if (kind == .content_type) {
            own.content_type = .{ .override = value };
        } else if (kind == .user_agent) {
            own.user_agent = .{ .override = value };
        } else try forwarded.append(arena, .{ .name = header.name, .value = value });
    }
    return forwarded.items;
}

/// Fetch sends a header value one byte for each code point up to U+00FF.
fn latin1(arena: std.mem.Allocator, text: []const u8) (std.mem.Allocator.Error || error{Unrepresentable})![]const u8 {
    const bytes = try arena.alloc(u8, text.len);
    var points = (std.unicode.Utf8View.init(text) catch return error.Unrepresentable).iterator();
    var count: usize = 0;
    while (points.nextCodepoint()) |point| : (count += 1) {
        bytes[count] = std.math.cast(u8, point) orelse return error.Unrepresentable;
    }
    return bytes[0..count];
}

fn requestFailed(request: remote.Request, err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => refuse(request, .{ .request = .{ .tag = .TransportError, .code = systemCode(err) } }),
    };
}

fn systemCode(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.ConnectionRefused => "ECONNREFUSED",
        error.ConnectionResetByPeer => "ECONNRESET",
        error.HostUnreachable => "EHOSTUNREACH",
        error.NetworkUnreachable => "ENETUNREACH",
        error.Timeout => "ETIMEDOUT",
        error.UnknownHostName => "ENOTFOUND",
        else => null,
    };
}
