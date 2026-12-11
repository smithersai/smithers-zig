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
    return switch (try select.await()) {
        .request => |response| response,
        .deadline => |expired| blk: {
            try expired;
            break :blk error.PersistenceFailed;
        },
    };
}

fn waitDeadline(io: std.Io, timeout: std.Io.Timeout) std.Io.Cancelable!void {
    return timeout.sleep(io);
}

fn fetch(client: *std.http.Client, arena: std.mem.Allocator, request: remote.Request) Error!remote.Response {
    const uri = std.Uri.parse(request.url) catch return error.InvalidCache;
    var active = client.request(request.method, uri, .{
        .redirect_behavior = .unhandled,
        .keep_alive = false,
        .headers = .{
            .accept_encoding = .{ .override = "identity" },
            .content_type = if (request.body == null) .omit else .{ .override = "application/json" },
        },
        .privileged_headers = request.headers,
    }) catch |err| return mapHttpError(err);
    defer {
        // An early return must close unread bytes without draining the socket.
        if (active.connection) |connection| connection.closing = true;
        active.deinit();
    }
    if (request.body) |body| {
        active.transfer_encoding = .{ .content_length = body.len };
        var outgoing = active.sendBody(&.{}) catch |err| return mapHttpError(err);
        outgoing.writer.writeAll(body) catch |err| return mapHttpError(err);
        outgoing.end() catch |err| return mapHttpError(err);
        const connection = active.connection orelse return error.PersistenceFailed;
        connection.flush() catch |err| return mapHttpError(err);
    } else {
        active.sendBodiless() catch |err| return mapHttpError(err);
    }
    var response = active.receiveHead(&.{}) catch |err| return mapHttpError(err);
    const status = @backingInt(response.head.status);
    if (request.method != .GET or status < 200 or status >= 300) return .{ .status = status };
    if (response.head.content_encoding != .identity) return error.PersistenceFailed;
    if (response.head.content_length) |size| if (size > request.max_response_bytes) return error.PersistenceFailed;
    var transfer: [1024]u8 = undefined;
    const reader = response.reader(&transfer);
    const body = reader.allocRemaining(arena, .limited(request.max_response_bytes)) catch |err| return mapHttpError(err);
    if (body.len > request.max_response_bytes) return error.PersistenceFailed;
    return .{ .status = status, .body = body };
}

fn mapHttpError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceFailed,
    };
}
