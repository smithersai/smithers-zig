//! Injected HTTP exchange and bounded response-body ownership.
const std = @import("std");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
pub const Error = model.HostError || error{Transport};
pub const Header = struct { name: []const u8, value: []const u8 };
pub const Request = struct {
    method: std.http.Method,
    url: []const u8,
    authorization: model.Redacted,
    body: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    /// A transport must surface redirects without issuing a second request.
    redirect: enum { manual } = .manual,
};
pub const Body = struct {
    context: ?*anyopaque,
    read: *const fn (?*anyopaque, std.Io, []u8) Error!usize,
    /// Releases the exchange, including any unread body bytes.
    close: *const fn (?*anyopaque, std.Io) void,
};
pub const Response = struct {
    status: u16,
    headers: []const Header = &.{},
    body: Body,

    pub fn header(response: Response, key: []const u8) ?[]const u8 {
        for (response.headers) |field| if (std.ascii.eqlIgnoreCase(key, field.name)) return field.value;
        return null;
    }

    pub fn close(response: Response, io: std.Io) void {
        response.body.close(response.body.context, io);
    }
};
pub const Transport = struct {
    context: ?*anyopaque,
    /// Request bytes borrow the call. Response headers and body remain valid
    /// until the response is closed, including when the request arena ends.
    send: *const fn (?*anyopaque, Allocator, std.Io, Request) Error!Response,
};
pub const Clock = struct {
    context: ?*anyopaque = null,
    now_ms: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!i64,

    pub const standard: Clock = .{ .now_ms = nowWall };
    fn nowWall(_: ?*anyopaque, io: std.Io) std.Io.Cancelable!i64 {
        try io.checkCancel();
        return std.Io.Clock.real.now(io).toMilliseconds();
    }
};
pub const Observation = union(enum) {
    request: struct { operation: model.Operation, outcome: []const u8 },
    bytes: struct { operation: model.Operation, count: usize },
};
pub const Observer = struct {
    context: ?*anyopaque = null,
    notify: *const fn (?*anyopaque, Observation) void,

    pub fn request(observer: ?Observer, operation: model.Operation, outcome: []const u8) void {
        if (observer) |sink| sink.notify(sink.context, .{ .request = .{ .operation = operation, .outcome = outcome } });
    }
    fn bytes(observer: ?Observer, operation: model.Operation, count: usize) void {
        if (count == 0) return;
        if (observer) |sink| sink.notify(sink.context, .{ .bytes = .{ .operation = operation, .count = count } });
    }
};

pub const Bounded = struct { bytes: []u8, truncated: bool };
pub fn readBounded(allocator: Allocator, io: std.Io, body: Body, limit: usize, observer: ?Observer, operation: model.Operation) Error!Bounded {
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    var chunk: [8192]u8 = undefined;
    while (true) {
        const remain = limit - bytes.items.len;
        const count = try read(body, io, chunk[0..@min(chunk.len, remain +| 1)], observer, operation);
        if (count == 0) return .{ .bytes = try bytes.toOwnedSlice(allocator), .truncated = false };
        if (count > remain) return .{ .bytes = &.{}, .truncated = true };
        try bytes.appendSlice(allocator, chunk[0..count]);
    }
}

pub fn read(body: Body, io: std.Io, output: []u8, observer: ?Observer, operation: model.Operation) Error!usize {
    try io.checkCancel();
    if (output.len == 0) return 0;
    const count = try body.read(body.context, io, output);
    if (count > output.len) return error.Transport;
    Observer.bytes(observer, operation, count);
    return count;
}
