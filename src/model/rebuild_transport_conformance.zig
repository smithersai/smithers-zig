const std = @import("std");
const route = @import("route.zig");
const rebuild = @import("rebuild_transport.zig");
const test_io = std.testing.io;

const Fixture = struct {
    clients: [3]Client = .{ .{}, .{}, .{} },
    builds: std.atomic.Value(usize) = .init(0),
    entered: std.Io.Event = .unset,
    successor: std.Io.Event = .unset,
    resume_build: std.Io.Event = .unset,
    pause_build: bool = false,
    reject_first_build: bool = false,

    fn factory(fixture: *Fixture) rebuild.Factory {
        return .{ .context = fixture, .replace = replace };
    }

    fn replace(pointer: ?*anyopaque, _: std.mem.Allocator, io: std.Io, id: u64) route.RuntimeError!rebuild.Client {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        const call = fixture.builds.fetchAdd(1, .monotonic);
        if (call == 0) fixture.entered.set(io) else fixture.successor.set(io);
        if (fixture.reject_first_build and call == 0) return error.OutOfMemory;
        if (fixture.pause_build) try fixture.resume_build.wait(io);
        if (id >= fixture.clients.len - 1) return error.Transport;
        return fixture.clients[@intCast(id + 1)].service();
    }
};

const Client = struct {
    destroyed: std.atomic.Value(usize) = .init(0),
    closes: std.atomic.Value(usize) = .init(0),
    entered: std.Io.Event = .unset,
    resume_send: std.Io.Event = .unset,

    fn service(client: *Client) rebuild.Client {
        return .{ .transport = .{ .context = client, .send = send }, .context = client, .destroy = destroy };
    }

    fn send(pointer: ?*anyopaque, io: std.Io, input: route.Request, _: std.Io.Timeout) route.RuntimeError!route.Response {
        const client: *Client = @ptrCast(@alignCast(pointer.?));
        const action = input.public.body;
        if (std.mem.startsWith(u8, action, "wait-")) {
            client.entered.set(io);
            try client.resume_send.wait(io);
        }
        if (std.mem.endsWith(u8, action, "failure")) return error.Transport;
        if (std.mem.eql(u8, action, "timeout")) return error.CallTimeout;
        if (std.mem.eql(u8, action, "canceled")) return error.Canceled;
        if (std.mem.eql(u8, action, "denied")) return error.PermissionDenied;
        const status: u16 = if (std.mem.eql(u8, action, "unavailable")) 503 else 200;
        return .{ .context = client, .status = status, .read = read, .close = close };
    }

    fn read(pointer: ?*anyopaque, _: std.Io, bytes: []u8, _: std.Io.Timeout) route.RuntimeError!usize {
        const client: *Client = @ptrCast(@alignCast(pointer.?));
        if (client.destroyed.load(.monotonic) != 0 or bytes.len == 0) return error.Transport;
        bytes[0] = 'x';
        return 1;
    }

    fn close(pointer: ?*anyopaque, _: std.Io) void {
        const client: *Client = @ptrCast(@alignCast(pointer.?));
        _ = client.closes.fetchAdd(1, .monotonic);
    }

    fn destroy(pointer: ?*anyopaque, _: std.Io) void {
        const client: *Client = @ptrCast(@alignCast(pointer.?));
        _ = client.destroyed.fetchAdd(1, .monotonic);
    }
};

fn attempt(pool: *rebuild.Pool, body: []const u8) route.RuntimeError!route.Response {
    const service = pool.service();
    return service.send(service.context, test_io, .{ .public = .{
        .routeId = "test",
        .protocolId = "test",
        .modelId = "fixture",
        .url = "https://provider.test/messages",
        .publicHeaders = &.{},
        .body = body,
    }, .signed = &.{} }, .none);
}

fn probe(pool: *rebuild.Pool, body: []const u8) route.RuntimeError!u16 {
    const response = try attempt(pool, body);
    defer response.close(response.context, test_io);
    return response.status;
}

test "replacement begins on the next call after three transport failures and counts only consecutive verdicts" {
    var fixture: Fixture = .{};
    var pool = try rebuild.Pool.init(std.testing.allocator, test_io, fixture.clients[0].service(), fixture.factory());
    defer pool.deinit();
    try std.testing.expectError(error.Transport, probe(&pool, "failure"));
    try std.testing.expectError(error.Canceled, probe(&pool, "canceled"));
    try std.testing.expectEqual(1, pool.snapshot().failures);
    try std.testing.expectError(error.CallTimeout, probe(&pool, "timeout"));
    try std.testing.expectEqual(2, pool.snapshot().failures);
    try std.testing.expectEqual(503, try probe(&pool, "unavailable"));
    try std.testing.expectEqual(0, pool.snapshot().failures);
    try std.testing.expectError(error.Transport, probe(&pool, "failure"));
    try std.testing.expectError(error.PermissionDenied, probe(&pool, "denied"));
    try std.testing.expectEqual(0, pool.snapshot().failures);
    for (0..rebuild.rebuild_after) |_| try std.testing.expectError(error.Transport, probe(&pool, "failure"));
    try std.testing.expectEqual(0, fixture.builds.load(.monotonic));
    try std.testing.expectEqual(200, try probe(&pool, "ready"));
    try std.testing.expectEqual(1, pool.snapshot().generation);
    try std.testing.expectEqual(0, pool.snapshot().failures);
    try std.testing.expectEqual(1, fixture.clients[0].destroyed.load(.monotonic));
    try std.testing.expectEqual(1, fixture.clients[1].closes.load(.monotonic));
}

test "stale errors and successes cannot change the new generation and a leased response remains readable" {
    for ([_]bool{ false, true }) |old_succeeds| {
        var fixture: Fixture = .{};
        var pool = try rebuild.Pool.init(std.testing.allocator, test_io, fixture.clients[0].service(), fixture.factory());
        defer pool.deinit();
        const held = try attempt(&pool, "hold");
        var held_closed = false;
        defer if (!held_closed) held.close(held.context, test_io);
        var old = try test_io.concurrent(probe, .{ &pool, if (old_succeeds) @as([]const u8, "wait-ok") else "wait-failure" });
        var joined = false;
        defer if (!joined) {
            if (old.cancel(test_io)) |_| {} else |err| switch (err) {
                error.Canceled, error.Transport => {},
                else => std.log.err("stale transport fixture failed: {t}", .{err}),
            }
        };
        try fixture.clients[0].entered.wait(test_io);
        for (0..rebuild.rebuild_after) |_| try std.testing.expectError(error.Transport, probe(&pool, "failure"));
        try std.testing.expectEqual(200, try probe(&pool, "ready"));
        try std.testing.expectError(error.Transport, probe(&pool, "failure"));
        fixture.clients[0].resume_send.set(test_io);
        const result = old.await(test_io);
        joined = true;
        if (old_succeeds) {
            try std.testing.expectEqual(200, try result);
        } else {
            try std.testing.expectError(error.Transport, result);
        }
        try std.testing.expectEqual(1, pool.snapshot().failures);
        try std.testing.expectEqual(0, fixture.clients[0].destroyed.load(.monotonic));
        var bytes: [1]u8 = undefined;
        try std.testing.expectEqual(1, try held.read(held.context, test_io, &bytes, .none));
        try std.testing.expectEqualStrings("x", &bytes);
        held.close(held.context, test_io);
        held_closed = true;
        try std.testing.expectEqual(1, fixture.clients[0].destroyed.load(.monotonic));
    }
}

test "concurrent callers share a replacement and cancellation hands replacement to another caller" {
    for ([_]bool{ false, true }) |cancel_holder| {
        var fixture: Fixture = .{ .pause_build = true };
        var pool = try rebuild.Pool.init(std.testing.allocator, test_io, fixture.clients[0].service(), fixture.factory());
        defer pool.deinit();
        for (0..rebuild.rebuild_after) |_| try std.testing.expectError(error.Transport, probe(&pool, "failure"));
        var holder = try test_io.concurrent(probe, .{ &pool, @as([]const u8, "ready") });
        var holder_joined = false;
        defer if (!holder_joined) {
            if (holder.cancel(test_io)) |_| {} else |err| switch (err) {
                error.Canceled => {},
                else => std.log.err("replacement holder fixture failed: {t}", .{err}),
            }
        };
        try fixture.entered.wait(test_io);
        var next = try test_io.concurrent(probe, .{ &pool, @as([]const u8, "ready") });
        var next_joined = false;
        defer if (!next_joined) {
            if (next.cancel(test_io)) |_| {} else |err| switch (err) {
                error.Canceled => {},
                else => std.log.err("replacement waiter fixture failed: {t}", .{err}),
            }
        };
        if (cancel_holder) {
            const canceled = holder.cancel(test_io);
            holder_joined = true;
            try std.testing.expectError(error.Canceled, canceled);
            try fixture.successor.wait(test_io);
        }
        fixture.resume_build.set(test_io);
        const next_status = next.await(test_io);
        next_joined = true;
        if (!cancel_holder) {
            const holder_status = holder.await(test_io);
            holder_joined = true;
            try std.testing.expectEqual(200, try holder_status);
        }
        try std.testing.expectEqual(200, try next_status);
        try std.testing.expectEqual(@as(usize, if (cancel_holder) 2 else 1), fixture.builds.load(.monotonic));
        try std.testing.expectEqual(1, pool.snapshot().generation);
    }
}

test "a failed factory keeps the old client and preserves the threshold for the next caller" {
    var fixture: Fixture = .{ .reject_first_build = true };
    var pool = try rebuild.Pool.init(std.testing.allocator, test_io, fixture.clients[0].service(), fixture.factory());
    defer pool.deinit();
    for (0..rebuild.rebuild_after) |_| try std.testing.expectError(error.Transport, probe(&pool, "failure"));
    try std.testing.expectError(error.OutOfMemory, probe(&pool, "ready"));
    try std.testing.expectEqual(0, pool.snapshot().generation);
    try std.testing.expectEqual(rebuild.rebuild_after, pool.snapshot().failures);
    try std.testing.expectEqual(0, fixture.clients[0].destroyed.load(.monotonic));
    try std.testing.expectEqual(200, try probe(&pool, "ready"));
    try std.testing.expectEqual(2, fixture.builds.load(.monotonic));
    try std.testing.expectEqual(1, fixture.clients[0].destroyed.load(.monotonic));
}
