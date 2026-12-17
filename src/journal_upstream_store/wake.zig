//! Coalesced wakeups for followers sharing a journal in one process.
const std = @import("std");
const model = @import("../journal/model.zig");
const follower = @import("follower.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.JournalError;

pub const Hub = struct {
    allocator: Allocator,
    io: Io,
    maximum: usize,
    mutex: Io.Mutex = .init,
    listeners: std.ArrayList(*Listener) = .empty,
    closed: bool = false,

    const Listener = struct {
        hub: *Hub,
        id: []u8,
        condition: Io.Condition = .init,
        pending: bool = false,
    };

    pub fn init(allocator: Allocator, io: Io, maximum: usize) Error!Hub {
        if (maximum == 0 or maximum > follower.Registry.max_followers) return error.InvalidEvent;
        return .{ .allocator = allocator, .io = io, .maximum = maximum };
    }

    /// Join the writers and close all followers before releasing this hub.
    pub fn deinit(hub: *Hub) Error!void {
        hub.mutex.lockUncancelable(hub.io);
        defer hub.mutex.unlock(hub.io);
        if (hub.listeners.items.len != 0) return error.ReaderBehind;
        hub.listeners.deinit(hub.allocator);
        hub.listeners = .empty;
        hub.closed = true;
    }

    pub fn waiter(hub: *Hub, poll_ms: u32) follower.Wait {
        return .{ .context = hub, .open = open, .poll_ms = poll_ms };
    }

    /// A wake carries no event data. Durable reads determine cursor progress.
    pub fn notify(hub: *Hub, id: model.RunId) void {
        hub.mutex.lockUncancelable(hub.io);
        defer hub.mutex.unlock(hub.io);
        for (hub.listeners.items) |listener| {
            if (!std.mem.eql(u8, listener.id, id) or listener.pending) continue;
            listener.pending = true;
            listener.condition.signal(hub.io);
        }
    }

    fn open(context: ?*anyopaque, _: Io, id: model.RunId) Error!follower.Wait.Session {
        const hub: *Hub = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
        _ = try model.identifierLength(id);
        try hub.mutex.lock(hub.io);
        defer hub.mutex.unlock(hub.io);
        if (hub.closed) return error.JournalClosed;
        if (hub.listeners.items.len == hub.maximum) return error.QueueOverflow;
        const listener = try hub.allocator.create(Listener);
        errdefer hub.allocator.destroy(listener);
        const owned = try hub.allocator.dupe(u8, id);
        errdefer hub.allocator.free(owned);
        listener.* = .{ .hub = hub, .id = owned };
        try hub.listeners.append(hub.allocator, listener);
        return .{ .context = listener, .pause = pause, .release = release };
    }

    fn pause(context: ?*anyopaque, _: Io, time: Io.Clock.Duration) Error!void {
        const listener: *Listener = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
        const hub = listener.hub;
        const deadline: Io.Timeout = .{ .deadline = .fromNow(hub.io, time) };
        try hub.mutex.lock(hub.io);
        defer hub.mutex.unlock(hub.io);
        while (!listener.pending) {
            listener.condition.waitTimeout(hub.io, &hub.mutex, deadline) catch |err| switch (err) {
                error.Timeout => return,
                error.Canceled => return error.Canceled,
            };
        }
        listener.pending = false;
    }

    fn release(context: ?*anyopaque, _: Io) void {
        const listener: *Listener = @ptrCast(@alignCast(context orelse return));
        const hub = listener.hub;
        hub.mutex.lockUncancelable(hub.io);
        defer hub.mutex.unlock(hub.io);
        for (hub.listeners.items, 0..) |active, index| {
            if (active != listener) continue;
            _ = hub.listeners.swapRemove(index);
            hub.allocator.free(listener.id);
            hub.allocator.destroy(listener);
            return;
        }
    }

    pub const testing = if (@import("builtin").is_test) struct {
        pub fn pending(hub: *Hub, id: model.RunId) bool {
            hub.mutex.lockUncancelable(hub.io);
            defer hub.mutex.unlock(hub.io);
            for (hub.listeners.items) |listener| {
                if (std.mem.eql(u8, listener.id, id) and listener.pending) return true;
            }
            return false;
        }
    } else void;
};

test "wake hub isolates runs, coalesces notifications and frees admission slots" {
    const io = std.testing.io;
    var hub = try Hub.init(std.testing.allocator, io, 2);
    defer hub.deinit() catch |err| std.log.err("wake test cleanup failed: {t}", .{err});
    const wait = hub.waiter(1000);
    const first = try wait.open(wait.context, io, "one");
    defer first.release(first.context, io);
    {
        const second = try wait.open(wait.context, io, "two");
        defer second.release(second.context, io);
        try std.testing.expectError(error.QueueOverflow, wait.open(wait.context, io, "three"));
        hub.notify("one");
        hub.notify("one");
        try std.testing.expect(hub.listeners.items[0].pending);
        try std.testing.expect(!hub.listeners.items[1].pending);
        try first.pause(first.context, io, .{ .clock = .awake, .raw = .zero });
        try std.testing.expect(!hub.listeners.items[0].pending);
    }
    const third = try wait.open(wait.context, io, "three");
    defer third.release(third.context, io);
    try std.testing.expectError(error.ReaderBehind, hub.deinit());
}
