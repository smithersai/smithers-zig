//! Bounded broadcast subscribers over an injected peer transport.
const std = @import("std");

const Allocator = std.mem.Allocator;
pub const default_capacity = 10_000;
pub const overflow_tag = "@smthrs/platform-browser/TabChannelOverflow";
pub const overflow_metric = "smithers_browser_tab_channel_overflows";

pub const TransportError = Allocator.Error || std.Io.Cancelable || error{ChannelUnavailable};
pub const Error = TransportError || error{
    ChannelClosed,
    InvalidConfiguration,
    TooManySubscribers,
    MessageTooLarge,
    TabChannelOverflow,
};

pub const Receiver = struct {
    context: *anyopaque,
    /// Each call supplies bytes from another port. Bytes borrow the call.
    accept: *const fn (*anyopaque, []const u8) void,
};

pub const Connection = struct {
    context: ?*anyopaque,
    post: *const fn (?*anyopaque, std.Io, []const u8) TransportError!void,
    /// Stop delivery and join in-flight calls to Receiver.accept before returning.
    close: *const fn (?*anyopaque, std.Io) void,
};

pub const Transport = struct {
    context: ?*anyopaque,
    /// On failure the host must quiesce any receiver callbacks it installed.
    open: *const fn (?*anyopaque, std.Io, []const u8, Receiver) TransportError!Connection,
};

pub const Observer = struct {
    context: ?*anyopaque,
    /// Each terminal overflow is counted once. Observers do not reenter the port.
    overflow: *const fn (?*anyopaque, []const u8, usize, usize) void,
};

pub const Limits = struct {
    capacity: usize = default_capacity,
    subscribers: usize = 32,
    message_bytes: usize = 1024 * 1024,
    pending_bytes: usize = 4 * 1024 * 1024,
};

pub const Terminal = enum { open, overflow, storage_failure, closed };

pub const Message = struct {
    allocator: Allocator,
    bytes: []u8,

    pub fn deinit(message: *Message) void {
        message.allocator.free(message.bytes);
        message.* = undefined;
    }
};

pub const Port = struct {
    allocator: Allocator,
    io: std.Io,
    label: []const u8,
    limits: Limits,
    observer: ?Observer,
    mutex: std.Io.Mutex = .init,
    idle: std.Io.Condition = .init,
    subscriptions: std.ArrayList(*Subscription) = .empty,
    connection: ?Connection = null,
    closing: bool = false,
    posts: usize = 0,
    references: usize = 1,

    pub fn open(
        allocator: Allocator,
        io: std.Io,
        transport: Transport,
        label: []const u8,
        limits: Limits,
        observer: ?Observer,
    ) Error!*Port {
        if (label.len == 0 or label.len > 4096 or !std.unicode.utf8ValidateSlice(label) or
            std.mem.findScalar(u8, label, 0) != null or limits.subscribers == 0 or limits.capacity == 0 or
            limits.capacity > 1_000_000 / limits.subscribers or limits.message_bytes == 0 or
            limits.pending_bytes < limits.message_bytes) return error.InvalidConfiguration;
        const port = try allocator.create(Port);
        errdefer allocator.destroy(port);
        const owned = try allocator.dupe(u8, label);
        errdefer allocator.free(owned);
        port.* = .{ .allocator = allocator, .io = io, .label = owned, .limits = limits, .observer = observer };
        port.connection = try transport.open(transport.context, io, owned, .{ .context = port, .accept = receive });
        return port;
    }

    pub fn post(port: *Port, bytes: []const u8) Error!void {
        if (bytes.len > port.limits.message_bytes) return error.MessageTooLarge;
        const connection = blk: {
            try port.mutex.lock(port.io);
            defer port.mutex.unlock(port.io);
            if (port.closing) return error.ChannelClosed;
            const active = port.connection orelse return error.ChannelClosed;
            port.posts += 1;
            break :blk active;
        };
        defer {
            port.mutex.lockUncancelable(port.io);
            defer port.mutex.unlock(port.io);
            port.posts -= 1;
            if (port.posts == 0) port.idle.broadcast(port.io);
        }
        return connection.post(connection.context, port.io, bytes);
    }

    pub fn subscribe(port: *Port) Error!*Subscription {
        try port.mutex.lock(port.io);
        defer port.mutex.unlock(port.io);
        if (port.closing) return error.ChannelClosed;
        if (port.subscriptions.items.len >= port.limits.subscribers) return error.TooManySubscribers;
        const queue = try port.allocator.create(Subscription);
        errdefer port.allocator.destroy(queue);
        const slots = try port.allocator.alloc([]u8, port.limits.capacity);
        errdefer port.allocator.free(slots);
        queue.* = .{ .port = port, .slots = slots };
        try port.subscriptions.append(port.allocator, queue);
        port.references += 1;
        return queue;
    }

    /// Releases the owner once. Subscriptions remain valid until destroyed.
    /// The owner must finish making calls before closing this port.
    pub fn close(port: *Port) void {
        const protection = port.io.swapCancelProtection(.blocked);
        const io = port.io;
        defer _ = io.swapCancelProtection(protection);
        const connection = blk: {
            port.mutex.lockUncancelable(io);
            defer port.mutex.unlock(io);
            if (port.closing) return;
            port.closing = true;
            for (port.subscriptions.items) |queue| queue.closeLocked();
            while (port.posts > 0) port.idle.waitUncancelable(io, &port.mutex);
            break :blk port.connection;
        };
        if (connection) |active| active.close(active.context, io);
        port.release();
    }

    fn receive(context: *anyopaque, bytes: []const u8) void {
        const port: *Port = @ptrCast(@alignCast(context));
        const count = blk: {
            port.mutex.lockUncancelable(port.io);
            defer port.mutex.unlock(port.io);
            if (port.closing) return;
            var overflows: usize = 0;
            for (port.subscriptions.items) |queue| {
                if (queue.terminal != .open) continue;
                if (bytes.len > port.limits.message_bytes or queue.length == queue.slots.len or
                    bytes.len > port.limits.pending_bytes - queue.bytes_pending)
                {
                    queue.terminal = .overflow;
                    queue.changed.broadcast(port.io);
                    overflows += 1;
                    continue;
                }
                const owned = port.allocator.dupe(u8, bytes) catch {
                    queue.terminal = .storage_failure;
                    queue.changed.broadcast(port.io);
                    continue;
                };
                queue.slots[(queue.head + queue.length) % queue.slots.len] = owned;
                queue.length += 1;
                queue.bytes_pending += owned.len;
                queue.changed.signal(port.io);
            }
            break :blk overflows;
        };
        if (count > 0) {
            if (port.observer) |observer| observer.overflow(observer.context, port.label, port.limits.capacity, count);
        }
    }

    fn release(port: *Port) void {
        const destroy = blk: {
            port.mutex.lockUncancelable(port.io);
            defer port.mutex.unlock(port.io);
            port.references -= 1;
            break :blk port.references == 0;
        };
        if (!destroy) return;
        port.subscriptions.deinit(port.allocator);
        port.allocator.free(port.label);
        port.allocator.destroy(port);
    }
};

pub const Subscription = struct {
    port: *Port,
    slots: [][]u8,
    changed: std.Io.Condition = .init,
    head: usize = 0,
    length: usize = 0,
    bytes_pending: usize = 0,
    terminal: Terminal = .open,

    pub fn tryTake(queue: *Subscription) Error!?Message {
        const port = queue.port;
        try port.mutex.lock(port.io);
        defer port.mutex.unlock(port.io);
        return queue.shift();
    }

    pub fn take(queue: *Subscription) Error!Message {
        return queue.takeWithin(.none) catch |err| switch (err) {
            error.Timeout => unreachable,
            else => |failure| return failure,
        };
    }

    pub fn takeWithin(queue: *Subscription, timeout: std.Io.Timeout) (Error || error{Timeout})!Message {
        const port = queue.port;
        try port.mutex.lock(port.io);
        defer port.mutex.unlock(port.io);
        const deadline = timeout.toDeadline(port.io);
        while (true) {
            if (try queue.shift()) |message| return message;
            try queue.changed.waitTimeout(port.io, &port.mutex, deadline);
        }
    }

    fn shift(queue: *Subscription) Error!?Message {
        if (queue.length > 0) {
            const bytes = queue.slots[queue.head];
            queue.head = (queue.head + 1) % queue.slots.len;
            queue.length -= 1;
            queue.bytes_pending -= bytes.len;
            return .{ .allocator = queue.port.allocator, .bytes = bytes };
        }
        return switch (queue.terminal) {
            .open => null,
            .overflow => error.TabChannelOverflow,
            .storage_failure => error.OutOfMemory,
            .closed => error.ChannelClosed,
        };
    }

    pub fn close(queue: *Subscription) void {
        const port = queue.port;
        port.mutex.lockUncancelable(port.io);
        defer port.mutex.unlock(port.io);
        queue.closeLocked();
    }

    fn closeLocked(queue: *Subscription) void {
        queue.terminal = .closed;
        while (queue.length > 0) {
            const bytes = queue.slots[queue.head];
            queue.port.allocator.free(bytes);
            queue.head = (queue.head + 1) % queue.slots.len;
            queue.length -= 1;
        }
        queue.bytes_pending = 0;
        queue.changed.broadcast(queue.port.io);
    }

    /// Close and join this subscription's callers before destroying it.
    pub fn destroy(queue: *Subscription) void {
        const port = queue.port;
        {
            port.mutex.lockUncancelable(port.io);
            defer port.mutex.unlock(port.io);
            queue.closeLocked();
            for (port.subscriptions.items, 0..) |other, index| {
                if (other != queue) continue;
                _ = port.subscriptions.swapRemove(index);
                break;
            }
        }
        port.allocator.free(queue.slots);
        port.allocator.destroy(queue);
        port.release();
    }
};
