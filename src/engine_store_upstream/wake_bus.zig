//! Process-local wake hints for state that its producer already committed.
const std = @import("std");

const Io = std.Io;
pub const service_tag = "@smthrs/engine-store/WakeBus";
pub const default_capacity: u16 = 4096;
pub const Error = Io.Cancelable || error{ InvalidExecutionId, SubscriptionLimit, WakeBusClosed };
pub const Delivery = enum { wake, poll, closed };

pub const Service = struct {
    context: ?*anyopaque,
    notify: *const fn (?*anyopaque, Io, []const u8) void,
    subscribe: *const fn (?*anyopaque, Io, []const u8, Io.Timeout) Error!Delivery,
    count: *const fn (?*anyopaque, Io, []const u8) usize,

    pub fn wake(service: Service, io: Io, execution: []const u8) void {
        service.notify(service.context, io, execution);
    }

    pub fn awaitWake(service: Service, io: Io, execution: []const u8, timeout: Io.Timeout) Error!Delivery {
        if (!validId(execution)) return error.InvalidExecutionId;
        try io.checkCancel();
        return service.subscribe(service.context, io, execution, timeout.toDeadline(io));
    }

    /// A diagnostic snapshot. Registration and delivery can change it immediately.
    pub fn waiters(service: Service, io: Io, execution: []const u8) usize {
        return service.count(service.context, io, execution);
    }

    pub const noop: Service = .{ .context = null, .notify = ignore, .subscribe = idle, .count = zero };

    fn ignore(_: ?*anyopaque, _: Io, _: []const u8) void {}

    fn zero(_: ?*anyopaque, _: Io, _: []const u8) usize {
        return 0;
    }

    fn idle(_: ?*anyopaque, io: Io, _: []const u8, timeout: Io.Timeout) Error!Delivery {
        var never: Io.Event = .unset;
        return awaitEvent(&never, io, timeout);
    }
};

/// Each waiter owns its own stable registration on its stack. Keep the bus
/// at its current address until close and the final waiter have both returned.
pub const Bus = struct {
    capacity: u16 = default_capacity,
    mutex: Io.Mutex = .init,
    first: ?*Waiter = null,
    registered: usize = 0,
    closed: bool = false,

    pub fn service(bus: *Bus) Service {
        return .{ .context = bus, .notify = notify, .subscribe = subscribe, .count = count };
    }

    /// Release the live subscriptions. The owner joins them before destroying
    /// the bus. Closing is idempotent.
    pub fn close(bus: *Bus, io: Io) void {
        bus.mutex.lockUncancelable(io);
        defer bus.mutex.unlock(io);
        if (bus.closed) return;
        bus.closed = true;
        var cursor = bus.first;
        while (cursor) |waiter| : (cursor = waiter.next) waiter.signal(io, .closed);
    }

    fn notify(context: ?*anyopaque, io: Io, execution: []const u8) void {
        const bus: *Bus = @ptrCast(@alignCast(context.?));
        bus.mutex.lockUncancelable(io);
        defer bus.mutex.unlock(io);
        if (bus.closed) return;
        var cursor = bus.first;
        while (cursor) |waiter| : (cursor = waiter.next) {
            if (std.mem.eql(u8, execution, waiter.execution)) waiter.signal(io, .wake);
        }
    }

    fn subscribe(context: ?*anyopaque, io: Io, execution: []const u8, timeout: Io.Timeout) Error!Delivery {
        const bus: *Bus = @ptrCast(@alignCast(context.?));
        var waiter: Waiter = .{ .execution = execution };
        try bus.attach(io, &waiter);
        defer bus.detach(io, &waiter);
        if (try awaitEvent(&waiter.event, io, timeout) == .poll) return .poll;
        // Event.set publishes the chosen delivery once. Detach owns the
        // registration until all concurrent broadcasts have released the lock.
        return waiter.delivery orelse error.WakeBusClosed;
    }

    fn attach(bus: *Bus, io: Io, waiter: *Waiter) Error!void {
        try bus.mutex.lock(io);
        defer bus.mutex.unlock(io);
        if (bus.closed) return error.WakeBusClosed;
        if (bus.registered >= bus.capacity) return error.SubscriptionLimit;
        waiter.next = bus.first;
        if (bus.first) |first| first.previous = waiter;
        bus.first = waiter;
        bus.registered += 1;
    }

    fn detach(bus: *Bus, io: Io, waiter: *Waiter) void {
        bus.mutex.lockUncancelable(io);
        defer bus.mutex.unlock(io);
        if (waiter.previous) |previous| {
            previous.next = waiter.next;
        } else bus.first = waiter.next;
        if (waiter.next) |next| next.previous = waiter.previous;
        bus.registered -= 1;
    }

    fn count(context: ?*anyopaque, io: Io, execution: []const u8) usize {
        const bus: *Bus = @ptrCast(@alignCast(context.?));
        bus.mutex.lockUncancelable(io);
        defer bus.mutex.unlock(io);
        var waiting: usize = 0;
        var cursor = bus.first;
        while (cursor) |waiter| : (cursor = waiter.next) {
            if (waiter.delivery == null and std.mem.eql(u8, execution, waiter.execution)) waiting += 1;
        }
        return waiting;
    }
};

const Waiter = struct {
    execution: []const u8,
    event: Io.Event = .unset,
    delivery: ?Delivery = null,
    previous: ?*Waiter = null,
    next: ?*Waiter = null,

    fn signal(waiter: *Waiter, io: Io, delivery: Delivery) void {
        if (waiter.delivery != null) return;
        waiter.delivery = delivery;
        waiter.event.set(io);
    }
};

fn awaitEvent(event: *Io.Event, io: Io, timeout: Io.Timeout) Io.Cancelable!Delivery {
    event.waitTimeout(io, timeout) catch |err| switch (err) {
        error.Timeout => return .poll,
        error.Canceled => return error.Canceled,
    };
    return .wake;
}

pub fn validId(execution: []const u8) bool {
    return execution.len != 0 and execution.len <= 4096 and
        std.mem.indexOfScalar(u8, execution, 0) == null and std.unicode.utf8ValidateSlice(execution);
}

test {
    _ = @import("wake_bus_conformance.zig");
}
