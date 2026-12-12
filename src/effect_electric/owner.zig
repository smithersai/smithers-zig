//! Scope-owned continuous Electric long polling and receipt subscriptions.
const std = @import("std");
const batch = @import("batch.zig");
const client = @import("client.zig");
const http = @import("http.zig");
const retry = @import("retry.zig");
const watcher = @import("watcher.zig");

const Io = std.Io;
const Text = []const u8;
const event_capacity = 64;
const max_pauses = 32;
pub const Error = watcher.Error || Io.ConcurrentError || error{ PauseLimit, SubscribersActive };
pub const WaitError = Io.Cancelable || error{ Closed, AwaitTimeout, SubscriptionLagged, SubscribersActive };

pub const Settings = struct {
    /// Host-owned redacted request correlation remains stable in this scope.
    request_id: Text,
    /// Finite minimum spacing also bounds loops against instant no-op peers.
    poll_floor_ms: u32 = 25,
};

pub const SyncEvent = union(enum) {
    sent: client.Phase,
    succeeded: client.Phase,
    failed: retry.RequestFailed,
    stopped: union(enum) { response: client.Stop, failure: watcher.Error },
};

pub const Applied = struct { revision: u64, info: batch.Info };
pub const SyncSubscription = Subscription(SyncEvent);
pub const AppliedSubscription = Subscription(Applied);
pub const Pause = struct { owner: *const Owner, id: u128 };

const Holder = struct {
    id: u128,
    length: u8,
    reason: [64]u8 = undefined,

    fn init(id: u128, reason: Text) Holder {
        var holder: Holder = .{ .id = id, .length = @intCast(reason.len) };
        @memcpy(holder.reason[0..reason.len], reason);
        return holder;
    }
};

/// Owns the watcher's polling and lifecycle transitions for this scope. The
/// host retains the watcher, its dependencies, and the owner at fixed
/// addresses until all subscriptions and calls have ended.
pub const Owner = struct {
    watch: *watcher.Watcher,
    settings: Settings,
    controls: Io.Mutex = .init,
    pending: ?Io.Future(void) = null,
    begin_polling: Io.Event = .unset,
    requested: bool = false,
    closed: bool = false,
    single_pause: ?watcher.Pause = null,
    pauses: [max_pauses]?Holder = @splat(null),
    pause_count: usize = 0,
    next_pause: u128 = 1,
    events: Events = .{},

    pub fn init(watch: *watcher.Watcher, settings: Settings) Error!Owner {
        if (settings.request_id.len == 0 or settings.request_id.len > 128 or !http.validText(settings.request_id) or
            settings.poll_floor_ms == 0 or settings.poll_floor_ms > 1000) return error.InvalidConfiguration;
        return .{ .watch = watch, .settings = settings };
    }

    /// Starts polling once. A scope that has halted resumes via reconnect.
    pub fn start(self: *Owner) Error!void {
        const io = self.watch.io;
        try self.controls.lock(io);
        defer self.controls.unlock(io);
        if (self.closed) return error.Closed;
        if (self.requested) return;
        if (self.single_pause == null) {
            try self.spawn();
            self.begin_polling.set(io);
        }
        self.requested = true;
    }

    /// Acquiring a duplicate reason returns its existing lease. The first
    /// owner fences the old turn, then cancels and joins its I/O.
    pub fn pause(self: *Owner, reason: Text) Error!Pause {
        if (reason.len == 0 or reason.len > 64 or !http.validText(reason)) return error.InvalidConfiguration;
        const io = self.watch.io;
        try self.controls.lock(io);
        defer self.controls.unlock(io);
        if (self.closed) return error.Closed;
        var vacant: ?*?Holder = null;
        for (&self.pauses) |*slot| {
            if (slot.*) |*holder| {
                if (http.equal(holder.reason[0..holder.length], reason)) return .{ .owner = self, .id = holder.id };
            } else if (vacant == null) vacant = slot;
        }
        const slot = vacant orelse return error.PauseLimit;
        const next_id = std.math.add(u128, self.next_pause, 1) catch return error.EpochExhausted;
        if (self.single_pause == null) {
            self.single_pause = try self.watch.pause();
            self.join();
        }
        const id = self.next_pause;
        self.next_pause = next_id;
        slot.* = Holder.init(id, reason);
        self.pause_count += 1;
        return .{ .owner = self, .id = id };
    }

    /// Releasing the final reason resumes from the durable root frontier.
    pub fn releasePause(self: *Owner, pause_lease: Pause) Error!void {
        const io = self.watch.io;
        try self.controls.lock(io);
        defer self.controls.unlock(io);
        if (self.closed) return error.Closed;
        if (pause_lease.owner != self) return error.InvalidPause;
        const slot = for (&self.pauses) |*entry| {
            if (entry.* != null and entry.*.?.id == pause_lease.id) break entry;
        } else return error.InvalidPause;
        if (self.pause_count == 1) {
            if (self.requested) try self.spawn();
            errdefer self.join();
            try self.watch.unpause(self.single_pause orelse return error.InvalidPause);
            self.single_pause = null;
            if (self.requested) self.begin_polling.set(io);
        }
        self.pause_count -= 1;
        slot.* = null;
    }

    /// Retire the old request and its retry delay. A paused scope retains
    /// every pause reason, and catches up after the last one is released.
    pub fn reconnect(self: *Owner) Error!void {
        const io = self.watch.io;
        try self.controls.lock(io);
        defer self.controls.unlock(io);
        if (self.closed) return error.Closed;
        if (self.single_pause) |lease| {
            self.single_pause = try self.watch.reconnectPaused(lease);
            self.events.invalidate(io);
            return;
        }
        try self.watch.reconnect();
        self.join();
        self.events.invalidate(io);
        if (self.requested) {
            try self.spawn();
            self.begin_polling.set(io);
        }
    }

    /// Invalidate first and wait for all prior I/O to settle. Restart only
    /// after the owner's durable row-and-frontier reset is confirmed.
    pub fn evict(self: *Owner) Error!bool {
        const io = self.watch.io;
        try self.controls.lock(io);
        defer self.controls.unlock(io);
        if (self.closed) return error.Closed;
        if (self.single_pause != null) return error.Paused;
        try self.watch.reconnect();
        self.join();
        self.events.invalidate(io);
        if (self.requested) try self.spawn();
        errdefer self.join();
        if (!try self.watch.evict()) {
            self.join();
            return false;
        }
        if (self.requested) self.begin_polling.set(io);
        return true;
    }

    pub fn close(self: *Owner) void {
        const io = self.watch.io;
        self.controls.lockUncancelable(io);
        defer self.controls.unlock(io);
        if (self.closed) return;
        self.closed = true;
        self.watch.close();
        self.join();
        self.events.close(io);
    }

    pub fn deinit(self: *Owner) Error!void {
        self.close();
        const io = self.watch.io;
        self.events.gate.lockUncancelable(io);
        defer self.events.gate.unlock(io);
        if (self.events.waiting != 0) return error.SubscribersActive;
        try self.watch.deinit();
    }

    /// The latest status is replayed even if the source stopped before this
    /// subscriber attached.
    pub fn subscribeSync(self: *Owner) WaitError!SyncSubscription {
        return self.events.subscribe(SyncEvent, self.watch.io, &self.events.sync, true);
    }

    /// A new subscriber receives installs that happen after its attachment.
    pub fn subscribeApplied(self: *Owner) WaitError!AppliedSubscription {
        return self.events.subscribe(Applied, self.watch.io, &self.events.applied, false);
    }

    /// Settle once the latest accepted response is installed, including an
    /// empty reply. A progressive staged frontier cannot satisfy this wait.
    pub fn currentApplied(self: *Owner, timeout: Io.Clock.Duration) WaitError!Applied {
        const io = self.watch.io;
        const deadline: Io.Timeout = .{ .deadline = .fromNow(io, timeout) };
        const events = &self.events;
        try events.gate.lock(io);
        defer events.gate.unlock(io);
        try events.joinWait();
        defer events.waiting -= 1;
        while (true) {
            if (events.closed) return error.Closed;
            if (events.current) |applied| return applied;
            try events.wait(io, deadline);
        }
    }

    fn spawn(self: *Owner) Io.ConcurrentError!void {
        self.begin_polling = .unset;
        self.pending = try self.watch.io.concurrent(work, .{self});
    }

    fn join(self: *Owner) void {
        if (self.pending) |*future| future.cancel(self.watch.io);
        self.pending = null;
    }

    fn work(self: *Owner) void {
        const io = self.watch.io;
        self.begin_polling.wait(io) catch return;
        const observers: watcher.Observers = .{
            .sync = .{ .context = self, .publish = received },
            .settled = .{ .context = self, .publish = settled },
        };
        const clock = self.watch.services.clock;
        while (true) {
            const receipt = self.watch.drive(self.settings.request_id, observers) catch |err| {
                switch (err) {
                    error.Canceled, error.Paused, error.Closed => {},
                    else => self.events.updateSync(io, .{ .stopped = .{ .failure = err } }),
                }
                return;
            };
            switch (receipt.outcome) {
                .installed, .staged, .reset, .quiet_stream => {},
                .superseded => self.events.invalidate(io),
                .stopped => |stop| {
                    self.events.updateSync(io, .{ .stopped = .{ .response = stop } });
                    return;
                },
            }
            clock.sleep(clock.context, io, @max(self.settings.poll_floor_ms, receipt.next_delay_ms)) catch return;
        }
    }

    fn settled(context: ?*anyopaque, receipt: watcher.Receipt) void {
        const self: *Owner = @ptrCast(@alignCast(context.?));
        const io = self.watch.io;
        switch (receipt.outcome) {
            .installed => |info| {
                const revision = receipt.revision orelse return;
                self.events.install(io, .{ .revision = revision, .info = info });
            },
            .reset => self.events.invalidate(io),
            else => {},
        }
    }

    fn received(context: ?*anyopaque, event: client.Event) void {
        const self: *Owner = @ptrCast(@alignCast(context.?));
        const mapped: SyncEvent = switch (event) {
            .sent => |phase| .{ .sent = phase },
            .succeeded => |phase| .{ .succeeded = phase },
            .failed => |failure| .{ .failed = failure },
            .stopped, .applied, .reset, .stream_end => return,
        };
        self.events.updateSync(self.watch.io, mapped);
    }
};

fn Ring(comptime T: type) type {
    return struct {
        items: [event_capacity]T = undefined,
        next: u128 = 0,

        fn push(self: *@This(), event: T) void {
            self.items[@intCast(self.next % event_capacity)] = event;
            self.next +%= 1;
        }
    };
}

fn Subscription(comptime T: type) type {
    return struct {
        owner: *Events,
        source: *const Ring(T),
        io: Io,
        next_sequence: u128,

        /// Each handle has its own cursor. After an overrun, the following
        /// call resumes at the oldest retained event.
        pub fn next(self: *@This(), timeout: Io.Clock.Duration) WaitError!T {
            const owner = self.owner;
            const io = self.io;
            const deadline: Io.Timeout = .{ .deadline = .fromNow(io, timeout) };
            try owner.gate.lock(io);
            defer owner.gate.unlock(io);
            try owner.joinWait();
            defer owner.waiting -= 1;
            while (true) {
                if (owner.closed) return error.Closed;
                const oldest = self.source.next -| event_capacity;
                if (self.next_sequence < oldest) {
                    self.next_sequence = oldest;
                    return error.SubscriptionLagged;
                }
                if (self.next_sequence < self.source.next) {
                    const result = self.source.items[@intCast(self.next_sequence % event_capacity)];
                    self.next_sequence += 1;
                    return result;
                }
                try owner.wait(io, deadline);
            }
        }
    };
}

const Events = struct {
    gate: Io.Mutex = .init,
    updated: Io.Condition = .init,
    current: ?Applied = null,
    sync: Ring(SyncEvent) = .{},
    applied: Ring(Applied) = .{},
    waiting: usize = 0,
    closed: bool = false,

    fn updateSync(self: *Events, io: Io, event: SyncEvent) void {
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        if (event != .sent) self.current = null;
        self.sync.push(event);
        self.updated.broadcast(io);
    }

    fn install(self: *Events, io: Io, receipt: Applied) void {
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        self.current = receipt;
        self.applied.push(receipt);
        self.updated.broadcast(io);
    }

    fn invalidate(self: *Events, io: Io) void {
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        self.current = null;
    }

    fn subscribe(self: *Events, comptime T: type, io: Io, source: *const Ring(T), replay_latest: bool) WaitError!Subscription(T) {
        try self.gate.lock(io);
        defer self.gate.unlock(io);
        if (self.closed) return error.Closed;
        return .{
            .owner = self,
            .source = source,
            .io = io,
            .next_sequence = if (replay_latest) source.next -| 1 else source.next,
        };
    }

    fn joinWait(self: *Events) WaitError!void {
        if (self.waiting == 128) return error.SubscribersActive;
        self.waiting += 1;
    }

    fn wait(self: *Events, io: Io, deadline: Io.Timeout) WaitError!void {
        self.updated.waitTimeout(io, &self.gate, deadline) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => return error.AwaitTimeout,
        };
    }

    fn close(self: *Events, io: Io) void {
        self.gate.lockUncancelable(io);
        defer self.gate.unlock(io);
        self.closed = true;
        self.updated.broadcast(io);
    }
};

test "Electric subscriptions replay the latest status and signal a bounded overrun" {
    const io = std.testing.io;
    const immediately: Io.Clock.Duration = .{ .clock = .awake, .raw = .zero };
    var events: Events = .{};
    var started_empty = try events.subscribe(SyncEvent, io, &events.sync, true);
    events.updateSync(io, .{ .sent = .first });
    for (0..event_capacity) |_| events.updateSync(io, .{ .succeeded = .catch_up });
    try std.testing.expectError(error.SubscriptionLagged, started_empty.next(immediately));
    try std.testing.expectEqualDeep(SyncEvent{ .succeeded = .catch_up }, try started_empty.next(immediately));

    var replay = try events.subscribe(SyncEvent, io, &events.sync, true);
    try std.testing.expectEqualDeep(SyncEvent{ .succeeded = .catch_up }, try replay.next(immediately));
    events.install(io, .{ .revision = 5, .info = .{ .up_to_date = true } });
    var no_replay = try events.subscribe(Applied, io, &events.applied, false);
    events.install(io, .{ .revision = 6, .info = .{ .up_to_date = true } });
    try std.testing.expectEqual(@as(u64, 6), (try no_replay.next(immediately)).revision);
    events.close(io);
    try std.testing.expectError(error.Closed, replay.next(immediately));
}
