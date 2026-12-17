//! Scoped, run-local followers backed by durable cursor pages.
const std = @import("std");
const database = @import("../database.zig");
const model = @import("../journal/model.zig");
const maintenance = @import("maintenance.zig");
const store_module = @import("../journal_upstream_store.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Error = model.JournalError;

/// Opening subscribes before the first page is read. A successful open owns one
/// session. Copy the run ID if the session needs it after open returns.
/// Wakeups prompt a read and carry no entries. A wait must honor its duration.
pub const Wait = struct {
    context: ?*anyopaque,
    open: *const fn (?*anyopaque, Io, model.RunId) Error!Session,
    poll_ms: u32 = 1_000,

    pub const poll: Wait = .{ .context = null, .open = openPoll };

    pub const Session = struct {
        context: ?*anyopaque,
        pause: *const fn (?*anyopaque, Io, Io.Clock.Duration) Error!void,
        release: *const fn (?*anyopaque, Io) void,
    };

    fn openPoll(_: ?*anyopaque, _: Io, _: model.RunId) Error!Session {
        return .{ .context = null, .pause = sleep, .release = releasePoll };
    }

    fn sleep(_: ?*anyopaque, io: Io, delay: Io.Clock.Duration) Error!void {
        try delay.sleep(io);
    }

    fn releasePoll(_: ?*anyopaque, _: Io) void {}
};

/// Owns the bounded retention registrations for one database schema. Keep it
/// alive until every follower and compaction lease is closed.
pub const Registry = struct {
    allocator: Allocator,
    io: Io,
    slots: []Slot,
    mutex: Io.Mutex = .init,
    generation: u64 = 0,
    barriers: std.StringHashMapUnmanaged(u64) = .empty,

    pub const max_followers = 4_096;
    pub const max_compactions = 4_096;

    const Slot = struct { generation: u64 = 0, run: ?[]u8 = null, cursor: ?model.Seq = null };
    const Ticket = struct { index: usize, generation: u64 };

    pub fn init(allocator: Allocator, io: Io, capacity: usize) Error!Registry {
        if (capacity == 0 or capacity > max_followers) return error.InvalidEvent;
        const slots = try allocator.alloc(Slot, capacity);
        @memset(slots, .{});
        return .{ .allocator = allocator, .io = io, .slots = slots };
    }

    pub fn deinit(registry: *Registry) Error!void {
        registry.mutex.lockUncancelable(registry.io);
        defer registry.mutex.unlock(registry.io);
        if (registry.barriers.count() != 0) return error.ReaderBehind;
        for (registry.slots) |slot| if (slot.run != null) return error.ReaderBehind;
        registry.allocator.free(registry.slots);
        registry.slots = &.{};
        registry.barriers.deinit(registry.allocator);
        registry.barriers = .empty;
    }

    /// Hold one maintenance lease per run through transaction settlement.
    /// The guarded run pauses admission while other runs can register and compact.
    pub fn guardCompaction(registry: *Registry, run: model.RunId) Error!RetentionLease {
        _ = try model.identifierLength(run);
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        if (registry.slots.len == 0) return error.JournalClosed;
        if (registry.barriers.contains(run)) return error.ReaderBehind;
        if (registry.barriers.count() == max_compactions) return error.QueueOverflow;
        const gen = try registry.nextGeneration();
        const key = try registry.allocator.dupe(u8, run);
        errdefer registry.allocator.free(key);
        try registry.barriers.putNoClobber(registry.allocator, key, gen);
        return .{ .registry = registry, .generation = gen };
    }

    fn register(registry: *Registry, options: model.StreamOptions) Error!Ticket {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        if (registry.slots.len == 0) return error.JournalClosed;
        if (registry.barriers.contains(options.run_id)) return error.ReaderBehind;
        for (registry.slots, 0..) |*slot, index| {
            if (slot.run != null) continue;
            const gen = try registry.nextGeneration();
            slot.* = .{
                .generation = gen,
                .run = try registry.allocator.dupe(u8, options.run_id),
                .cursor = options.after_sequence,
            };
            return .{ .index = index, .generation = gen };
        }
        return error.QueueOverflow;
    }

    fn nextGeneration(registry: *Registry) Error!u64 {
        registry.generation = std.math.add(u64, registry.generation, 1) catch return error.QueueOverflow;
        return registry.generation;
    }

    fn lookup(registry: *Registry, ticket: Ticket) ?*Slot {
        if (ticket.index >= registry.slots.len) return null;
        const slot = &registry.slots[ticket.index];
        if (slot.run == null or slot.generation != ticket.generation) return null;
        return slot;
    }

    fn unregister(registry: *Registry, ticket: Ticket) bool {
        registry.mutex.lockUncancelable(registry.io);
        defer registry.mutex.unlock(registry.io);
        const slot = registry.lookup(ticket) orelse return false;
        registry.allocator.free(slot.run orelse return false);
        slot.* = .{};
        return true;
    }

    fn position(registry: *Registry, ticket: Ticket) Error!?model.Seq {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const slot = registry.lookup(ticket) orelse return error.JournalClosed;
        return slot.cursor;
    }

    fn snapshot(registry: *Registry, ticket: Ticket, allocator: Allocator) Error!struct { run: []u8, cursor: ?model.Seq } {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const slot = registry.lookup(ticket) orelse return error.JournalClosed;
        const run = slot.run orelse return error.JournalClosed;
        return .{ .run = try allocator.dupe(u8, run), .cursor = slot.cursor };
    }

    fn advance(registry: *Registry, ticket: Ticket, prior: ?model.Seq, next: model.Seq) Error!void {
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const slot = registry.lookup(ticket) orelse return error.JournalClosed;
        if (slot.cursor != prior) return error.SequenceConflict;
        if (prior) |seq| if (next <= seq) return error.SequenceConflict;
        slot.cursor = next;
    }
};

/// The lease and its Registry outlive the reader guard borrowed by compaction.
pub const RetentionLease = struct {
    registry: *Registry,
    generation: ?u64,

    pub fn readerGuard(lease: *RetentionLease) maintenance.ReaderGuard {
        return .{ .context = lease, .check = check };
    }

    pub fn close(lease: *RetentionLease) void {
        const registry = lease.registry;
        registry.mutex.lockUncancelable(registry.io);
        defer registry.mutex.unlock(registry.io);
        const gen = lease.generation orelse return;
        lease.generation = null;
        var barriers = registry.barriers.iterator();
        while (barriers.next()) |entry| {
            if (entry.value_ptr.* != gen) continue;
            const run = entry.key_ptr.*;
            if (registry.barriers.remove(run)) registry.allocator.free(run);
            return;
        }
    }

    fn check(context: ?*anyopaque, io: Io, run: model.RunId, target: model.Seq) database.DatabaseError!bool {
        try io.checkCancel();
        const lease: *const RetentionLease = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        const registry = lease.registry;
        try registry.mutex.lock(registry.io);
        defer registry.mutex.unlock(registry.io);
        const current = registry.barriers.get(run) orelse return error.InvalidTransaction;
        if (lease.generation != current) return error.InvalidTransaction;
        for (registry.slots) |slot| {
            const id = slot.run orelse continue;
            if (!std.mem.eql(u8, id, run)) continue;
            if (model.cursorBehind(slot.cursor, target)) return false;
        }
        return true;
    }
};

/// Single consumer. Cancel and join a pending next call before closing from
/// another task. A terminal read error or cancellation closes the follower.
pub const Follower = struct {
    store: store_module.Store,
    registry: *Registry,
    ticket: ?Registry.Ticket,
    session: Wait.Session,
    poll_ms: u32,
    limit: usize,

    pub fn open(store: store_module.Store, registry: *Registry, options: model.StreamOptions, wait: Wait) Error!Follower {
        try options.entries().validate();
        if (wait.poll_ms == 0 or wait.poll_ms > 1_000) return error.InvalidEvent;
        const io = store.writer.io;
        try io.checkCancel();
        const ticket = try registry.register(options);
        errdefer _ = registry.unregister(ticket);
        const subscription = try wait.open(wait.context, io, options.run_id);
        return .{ .store = store, .registry = registry, .ticket = ticket, .session = subscription, .poll_ms = wait.poll_ms, .limit = options.limit };
    }

    pub fn cursor(follower: *const Follower) Error!?model.Seq {
        return follower.registry.position(follower.ticket orelse return error.JournalClosed);
    }

    /// Returns an owned page or null after an empty read and an expired wait.
    /// Even a zero timeout probes once. The timeout bounds waits between reads.
    /// When a cursor is compacted, detail gives the checkpoint for explicit resync.
    pub fn next(follower: *Follower, allocator: Allocator, timeout: Io.Timeout, detail: ?*model.ErrorDetail) Error!?model.EntriesPage {
        if (detail) |out| out.* = .{};
        const ticket = follower.ticket orelse return error.JournalClosed;
        const io = follower.store.writer.io;
        const deadline = try waitDeadline(io, timeout);
        errdefer follower.close();
        const snapshot = try follower.registry.snapshot(ticket, allocator);
        defer allocator.free(snapshot.run);
        const options: model.EntriesOptions = .{ .run_id = snapshot.run, .after = snapshot.cursor, .limit = follower.limit };
        while (true) {
            try io.checkCancel();
            var page = try follower.store.entries(allocator, options, detail);
            if (page.entries.len > 0) {
                errdefer page.deinit();
                try follower.registry.advance(ticket, snapshot.cursor, page.entries[page.entries.len - 1].seq);
                return page;
            }
            page.deinit();
            var delay: Io.Clock.Duration = .{ .raw = .fromMilliseconds(follower.poll_ms), .clock = .awake };
            if (deadline) |limit| {
                const remaining = limit.raw.nanoseconds -| limit.clock.now(io).nanoseconds;
                if (remaining <= 0) return null;
                delay.raw.nanoseconds = @min(delay.raw.nanoseconds, remaining);
            }
            try follower.session.pause(follower.session.context, io, delay);
        }
    }

    pub fn close(follower: *Follower) void {
        const ticket = follower.ticket orelse return;
        follower.ticket = null;
        const io = follower.store.writer.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (follower.registry.unregister(ticket)) follower.session.release(follower.session.context, io);
    }
};

fn waitDeadline(io: Io, timeout: Io.Timeout) Error!?Io.Clock.Timestamp {
    const clock = switch (timeout) {
        .none => return null,
        .duration => |delay| delay.clock,
        .deadline => |end| end.clock,
    };
    if (clock == .cpu_process or clock == .cpu_thread) return error.InvalidEvent;
    if (timeout == .deadline) return timeout.deadline;
    return .{
        .clock = clock,
        .raw = .{ .nanoseconds = clock.now(io).nanoseconds +| @max(0, timeout.duration.raw.nanoseconds) },
    };
}
