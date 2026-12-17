//! An explicitly scoped pool of exclusive native PostgreSQL connections.
const std = @import("std");
const database = @import("../database.zig");
const postgres = @import("../database_postgres.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const Error = database.DatabaseError || error{PoolClosed};

pub const Connector = struct {
    context: *const anyopaque,
    open: *const fn (*const anyopaque, Allocator, Io) database.DatabaseError!postgres.Connection,
};

pub const Configuration = struct {
    library: *const postgres.Library,
    options: postgres.Options,
    wait: postgres.Wait = .system,

    pub fn connector(config: *const Configuration) Connector {
        return .{ .context = config, .open = open };
    }

    fn open(context: *const anyopaque, allocator: Allocator, io: Io) database.DatabaseError!postgres.Connection {
        const config: *const Configuration = @ptrCast(@alignCast(context));
        return postgres.Connection.open(config.library, allocator, io, config.wait, config.options);
    }
};

pub const Options = struct {
    capacity: usize = 10,
    warning_after_ms: u32 = 10_000,
    metrics_sink: ?database.metrics.Sink = null,
    /// Called once while capacity is exhausted. The observer must return
    /// promptly and cannot call back into the pool.
    observer: ?struct {
        context: ?*anyopaque,
        waiting: *const fn (?*anyopaque, Io.Duration) void,
    } = null,
};

/// Keep the pool and its connector stable. Stop starting new calls and join
/// their tasks before destroying the pool.
pub const Pool = struct {
    allocator: Allocator,
    io: Io,
    connector: Connector,
    options: Options,
    slots: []Slot,
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    state: enum { open, closing, closed } = .open,
    acquiring: usize = 0,
    borrowed: usize = 0,

    const Slot = struct {
        connection: ?postgres.Connection = null,
        state: enum { free, leased, returning } = .free,
        generation: u64 = 0,
    };

    pub fn init(allocator: Allocator, io: Io, connector: Connector, options: Options) Error!Pool {
        if (options.capacity == 0 or options.capacity > 256 or options.warning_after_ms == 0) return error.InvalidStatement;
        const slots = try allocator.alloc(Slot, options.capacity);
        @memset(slots, .{});
        return .{ .allocator = allocator, .io = io, .connector = connector, .options = options, .slots = slots };
    }

    pub fn acquire(pool: *Pool) Error!Lease {
        const io = pool.io;
        try io.checkCancel();
        const started = Io.Clock.awake.now(io);
        var lease = try pool.reserve(started);
        errdefer lease.release();
        const slot = &pool.slots[lease.index];
        if (slot.connection == null) {
            slot.connection = try pool.connector.open(pool.connector.context, pool.allocator, io);
        }
        try io.checkCancel();
        database.metrics.Sink.emit(pool.options.metrics_sink, io, .{ .connection_wait = started.durationTo(Io.Clock.awake.now(io)) });
        return lease;
    }

    fn reserve(pool: *Pool, started: Io.Timestamp) Error!Lease {
        const io = pool.io;
        try pool.mutex.lock(io);
        defer pool.mutex.unlock(io);
        if (pool.state != .open) return error.PoolClosed;
        pool.acquiring += 1;
        defer {
            pool.acquiring -= 1;
            if (pool.state == .closing) pool.changed.broadcast(io);
        }
        var warning = pool.options.observer;
        while (pool.state == .open) {
            if (pool.available()) |index| {
                const slot = &pool.slots[index];
                slot.generation = std.math.add(u64, slot.generation, 1) catch return error.InvalidTransaction;
                slot.state = .leased;
                pool.borrowed += 1;
                return .{ .pool = pool, .index = index, .generation = slot.generation };
            }
            if (warning) |observer| {
                const at: Io.Clock.Timestamp = .{
                    .raw = started.addDuration(.fromMilliseconds(pool.options.warning_after_ms)),
                    .clock = .awake,
                };
                pool.changed.waitTimeout(io, &pool.mutex, .{ .deadline = at }) catch |err| switch (err) {
                    error.Canceled => return error.Canceled,
                    error.Timeout => {
                        pool.mutex.unlock(io);
                        observer.waiting(observer.context, started.durationTo(Io.Clock.awake.now(io)));
                        pool.mutex.lockUncancelable(io);
                        warning = null;
                    },
                };
            } else try pool.changed.wait(io, &pool.mutex);
        }
        return error.PoolClosed;
    }

    fn available(pool: *const Pool) ?usize {
        var vacant: ?usize = null;
        for (pool.slots, 0..) |*slot, index| {
            if (slot.state != .free) continue;
            if (slot.connection != null) return index;
            vacant = vacant orelse index;
        }
        return vacant;
    }

    /// Rejects waiting acquisitions and joins them and all existing borrowers.
    pub fn close(pool: *Pool) void {
        const io = pool.io;
        pool.mutex.lockUncancelable(io);
        defer pool.mutex.unlock(io);
        if (pool.state == .closed) return;
        pool.state = .closing;
        pool.changed.broadcast(io);
        while (pool.borrowed != 0 or pool.acquiring != 0) pool.changed.waitUncancelable(io, &pool.mutex);
        if (pool.state == .closed) return;
        for (pool.slots) |*slot| {
            if (slot.connection) |*connection| connection.close();
            slot.connection = null;
        }
        pool.state = .closed;
        pool.changed.broadcast(io);
    }

    pub fn deinit(pool: *Pool) void {
        pool.close();
        pool.allocator.free(pool.slots);
        pool.slots = &.{};
    }
};

pub const Lease = struct {
    pool: *Pool,
    index: usize,
    generation: u64,

    /// The caller finishes all statements or transactions before releasing.
    pub fn client(lease: *const Lease) Error!database.SqlClient {
        const pool = lease.pool;
        try pool.mutex.lock(pool.io);
        defer pool.mutex.unlock(pool.io);
        const slot = lease.current() orelse return error.InvalidTransaction;
        const connection = if (slot.connection) |*value| value else return error.DatabaseIo;
        return connection.service();
    }

    pub fn release(lease: *Lease) void {
        const pool = lease.pool;
        const io = pool.io;
        pool.mutex.lockUncancelable(io);
        const slot = lease.current() orelse {
            pool.mutex.unlock(io);
            return;
        };
        slot.state = .returning;
        pool.mutex.unlock(io);

        if (slot.connection) |*connection| {
            if (!connection.reusable()) {
                connection.close();
                slot.connection = null;
            }
        }
        pool.mutex.lockUncancelable(io);
        defer pool.mutex.unlock(io);
        slot.state = .free;
        pool.borrowed -= 1;
        pool.changed.broadcast(io);
    }

    fn current(lease: *const Lease) ?*Pool.Slot {
        if (lease.index >= lease.pool.slots.len) return null;
        const slot = &lease.pool.slots[lease.index];
        if (slot.state != .leased or slot.generation != lease.generation) return null;
        return slot;
    }
};
