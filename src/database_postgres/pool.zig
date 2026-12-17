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
    read_only: bool = false,
};

pub const Configuration = struct {
    library: *const postgres.Library,
    options: postgres.Options,
    wait: postgres.Wait = .system,

    pub fn connector(config: *const Configuration) Connector {
        return .{ .context = config, .open = open, .read_only = config.options.read_only };
    }

    fn open(context: *const anyopaque, allocator: Allocator, io: Io) database.DatabaseError!postgres.Connection {
        const config: *const Configuration = @ptrCast(@alignCast(context));
        return postgres.Connection.open(config.library, allocator, io, config.wait, config.options);
    }
};

pub const Options = struct {
    capacity: usize = 10,
    /// Retire unused sessions after this interval. Timed retirement uses an
    /// injected I/O task. Null disables retirement based on inactivity.
    idle_timeout_ms: ?u32 = 60_000,
    /// Retire an expired session when its current lease ends. Zero permits
    /// one lease for each newly opened session.
    session_lifetime_ms: ?u32 = null,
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
    retirement: ?Io.Future(void) = null,

    const Slot = struct {
        connection: ?postgres.Connection = null,
        state: enum { free, leased, returning } = .free,
        generation: u64 = 0,
        opened: Io.Timestamp = .zero,
        idle_until: ?Io.Timestamp = null,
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
        if (slot.idle_until) |deadline| if (due(deadline, Io.Clock.awake.now(io))) {
            if (slot.connection) |*connection| connection.close();
            slot.connection = null;
        };
        slot.idle_until = null;
        if (slot.connection == null) {
            var connection = try pool.connector.open(pool.connector.context, pool.allocator, io);
            errdefer connection.close();
            if (connection.read_only != pool.connector.read_only) return error.InvalidTransaction;
            slot.connection = connection;
            slot.opened = Io.Clock.awake.now(io);
        }
        try io.checkCancel();
        database.metrics.Sink.emit(pool.options.metrics_sink, io, .{ .connection_wait = started.durationTo(Io.Clock.awake.now(io)) });
        return lease;
    }

    /// Provides standalone statements and reservations for DurableWriter.
    /// Callers reserve an exclusive session before sending transaction control.
    pub fn service(pool: *Pool) database.SqlClient {
        return .{
            .context = pool,
            .vtable = &vtable,
            .dialect = .postgres,
            .read_only = pool.connector.read_only,
            .metrics_sink = pool.options.metrics_sink,
        };
    }

    const vtable: database.SqlClient.VTable = .{ .control = control, .execute = execute, .reserve = reserveClient };

    fn control(_: *anyopaque, _: Io, _: database.Command) database.DatabaseError!void {
        return error.InvalidTransaction;
    }

    fn execute(context: *anyopaque, allocator: Allocator, io: Io, sql: []const u8, args: []const database.Value, sink: ?database.RowSink) database.DatabaseError!u64 {
        var lease = try reserveClient(context, io);
        defer lease.release(false);
        return lease.client.execute(allocator, io, sql, args, sink);
    }

    fn reserveClient(context: *anyopaque, io: Io) database.DatabaseError!database.SqlLease {
        const pool: *Pool = @ptrCast(@alignCast(context));
        if (io.vtable != pool.io.vtable or io.userdata != pool.io.userdata) return error.InvalidTransaction;
        var lease = pool.acquire() catch |err| switch (err) {
            error.PoolClosed => return error.DatabaseIo,
            else => |cause| return cause,
        };
        errdefer lease.release();
        return .{
            .client = try lease.client(),
            .finalizer = .{ .context = pool, .index = lease.index, .generation = lease.generation, .release = releaseClient },
        };
    }

    fn releaseClient(context: *anyopaque, index: usize, generation: u64, discard: bool) void {
        const pool: *Pool = @ptrCast(@alignCast(context));
        var lease: Lease = .{ .pool = pool, .index = index, .generation = generation };
        lease.returnSlot(discard);
    }

    fn reserve(pool: *Pool, started: Io.Timestamp) Error!Lease {
        const io = pool.io;
        try pool.mutex.lock(io);
        defer pool.mutex.unlock(io);
        if (pool.state != .open) return error.PoolClosed;
        if (pool.retirement == null and ((pool.options.idle_timeout_ms orelse 0) != 0 or (pool.options.session_lifetime_ms orelse 0) != 0)) {
            pool.retirement = io.concurrent(retireIdle, .{pool}) catch return error.DatabaseIo;
        }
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

    fn due(deadline: Io.Timestamp, now: Io.Timestamp) bool {
        return deadline.nanoseconds <= now.nanoseconds;
    }

    fn idleDeadline(pool: *const Pool, slot: *const Slot, now: Io.Timestamp) ?Io.Timestamp {
        const lifetime = if (pool.options.session_lifetime_ms) |ms| slot.opened.addDuration(.fromMilliseconds(ms)) else null;
        const idle = if (pool.options.idle_timeout_ms) |ms| now.addDuration(.fromMilliseconds(ms)) else return lifetime;
        if (lifetime) |deadline| if (due(deadline, idle)) return deadline;
        return idle;
    }

    fn retireIdle(pool: *Pool) void {
        const io = pool.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        pool.mutex.lockUncancelable(io);
        defer pool.mutex.unlock(io);
        while (pool.state == .open) {
            var next: ?Io.Timestamp = null;
            const now = Io.Clock.awake.now(io);
            for (pool.slots) |*slot| {
                if (slot.state != .free) continue;
                const deadline = slot.idle_until orelse continue;
                if (due(deadline, now)) {
                    if (slot.connection) |value| {
                        var connection = value;
                        slot.state = .returning;
                        slot.connection = null;
                        slot.idle_until = null;
                        pool.mutex.unlock(io);
                        connection.close();
                        pool.mutex.lockUncancelable(io);
                        slot.state = .free;
                        pool.changed.broadcast(io);
                    } else slot.idle_until = null;
                    break;
                }
                if (next == null or due(deadline, next.?)) next = deadline;
            } else {
                if (next) |at| {
                    pool.changed.waitTimeout(io, &pool.mutex, .{ .deadline = .{ .clock = .awake, .raw = at } }) catch |err| switch (err) {
                        error.Timeout => {},
                        error.Canceled => io.recancel(),
                    };
                } else pool.changed.waitUncancelable(io, &pool.mutex);
            }
        }
    }

    /// Rejects waiting acquisitions and joins them and all existing borrowers.
    pub fn close(pool: *Pool) void {
        const io = pool.io;
        pool.mutex.lockUncancelable(io);
        defer pool.mutex.unlock(io);
        while (pool.state == .closing) pool.changed.waitUncancelable(io, &pool.mutex);
        if (pool.state == .closed) return;
        pool.state = .closing;
        pool.changed.broadcast(io);
        if (pool.retirement) |reaper| {
            pool.retirement = null;
            pool.mutex.unlock(io);
            var task = reaper;
            task.await(io);
            pool.mutex.lockUncancelable(io);
        }
        while (pool.borrowed != 0 or pool.acquiring != 0) pool.changed.waitUncancelable(io, &pool.mutex);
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
    pub fn client(lease: *const Lease) database.DatabaseError!database.SqlClient {
        const pool = lease.pool;
        try pool.mutex.lock(pool.io);
        defer pool.mutex.unlock(pool.io);
        const slot = lease.current() orelse return error.InvalidTransaction;
        const connection = if (slot.connection) |*value| value else return error.DatabaseIo;
        return connection.service();
    }

    pub fn release(lease: *Lease) void {
        lease.returnSlot(false);
    }

    fn returnSlot(lease: *Lease, discard: bool) void {
        const pool = lease.pool;
        const io = pool.io;
        pool.mutex.lockUncancelable(io);
        const slot = lease.current() orelse {
            pool.mutex.unlock(io);
            return;
        };
        slot.state = .returning;
        pool.mutex.unlock(io);

        const now = Io.Clock.awake.now(io);
        const deadline = pool.idleDeadline(slot, now);
        if (slot.connection) |*connection| {
            if (discard or !connection.reusable() or (deadline != null and Pool.due(deadline.?, now))) {
                connection.close();
                slot.connection = null;
            }
        }
        pool.mutex.lockUncancelable(io);
        defer pool.mutex.unlock(io);
        slot.idle_until = if (slot.connection != null) deadline else null;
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
