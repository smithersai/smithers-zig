//! Driver-neutral SQL execution and Smithers' serialized write boundary.
const std = @import("std");
const partition_locks = @import("database/partition_locks.zig");
pub const metrics = @import("database/metrics.zig");

pub const DatabaseErrorCode = enum { busy, constraint, io, schema, unsupported, unknown };
pub const DatabaseError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    Busy,
    Constraint,
    DatabaseIo,
    Schema,
    UnsupportedBackend,
    UnknownDatabaseFailure,
    RollbackFailed,
    PublicationFailed,
    InvalidStatement,
    InvalidTransaction,
};

pub const Value = union(enum) { null, integer: i64, real: f64, text: []const u8, blob: []const u8 };
pub const Field = struct { name: []const u8, value: Value };
pub const RowSink = struct {
    context: ?*anyopaque,
    row: *const fn (?*anyopaque, []const Field) DatabaseError!void,
};

pub const Command = union(enum) {
    begin,
    begin_partition: []const u8,
    write_scope: ?[]const u8,
    commit,
    rollback,
    savepoint: u32,
    release: u32,
    rollback_to: u32,
};

pub const Dialect = enum { sqlite, postgres };

/// Select bind markers for a trusted SQL template whose numbered parameters use ?N.
pub fn bindSql(comptime statement: []const u8, dialect: Dialect) []const u8 {
    if (statement.len < 2) return statement;
    const postgres = comptime blk: {
        @setEvalBranchQuota(@max(1000, statement.len * 2));
        var result: [statement.len]u8 = statement[0..statement.len].*;
        for (result[0 .. result.len - 1], 0..) |*byte, i| {
            if (byte.* == '?' and std.ascii.isDigit(result[i + 1])) byte.* = '$';
        }
        break :blk result;
    };
    return switch (dialect) {
        .sqlite => statement,
        .postgres => &postgres,
    };
}

pub const SqlClient = struct {
    context: *anyopaque,
    vtable: *const VTable,
    dialect: Dialect,
    read_only: bool = false,
    metrics_sink: ?metrics.Sink = null,
    use_guard: ?UseGuard = null,

    /// A borrowed driver may fence every call against its live reservation.
    pub const UseGuard = struct {
        context: *anyopaque,
        generation: u64,
        enter: *const fn (*anyopaque, u64, std.Io) DatabaseError!void,
        leave: *const fn (*anyopaque, std.Io) void,
    };

    pub const VTable = struct {
        control: *const fn (*anyopaque, std.Io, Command) DatabaseError!void,
        execute: *const fn (*anyopaque, std.mem.Allocator, std.Io, []const u8, []const Value, ?RowSink) DatabaseError!u64,
        reserve: ?*const fn (*anyopaque, std.Io) DatabaseError!SqlLease = null,
    };

    pub fn reserve(client: SqlClient, io: std.Io) DatabaseError!SqlLease {
        if (client.vtable.reserve) |acquire| return acquire(client.context, io);
        return .{ .client = client };
    }

    pub fn control(client: SqlClient, io: std.Io, command: Command) DatabaseError!void {
        const selected = switch (command) {
            .begin_partition => |partition| @as(?[]const u8, partition),
            .write_scope => |partition| partition,
            else => null,
        };
        if ((command == .begin_partition or command == .write_scope) and client.read_only) return error.UnsupportedBackend;
        if (selected) |partition| try validatePartition(partition);
        if (client.use_guard) |guard| try guard.enter(guard.context, guard.generation, io);
        defer if (client.use_guard) |guard| guard.leave(guard.context, io);
        return client.vtable.control(client.context, io, command);
    }

    pub fn execute(
        client: SqlClient,
        allocator: std.mem.Allocator,
        io: std.Io,
        sql: []const u8,
        args: []const Value,
        sink: ?RowSink,
    ) DatabaseError!u64 {
        if (client.use_guard) |guard| try guard.enter(guard.context, guard.generation, io);
        defer if (client.use_guard) |guard| guard.leave(guard.context, io);
        return client.vtable.execute(client.context, allocator, io, sql, args, sink);
    }
};

/// An exclusive session for one operation. An injected pool receives the
/// lease back before a retry or any publication outside the writer gate.
pub const SqlLease = struct {
    client: SqlClient,
    finalizer: ?struct {
        context: *anyopaque,
        index: usize,
        generation: u64,
        release: *const fn (*anyopaque, usize, u64, bool) void,
    } = null,

    pub fn release(lease: *SqlLease, discard: bool) void {
        const finalizer = lease.finalizer orelse return;
        lease.finalizer = null;
        finalizer.release(finalizer.context, finalizer.index, finalizer.generation, discard);
    }
};

/// The named partition owns every row used for a write or its decisions.
/// Null declares a schema-wide write. SQLite serializes either scope.
pub const WriteOptions = struct {
    partition: ?[]const u8 = null,
    tally: ?*metrics.Tally = null,
    /// An outer write signals settlement while it still owns the writer.
    /// The callback runs once across retries and must not use this writer.
    before_unlock: ?struct {
        context: *anyopaque,
        run: *const fn (*anyopaque, std.Io) void,
    } = null,
};

fn validatePartition(partition: []const u8) DatabaseError!void {
    if (partition.len > 4096 or std.mem.findScalar(u8, partition, 0) != null or !std.unicode.utf8ValidateSlice(partition)) return error.InvalidStatement;
}

pub const Callback = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, std.Io) DatabaseError!void,
    /// A post-commit callback can honor the writer's original cancellation
    /// policy. It still owns mandatory cleanup before returning Canceled.
    cancellable: bool = false,
};

pub const Body = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, *Transaction) DatabaseError!void,
};

pub const CommitObserver = struct {
    context: *anyopaque,
    run: *const fn (*anyopaque, std.Io) void,
};

pub const WriteRetryOptions = struct {
    max_attempts: u32 = 10,
    delay_ms: u32 = 50,
    max_delay_ms: u32 = 10_000,
};

pub const WriteObserver = struct {
    context: ?*anyopaque,
    event: *const fn (?*anyopaque, Event, DatabaseError) void,
    pub const Event = enum { retry, rollback_failed, publication_failed };

    fn record(observer: WriteObserver, event: Event, err: DatabaseError) void {
        observer.event(observer.context, event, err);
    }
};

/// A writer owns the driver's exclusive mutable transaction handle. A nested write uses its Transaction.
pub const DurableWriter = struct {
    client: SqlClient,
    io: std.Io,
    allocator: std.mem.Allocator,
    observer: WriteObserver,
    retry: WriteRetryOptions = .{},
    gate: std.Io.Mutex = .init,
    failed_rollback: bool = false,

    /// Runs a trusted read statement outside any writer transaction on this connection.
    pub fn query(writer: *DurableWriter, sql: []const u8, args: []const Value, sink: RowSink) DatabaseError!void {
        try writer.gate.lock(writer.io);
        defer writer.gate.unlock(writer.io);
        if (writer.failed_rollback) return error.RollbackFailed;
        _ = try writer.client.execute(writer.allocator, writer.io, sql, args, sink);
    }

    /// Share the caller's snapshot when a reader participates in a larger pass.
    pub fn queryScoped(writer: *DurableWriter, scope: ?*Transaction, sql: []const u8, args: []const Value, sink: RowSink) DatabaseError!void {
        const tx = scope orelse return writer.query(sql, args, sink);
        if (tx.writer != writer) return error.InvalidTransaction;
        _ = try tx.execute(sql, args, sink);
    }

    pub fn write(writer: *DurableWriter, body: Body) DatabaseError!void {
        return writer.writeWithOptions(body, .{});
    }

    pub fn writeWithOptions(writer: *DurableWriter, body: Body, options: WriteOptions) DatabaseError!void {
        if (writer.client.read_only) return error.UnsupportedBackend;
        if (options.partition) |partition| try validatePartition(partition);
        var scope = options;
        if (writer.client.dialect == .sqlite) {
            scope.partition = null;
            scope.tally = null;
        }
        return writer.transact(body, scope);
    }

    /// Run a consistent set of reads on a connection the driver opened
    /// read-only. The driver's begin must take a read snapshot on this handle.
    pub fn readSnapshot(writer: *DurableWriter, body: Body) DatabaseError!void {
        if (!writer.client.read_only) return error.UnsupportedBackend;
        return writer.transact(body, .{});
    }

    fn transact(writer: *DurableWriter, body: Body, options: WriteOptions) DatabaseError!void {
        var interrupted = false;
        defer if (interrupted) writer.io.recancel();
        try writer.gate.lock(writer.io);
        var held = true;
        defer if (held) writer.unlock(options);
        if (writer.failed_rollback) return error.RollbackFailed;
        var delay = @min(@max(writer.retry.delay_ms, 1), @max(writer.retry.max_delay_ms, 1));
        const max_attempts = @max(writer.retry.max_attempts, 1);
        var lock_started: ?std.Io.Timestamp = null;
        for (0..max_attempts) |trial| {
            if (options.tally != null and lock_started == null) lock_started = std.Io.Clock.awake.now(writer.io);
            var state: Transaction = .{ .writer = writer, .client = writer.client, .locks = .{ .root = options.partition }, .tally = options.tally };
            defer state.deinit();
            writer.transactOnLease(&state, body, options, &lock_started) catch |err| {
                if (err != error.Busy or trial + 1 == max_attempts) return err;
                writer.observer.record(.retry, err);
                metrics.Sink.emit(writer.client.metrics_sink, writer.io, .write_retry);
                try writer.io.sleep(.fromMilliseconds(delay), .awake);
                delay = @min(delay *| 2, @max(writer.retry.max_delay_ms, 1));
                continue;
            };
            // A publication can perform a fresh write and must not retain this permit.
            writer.unlock(options);
            held = false;
            if (writer.runCallbacks(state.publish.items, .publication_failed, false, &interrupted)) return error.PublicationFailed;
            return;
        }
        return error.Busy;
    }

    fn transactOnLease(writer: *DurableWriter, state: *Transaction, body: Body, options: WriteOptions, lock_started: *?std.Io.Timestamp) DatabaseError!void {
        var lease = try writer.client.reserve(writer.io);
        defer lease.release(state.discard_session);
        state.client = lease.client;
        state.replaceable_session = lease.finalizer != null;
        try writer.attempt(state, body, options, lock_started);
        for (state.locked_commit.items) |observer| observer.run(observer.context, writer.io);
    }

    fn unlock(writer: *DurableWriter, options: WriteOptions) void {
        if (options.before_unlock) |completion| completion.run(completion.context, writer.io);
        writer.gate.unlock(writer.io);
    }

    fn attempt(writer: *DurableWriter, state: *Transaction, body: Body, options: WriteOptions, lock_started: *?std.Io.Timestamp) DatabaseError!void {
        try state.client.control(writer.io, if (options.partition) |partition| .{ .begin_partition = partition } else .begin);
        if (state.tally) |tally| {
            if (lock_started.*) |start| {
                const scope: metrics.Tally.Lock = if (options.partition == null) .schema else .partition;
                tally.record(writer.io, scope, start.durationTo(std.Io.Clock.awake.now(writer.io)));
                lock_started.* = null;
            }
        }
        body.run(body.context, state) catch |err| return state.abort(err);
        if (state.poisoned) return state.abort(error.InvalidTransaction);
        const protection = writer.io.swapCancelProtection(.blocked);
        defer _ = writer.io.swapCancelProtection(protection);
        state.client.control(writer.io, .commit) catch |err| return state.abort(err);
    }

    fn runCallbacks(writer: *DurableWriter, callbacks: []const Callback, event: WriteObserver.Event, reverse: bool, interrupted: ?*bool) bool {
        const protection = writer.io.swapCancelProtection(.blocked);
        defer _ = writer.io.swapCancelProtection(protection);
        var failed = false;
        for (0..callbacks.len) |i| {
            const callback = callbacks[if (reverse) callbacks.len - 1 - i else i];
            const result = if (callback.cancellable and interrupted != null)
                writer.runCancellable(callback, protection, interrupted.?)
            else
                callback.run(callback.context, writer.io);
            result catch |err| {
                writer.observer.record(event, err);
                failed = true;
            };
        }
        return failed;
    }

    fn runCancellable(writer: *DurableWriter, callback: Callback, original: std.Io.CancelProtection, interrupted: *bool) DatabaseError!void {
        const masked = writer.io.swapCancelProtection(original);
        defer _ = writer.io.swapCancelProtection(masked);
        if (interrupted.*) {
            writer.io.recancel();
            interrupted.* = false;
        }
        defer writer.io.checkCancel() catch {
            interrupted.* = true;
        };
        callback.run(callback.context, writer.io) catch |err| switch (err) {
            error.Canceled => interrupted.* = true,
            else => |cause| return cause,
        };
    }
};

pub const Transaction = struct {
    writer: *DurableWriter,
    client: SqlClient,
    locks: partition_locks.Locks = .{},
    tally: ?*metrics.Tally = null,
    widened: bool = false,
    locked_commit: std.ArrayList(CommitObserver) = .empty,
    publish: std.ArrayList(Callback) = .empty,
    undo: std.ArrayList(Callback) = .empty,
    height: u32 = 0,
    poisoned: bool = false,
    replaceable_session: bool = false,
    discard_session: bool = false,

    pub fn execute(tx: *Transaction, sql: []const u8, args: []const Value, sink: ?RowSink) DatabaseError!u64 {
        if (tx.poisoned) return error.InvalidTransaction;
        return tx.client.execute(tx.writer.allocator, tx.writer.io, sql, args, sink);
    }

    pub fn afterCommit(tx: *Transaction, callback: Callback) DatabaseError!void {
        return tx.publish.append(tx.writer.allocator, callback);
    }

    /// Records in-memory state at a successful outer commit before another
    /// write can begin. The observer cannot issue SQL or use this writer.
    pub fn afterCommitLocked(tx: *Transaction, observer: CommitObserver) DatabaseError!void {
        return tx.locked_commit.append(tx.writer.allocator, observer);
    }

    pub fn afterRollback(tx: *Transaction, callback: Callback) DatabaseError!void {
        return tx.undo.append(tx.writer.allocator, callback);
    }

    pub fn savepoint(tx: *Transaction, body: Body) DatabaseError!void {
        return tx.nested(body, null);
    }

    /// The nested write acquires its scope in the enclosing transaction.
    /// The enclosing rollback releases the acquired locks with its writes.
    pub fn savepointWithOptions(tx: *Transaction, body: Body, options: WriteOptions) DatabaseError!void {
        if (tx.writer.client.read_only) return error.UnsupportedBackend;
        if (options.partition) |partition| try validatePartition(partition);
        if (tx.writer.client.dialect != .postgres) return tx.nested(body, null);
        const tally = tx.tally;
        if (options.tally) |scope| tx.tally = scope;
        defer tx.tally = tally;
        if (tx.locks.covers(options.partition)) return tx.nested(body, null);
        return tx.nested(body, options);
    }

    fn nested(tx: *Transaction, body: Body, options: ?WriteOptions) DatabaseError!void {
        if (tx.poisoned or tx.height == 128) return error.InvalidTransaction;
        const writer = tx.writer;
        tx.height += 1;
        defer tx.height -= 1;
        const callbacks = CallbackCounts{ .locked_commit = tx.locked_commit.items.len, .publish = tx.publish.items.len, .undo = tx.undo.items.len };
        if (options) |scope| {
            try tx.acquireScope(scope, callbacks);
        }
        try tx.client.control(writer.io, .{ .savepoint = tx.height });
        body.run(body.context, tx) catch |err| {
            return tx.undoSavepoint(callbacks, err);
        };
        tx.client.control(writer.io, .{ .release = tx.height }) catch |err| {
            return tx.undoSavepoint(callbacks, err);
        };
        tx.locks.release(tx.height);
    }

    const CallbackCounts = struct { locked_commit: usize, publish: usize, undo: usize };

    fn acquireScope(tx: *Transaction, scope: WriteOptions, callbacks: CallbackCounts) DatabaseError!void {
        const writer = tx.writer;
        const owned = try tx.locks.prepare(writer.allocator, scope.partition);
        errdefer if (owned) |name| writer.allocator.free(name);
        // Roll back an unsuccessful lock wait without aborting the parent.
        // A successful release transfers the new lock to the parent scope.
        try tx.client.control(writer.io, .{ .savepoint = tx.height });
        const started: ?std.Io.Timestamp = if (tx.tally != null) std.Io.Clock.awake.now(writer.io) else null;
        tx.client.control(writer.io, .{ .write_scope = scope.partition }) catch |err| return tx.undoSavepoint(callbacks, err);
        if (tx.tally) |tally| {
            if (started) |start| {
                const kind: metrics.Tally.Lock = if (scope.partition == null and !tx.widened) .widen else .join;
                tally.record(writer.io, kind, start.durationTo(std.Io.Clock.awake.now(writer.io)));
            }
        }
        if (scope.partition == null) tx.widened = true;
        tx.client.control(writer.io, .{ .release = tx.height }) catch |err| return tx.undoSavepoint(callbacks, err);
        tx.locks.acquire(owned, tx.height - 1);
    }

    fn undoSavepoint(tx: *Transaction, callbacks: CallbackCounts, cause: DatabaseError) DatabaseError {
        const writer = tx.writer;
        const protection = writer.io.swapCancelProtection(.blocked);
        defer _ = writer.io.swapCancelProtection(protection);
        tx.client.control(writer.io, .{ .rollback_to = tx.height }) catch |err| return tx.poison(err);
        tx.client.control(writer.io, .{ .release = tx.height }) catch |err| return tx.poison(err);
        tx.locks.rollback(writer.allocator, tx.height);
        tx.locked_commit.items.len = callbacks.locked_commit;
        tx.publish.items.len = callbacks.publish;
        const failed = writer.runCallbacks(tx.undo.items[callbacks.undo..], .rollback_failed, true, null);
        tx.undo.items.len = callbacks.undo;
        return if (failed) tx.poison(error.RollbackFailed) else cause;
    }

    fn poison(tx: *Transaction, err: DatabaseError) DatabaseError {
        tx.poisoned = true;
        tx.writer.observer.record(.rollback_failed, err);
        return error.RollbackFailed;
    }

    fn abort(tx: *Transaction, cause: DatabaseError) DatabaseError {
        const writer = tx.writer;
        const protection = writer.io.swapCancelProtection(.blocked);
        defer _ = writer.io.swapCancelProtection(protection);
        tx.client.control(writer.io, .rollback) catch |err| {
            if (tx.replaceable_session) tx.discard_session = true else writer.failed_rollback = true;
            _ = writer.runCallbacks(tx.undo.items, .rollback_failed, true, null);
            return tx.poison(err);
        };
        const failed = writer.runCallbacks(tx.undo.items, .rollback_failed, true, null);
        return if (failed) error.RollbackFailed else cause;
    }

    fn deinit(tx: *Transaction) void {
        tx.locks.deinit(tx.writer.allocator);
        tx.locked_commit.deinit(tx.writer.allocator);
        tx.publish.deinit(tx.writer.allocator);
        tx.undo.deinit(tx.writer.allocator);
    }
};

pub fn codeOf(err: DatabaseError) DatabaseErrorCode {
    return switch (err) {
        error.Busy => .busy,
        error.Constraint => .constraint,
        error.DatabaseIo => .io,
        error.Schema => .schema,
        error.UnsupportedBackend => .unsupported,
        else => .unknown,
    };
}

test "busy COMMIT rolls back local state and retries the whole write before publishing" {
    const Harness = struct {
        calls: u32 = 0,
        tentative: u32 = 0,
        published: u32 = 0,
        locked: u32 = 0,
        nested_locked: u32 = 0,

        fn control(context: *anyopaque, _: std.Io, command: Command) DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context));
            if (command == .commit and self.calls == 1) return error.Busy;
        }

        fn execute(_: *anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: []const Value, _: ?RowSink) DatabaseError!u64 {
            return 0;
        }

        fn event(_: ?*anyopaque, _: WriteObserver.Event, _: DatabaseError) void {}

        fn body(context: ?*anyopaque, tx: *Transaction) DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            try tx.afterRollback(.{ .context = self, .run = undo });
            self.tentative += 1;
            try tx.afterCommitLocked(.{ .context = self, .run = settled });
            if (tx.savepoint(.{ .context = self, .run = rolledBackChild })) |_| {
                return error.InvalidTransaction;
            } else |err| if (err != error.InvalidStatement) return err;
            try tx.afterCommit(.{ .context = self, .run = publish });
        }

        fn rolledBackChild(context: ?*anyopaque, tx: *Transaction) DatabaseError!void {
            try tx.afterCommitLocked(.{ .context = context orelse return error.InvalidTransaction, .run = settledChild });
            return error.InvalidStatement;
        }

        fn settled(context: *anyopaque, _: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.locked += 1;
        }

        fn settledChild(context: *anyopaque, _: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.nested_locked += 1;
        }

        fn undo(context: ?*anyopaque, _: std.Io) DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.tentative -= 1;
        }

        fn publish(context: ?*anyopaque, _: std.Io) DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.locked != 1 or self.nested_locked != 0) return error.InvalidTransaction;
            self.published += 1;
        }
    };
    var harness: Harness = .{};
    var registry: metrics.Registry = .{};
    var writer: DurableWriter = .{
        .client = .{ .context = &harness, .dialect = .sqlite, .vtable = &.{ .control = Harness.control, .execute = Harness.execute }, .metrics_sink = registry.sink() },
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .observer = .{ .context = null, .event = Harness.event },
        .retry = .{ .max_attempts = 2, .delay_ms = 1 },
    };
    var tally: metrics.Tally = .{};
    try writer.writeWithOptions(.{ .context = &harness, .run = Harness.body }, .{ .tally = &tally });
    try std.testing.expectEqual(@as(u32, 2), harness.calls);
    try std.testing.expectEqual(@as(u32, 1), harness.tentative);
    try std.testing.expectEqual(@as(u32, 1), harness.published);
    const observed = registry.snapshot(writer.io);
    try std.testing.expectEqual(1, observed.write_retries);
    try std.testing.expectEqual(0, observed.writer_lock_wait.count);
    try std.testing.expectEqualDeep(metrics.WriteTally{}, tally.snapshot(writer.io));
}

test "a joined partition outlives a failed nested write and ends with the savepoint that owns it" {
    const Harness = struct {
        joins: usize = 0,

        fn control(context: *anyopaque, _: std.Io, command: Command) DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context));
            if (command == .write_scope) self.joins += 1;
        }

        fn execute(_: *anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: []const Value, _: ?RowSink) DatabaseError!u64 {
            return 0;
        }

        fn event(_: ?*anyopaque, _: WriteObserver.Event, _: DatabaseError) void {}

        fn succeed(_: ?*anyopaque, _: *Transaction) DatabaseError!void {}

        fn fail(_: ?*anyopaque, _: *Transaction) DatabaseError!void {
            return error.InvalidStatement;
        }

        fn join(self: *@This(), tx: *Transaction, run: @FieldType(Body, "run"), joins: usize) !void {
            const refused = if (tx.savepointWithOptions(.{ .context = null, .run = run }, .{ .partition = "run-b" })) |_| false else |err| switch (err) {
                error.InvalidStatement => true,
                else => return err,
            };
            if (refused != (run == &fail) or self.joins != joins) return error.InvalidTransaction;
        }

        fn child(context: ?*anyopaque, tx: *Transaction) DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            try self.join(tx, fail, 1);
            // The driver took the lock before the savepoint that failed.
            try self.join(tx, succeed, 1);
            return error.InvalidStatement;
        }

        fn body(context: ?*anyopaque, tx: *Transaction) DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (tx.savepoint(.{ .context = self, .run = child })) |_| {
                return error.InvalidTransaction;
            } else |err| if (err != error.InvalidStatement) return err;
            // Rolling back the owner released the lock, so the next write asks again.
            try self.join(tx, succeed, 2);
            try self.join(tx, fail, 2);
            try self.join(tx, succeed, 2);
        }
    };
    var harness: Harness = .{};
    var writer: DurableWriter = .{
        .client = .{ .context = &harness, .dialect = .postgres, .vtable = &.{ .control = Harness.control, .execute = Harness.execute } },
        .io = std.testing.io,
        .allocator = std.testing.allocator,
        .observer = .{ .context = null, .event = Harness.event },
    };
    try writer.writeWithOptions(.{ .context = &harness, .run = Harness.body }, .{ .partition = "run-a" });
    try std.testing.expectEqual(2, harness.joins);
}
