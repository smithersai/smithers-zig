//! Synthetic PostgreSQL cluster contract exercised explicitly by an opt-in fixture host.
const std = @import("std");
const database = @import("../database.zig");
const postgres = @import("../database_postgres.zig");

const Error = database.DatabaseError;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;

pub fn run(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options: postgres.Options = .{
        .socket_dir = socket_dir,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
        .writer_lock_timeout_ms = 40,
    };
    var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer setup.close();
    _ = try setup.service().execute(allocator, io, "CREATE SCHEMA \"fixture schema\"", &.{}, null);
    var metrics: database.metrics.Registry = .{};
    options.metrics_sink = metrics.sink();
    var refused = options;
    refused.database_name = "absent_fixture_database";
    try testing.expectError(error.DatabaseIo, postgres.Connection.open(&library, allocator, io, .system, refused));
    options.schema = "fixture schema";
    var primary = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer primary.close();
    var competing = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer competing.close();
    const client = primary.service();
    try testing.expectEqual(.postgres, client.dialect);
    _ = try client.execute(allocator, io, "CREATE TABLE entries (id numeric PRIMARY KEY, reading numeric, payload text, digest bytea, optional bigint)", &.{}, null);

    const args = [_]database.Value{
        .{ .integer = 7 },                .{ .real = 1.75 },
        .{ .text = "fixture 'quoted'; π" },
        .{ .blob = &.{ 0xff, 0, 0x10 } }, .null,
    };
    var verified: usize = 0;
    const sink: database.RowSink = .{ .context = &verified, .row = decodedRow };
    try testing.expectEqual(@as(u64, 1), try client.execute(allocator, io, "INSERT INTO entries VALUES ($1, $2, $3, $4, $5) RETURNING *", &args, sink));
    try testing.expectEqual(@as(u64, 0), try client.execute(allocator, io, "SELECT * FROM entries", &.{}, sink));
    try testing.expectEqual(@as(usize, 2), verified);
    try testing.expectError(error.Constraint, client.execute(allocator, io, "INSERT INTO entries (id) VALUES ($1)", &.{.{ .integer = 7 }}, null));
    try testing.expectError(error.InvalidStatement, client.execute(allocator, io, "SELECT $1::text", &.{.{ .text = "fixture\x00value" }}, null));
    try testing.expectError(error.UnknownDatabaseFailure, client.execute(allocator, io, "SELECT 9007199254740992::numeric", &.{}, .{ .context = null, .row = discard }));
    try testing.expectEqual(@as(i64, 1), try countRows(client, allocator, io));

    try client.control(io, .begin);
    try testing.expectError(error.Busy, competing.service().control(io, .begin));
    try client.control(io, .rollback);
    try competing.service().control(io, .begin);
    try competing.service().control(io, .rollback);
    const observed = metrics.snapshot(io);
    try testing.expectEqual(1, observed.login_failures);
    try testing.expectEqual(1, observed.writer_lock_timeouts);
    try testing.expectEqual(2, observed.writer_lock_wait.count);
    try testing.expectEqual(0, observed.write_retries);

    var writer: database.DurableWriter = .{
        .client = client,
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = observe },
        .retry = .{ .max_attempts = 1 },
    };
    var partitions: PartitionLocks = .{ .peer = competing.service() };
    var parent: database.metrics.Tally = .{};
    var child: database.metrics.Tally = .{ .parent = &parent };
    try writer.writeWithOptions(.{ .context = &partitions, .run = PartitionLocks.check }, .{ .partition = "run-a", .tally = &child });
    const tallied = child.snapshot(io);
    try testing.expectEqual(1, tallied.transactions);
    try testing.expectEqual(1, tallied.schema_wide);
    try testing.expect(tallied.lock_wait_ns > tallied.max_lock_wait_ns);
    try testing.expectEqualDeep(tallied, parent.snapshot(io));
    var callbacks: Callbacks = .{};
    try writer.write(.{ .context = &callbacks, .run = withSavepoint });
    try testing.expectEqual(@as(usize, 1), callbacks.committed);
    try testing.expectEqual(@as(usize, 1), callbacks.aborted);
    try testing.expectEqual(@as(i64, 2), try countRows(client, allocator, io));
    try testing.expectError(error.InvalidTransaction, writer.write(.{ .context = &callbacks, .run = abortedCommit }));
    try testing.expectEqual(@as(usize, 1), callbacks.committed);
    try testing.expectEqual(@as(i64, 2), try countRows(client, allocator, io));

    var read_options = options;
    read_options.read_only = true;
    var reader = try postgres.Connection.open(&library, allocator, io, .system, read_options);
    defer reader.close();
    const read = reader.service();
    try testing.expect(read.read_only);
    try read.control(io, .begin);
    try testing.expectEqual(@as(i64, 2), try countRows(read, allocator, io));
    _ = try client.execute(allocator, io, "INSERT INTO entries (id) VALUES (11)", &.{}, null);
    try testing.expectEqual(@as(i64, 2), try countRows(read, allocator, io));
    try read.control(io, .commit);
    try testing.expectEqual(@as(i64, 3), try countRows(read, allocator, io));
    try testing.expectError(error.UnsupportedBackend, read.execute(allocator, io, "INSERT INTO entries (id) VALUES (12)", &.{}, null));
    try testing.expectEqual(@as(i64, 3), try countRows(read, allocator, io));

    const missing = options.schema;
    options.schema = "schema does not exist";
    try testing.expectError(error.Schema, postgres.Connection.open(&library, allocator, io, .system, options));
    options.schema = missing;
    try cancellationAfterCompletion(allocator, io, &library, options, setup.service());
    try cancellation(allocator, io, &library, options, setup.service());
    try uncertainCommit(allocator, io, &library, options, client);
}

pub fn runPool(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var metrics: database.metrics.Registry = .{};
    const config: postgres.pool.Configuration = .{ .library = &library, .options = .{
        .socket_dir = socket_dir,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
        .metrics_sink = metrics.sink(),
    } };
    const Connector = struct {
        config: *const postgres.pool.Configuration,
        fail: bool = true,

        fn open(context: *const anyopaque, memory: Allocator, runtime: Io, opening: postgres.pool.Opening) Error!postgres.Connection {
            const fixture: *const @This() = @ptrCast(@alignCast(context));
            if (fixture.fail) return error.DatabaseIo;
            const connector = fixture.config.connector();
            return connector.open(connector.context, memory, runtime, opening);
        }
    };
    var connector: Connector = .{ .config = &config };
    var pool = try postgres.pool.Pool.init(allocator, io, .{ .context = &connector, .open = Connector.open }, .{
        .capacity = 2,
        .metrics_sink = metrics.sink(),
    });
    defer pool.deinit();
    try testing.expectError(error.DatabaseIo, pool.acquire());
    connector.fail = false;
    var first = try pool.acquire();
    defer first.release();
    var second = try pool.acquire();
    defer second.release();
    const old_client = try first.client();
    const first_pid = try backendPid(old_client, allocator, io);
    const second_pid = try backendPid(try second.client(), allocator, io);
    try testing.expect(first_pid != second_pid);
    first.release();

    var reused = try pool.acquire();
    defer reused.release();
    try testing.expectEqual(first_pid, try backendPid(try reused.client(), allocator, io));
    try testing.expectError(error.InvalidTransaction, first.client());
    try testing.expectError(error.InvalidTransaction, backendPid(old_client, allocator, io));
    try testing.expectError(error.InvalidTransaction, old_client.control(io, .begin));
    first.release();
    try (try reused.client()).control(io, .begin);
    reused.release();
    var replacement = try pool.acquire();
    defer replacement.release();
    const replacement_pid = try backendPid(try replacement.client(), allocator, io);
    try testing.expect(replacement_pid != first_pid and replacement_pid != second_pid);
    try testing.expectEqual(4, metrics.snapshot(io).connection_wait.count);
}

pub fn runPoolWaiting(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var metrics: database.metrics.Registry = .{};
    const config: postgres.pool.Configuration = .{ .library = &library, .options = .{
        .socket_dir = socket_dir,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
    } };
    const Waiting = struct {
        io: Io,
        noticed: Io.Event = .unset,
        elapsed: Io.Duration = .zero,

        fn warn(context: ?*anyopaque, elapsed: Io.Duration) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.elapsed = elapsed;
            fixture.noticed.set(fixture.io);
        }
    };
    var waiting: Waiting = .{ .io = io };
    var pool = try postgres.pool.Pool.init(allocator, io, config.connector(), .{
        .capacity = 1,
        .warning_after_ms = 10,
        .metrics_sink = metrics.sink(),
        .observer = .{ .context = &waiting, .waiting = Waiting.warn },
    });
    defer pool.deinit();
    const bound: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } };
    var held = try pool.acquire();
    defer held.release();
    const original_pid = try backendPid(try held.client(), allocator, io);
    waiting.noticed.reset();
    {
        var pending = try io.concurrent(pooledPid, .{ &pool, allocator, io });
        defer finishPoolWait(&pending, io);
        try waiting.noticed.waitTimeout(io, bound);
        try testing.expect(waiting.elapsed.nanoseconds >= Io.Duration.fromMilliseconds(10).nanoseconds);
        try testing.expectError(error.Canceled, pending.cancel(io));
    }
    waiting.noticed.reset();
    {
        var pending = try io.concurrent(pooledPid, .{ &pool, allocator, io });
        defer finishPoolWait(&pending, io);
        try waiting.noticed.waitTimeout(io, bound);
        held.release();
        try testing.expectEqual(original_pid, try pending.await(io));
    }
    const observed = metrics.snapshot(io).connection_wait;
    try testing.expectEqual(2, observed.count);
    try testing.expect(observed.max_ns >= Io.Duration.fromMilliseconds(10).nanoseconds);

    held = try pool.acquire();
    waiting.noticed.reset();
    var pending = try io.concurrent(pooledPid, .{ &pool, allocator, io });
    defer finishPoolWait(&pending, io);
    try waiting.noticed.waitTimeout(io, bound);
    var closed = try io.concurrent(postgres.pool.Pool.close, .{&pool});
    defer {
        held.release();
        closed.await(io);
    }
    try testing.expectError(error.PoolClosed, pending.await(io));
    try testing.expectEqual(original_pid, try backendPid(try held.client(), allocator, io));
    held.release();
    closed.await(io);
    try testing.expectError(error.PoolClosed, pool.acquire());
}

pub fn runPooledWriter(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var metrics: database.metrics.Registry = .{};
    const options: postgres.Options = .{
        .socket_dir = socket_dir,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
        .writer_lock_timeout_ms = 40,
        .metrics_sink = metrics.sink(),
    };
    var holder = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer holder.close();
    const config: postgres.pool.Configuration = .{ .library = &library, .options = options };
    var pool = try postgres.pool.Pool.init(allocator, io, config.connector(), .{ .capacity = 1, .metrics_sink = metrics.sink() });
    defer pool.deinit();
    const client = pool.service();
    const initial = try backendPid(client, allocator, io);
    try holder.service().control(io, .begin);
    const Fixture = struct {
        io: Io,
        pool: *postgres.pool.Pool,
        allocator: Allocator,
        retrying: Io.Event = .unset,
        allow_retry: Io.Event = .unset,
        inspected: Io.Event = .unset,
        finished: Io.Event = .unset,
        transaction_pid: ?i64 = null,
        published_pid: ?i64 = null,

        fn schedule(state: *@This()) Error!void {
            defer state.finished.set(state.io);
            var writer: database.DurableWriter = .{
                .client = state.pool.service(),
                .allocator = state.allocator,
                .io = state.io,
                .observer = .{ .context = state, .event = observed },
                .retry = .{ .max_attempts = 2, .delay_ms = 1 },
            };
            try writer.write(.{ .context = state, .run = transact });
        }

        fn transact(context: ?*anyopaque, tx: *database.Transaction) Error!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            try tx.savepoint(.{ .context = state, .run = capture });
            try tx.afterCommit(.{ .context = state, .run = publish, .cancellable = true });
        }

        fn capture(context: ?*anyopaque, tx: *database.Transaction) Error!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            _ = try tx.execute("SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &state.transaction_pid, .row = oneNumber });
        }

        fn publish(context: ?*anyopaque, io_runtime: Io) Error!void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            state.published_pid = try backendPid(state.pool.service(), state.allocator, io_runtime);
        }

        fn inspect(state: *@This()) Error!i64 {
            defer state.inspected.set(state.io);
            return backendPid(state.pool.service(), state.allocator, state.io);
        }

        fn observed(context: ?*anyopaque, kind: database.WriteObserver.Event, err: Error) void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return));
            if (kind == .retry and err == error.Busy) {
                state.retrying.set(state.io);
                state.allow_retry.waitUncancelable(state.io);
            }
        }
    };
    var fixture: Fixture = .{ .io = io, .pool = &pool, .allocator = allocator };
    var job = try io.concurrent(Fixture.schedule, .{&fixture});
    defer {
        fixture.allow_retry.set(io);
        job.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => std.log.err("synthetic pooled write: {s}", .{@errorName(err)}),
        };
    }
    const bound: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } };
    try fixture.retrying.waitTimeout(io, bound);
    // Even at capacity one, another query can use the session during backoff.
    var inspection = try io.concurrent(Fixture.inspect, .{&fixture});
    defer _ = inspection.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic pooled inspection: {s}", .{@errorName(err)}),
    };
    try fixture.inspected.waitTimeout(io, bound);
    try testing.expectEqual(initial, try inspection.await(io));
    try holder.service().control(io, .rollback);
    fixture.allow_retry.set(io);
    try fixture.finished.waitTimeout(io, bound);
    try job.await(io);
    try testing.expectEqual(@as(?i64, initial), fixture.transaction_pid);
    try testing.expectEqual(@as(?i64, initial), fixture.published_pid);
    const observed = metrics.snapshot(io);
    try testing.expectEqual(1, observed.write_retries);
    try testing.expectEqual(1, observed.writer_lock_timeouts);
    try testing.expectEqual(5, observed.connection_wait.count);
}

pub fn runPoolRetirement(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    const options: postgres.Options = .{
        .socket_dir = socket_dir,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
    };
    var inspector = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer inspector.close();
    const config: postgres.pool.Configuration = .{ .library = &library, .options = options };
    var idle = try postgres.pool.Pool.init(allocator, io, config.connector(), .{ .capacity = 1, .idle_timeout_ms = 20 });
    defer idle.deinit();
    var held = try idle.acquire();
    defer held.release();
    const pid = try backendPid(try held.client(), allocator, io);
    try io.sleep(.fromMilliseconds(35), .awake);
    try testing.expectEqual(pid, try backendPid(try held.client(), allocator, io));
    held.release();

    const limit = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(3) });
    while (true) {
        var count: ?i64 = null;
        _ = try inspector.service().execute(allocator, io, "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE pid = $1", &.{.{ .integer = pid }}, .{ .context = &count, .row = oneNumber });
        if (count == 0) break;
        if (limit.durationFromNow(io).raw.nanoseconds <= 0) return error.FixtureIdleSessionWasNotRetired;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expect(pid != try backendPid(idle.service(), allocator, io));

    var single_use = try postgres.pool.Pool.init(allocator, io, config.connector(), .{ .capacity = 1, .idle_timeout_ms = null, .session_lifetime_ms = 0 });
    defer single_use.deinit();
    const first = try backendPid(single_use.service(), allocator, io);
    const second = try backendPid(single_use.service(), allocator, io);
    try testing.expect(first != second);
}

pub fn runPoolIdleFailure(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    const options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    var inspector = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer inspector.close();
    const config: postgres.pool.Configuration = .{ .library = &library, .options = options };
    var pool = try postgres.pool.Pool.init(allocator, io, config.connector(), .{ .capacity = 1, .idle_timeout_ms = null });
    defer pool.deinit();
    const client = pool.service();
    const before = try backendPid(client, allocator, io);
    var terminated: ?i64 = null;
    _ = try inspector.service().execute(allocator, io, "SELECT CASE WHEN pg_catalog.pg_terminate_backend($1::integer, 2000) THEN 1 ELSE 0 END", &.{.{ .integer = before }}, .{
        .context = &terminated,
        .row = oneNumber,
    });
    try testing.expectEqual(@as(?i64, 1), terminated);
    try testing.expect(before != try backendPid(client, allocator, io));
}

pub fn runPoolAcquisitionDeadline(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    const Setup = struct {
        stall: bool = true,
        remaining: ?Io.Duration = null,
        warnings: usize = 0,

        fn ready(context: ?*anyopaque, runtime: Io, descriptor: c_int, interest: postgres.Interest, deadline: Io.Clock.Timestamp) postgres.WaitError!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            if (state.stall) {
                state.remaining = deadline.durationFromNow(runtime).raw;
                try deadline.wait(runtime);
                return error.DeadlineExceeded;
            }
            return postgres.Wait.system.ready(postgres.Wait.system.context, runtime, descriptor, interest, deadline);
        }

        fn warned(context: ?*anyopaque, _: Io.Duration) void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.warnings += 1;
        }
    };
    var setup: Setup = .{};
    var metrics: database.metrics.Registry = .{};
    const config: postgres.pool.Configuration = .{
        .library = &library,
        .options = .{
            .socket_dir = socket_dir,
            .port = port,
            .database_name = "postgres",
            .user = "fixture_admin",
            .schema = "public",
            .connect_timeout_ms = 5_000,
            .metrics_sink = metrics.sink(),
        },
        .wait = .{ .context = &setup, .ready = Setup.ready },
    };
    var pool = try postgres.pool.Pool.init(allocator, io, config.connector(), .{
        .capacity = 1,
        .idle_timeout_ms = null,
        .warning_after_ms = 30,
        .acquisition_timeout_ms = 250,
        .metrics_sink = metrics.sink(),
        .observer = .{ .context = &setup, .waiting = Setup.warned },
    });
    defer pool.deinit();
    try testing.expectError(error.AcquisitionTimedOut, pool.acquire());
    try testing.expectEqual(1, setup.warnings);
    const remaining = setup.remaining orelse return error.FixtureHandshakeDidNotStart;
    try testing.expect(remaining.nanoseconds <= Io.Duration.fromMilliseconds(250).nanoseconds);
    setup.stall = false;

    var held = try pool.acquire();
    defer held.release();
    const pid = try backendPid(try held.client(), allocator, io);
    const warned_before_wait = setup.warnings;
    try testing.expectError(error.AcquisitionTimedOut, pool.acquire());
    try testing.expectEqual(warned_before_wait + 1, setup.warnings);
    try testing.expectEqual(pid, try backendPid(try held.client(), allocator, io));
    held.release();
    try testing.expectEqual(pid, try backendPid(pool.service(), allocator, io));
    const observed = metrics.snapshot(io);
    try testing.expectEqual(2, observed.connection_wait.count);
    try testing.expectEqual(0, observed.login_failures);
}

fn finishPoolWait(pending: *Io.Future(postgres.pool.Error!i64), io: Io) void {
    _ = pending.cancel(io) catch |err| switch (err) {
        error.Canceled, error.PoolClosed => {},
        else => std.log.err("synthetic PostgreSQL pool wait: {s}", .{@errorName(err)}),
    };
}

fn pooledPid(pool: *postgres.pool.Pool, allocator: Allocator, io: Io) postgres.pool.Error!i64 {
    var lease = try pool.acquire();
    defer lease.release();
    return backendPid(try lease.client(), allocator, io);
}

fn backendPid(client: database.SqlClient, allocator: Allocator, io: Io) Error!i64 {
    var result: ?i64 = null;
    _ = try client.execute(allocator, io, "SELECT pg_catalog.pg_backend_pid()", &.{}, .{ .context = &result, .row = oneNumber });
    return result orelse error.Schema;
}

const PartitionLocks = struct {
    peer: database.SqlClient,

    fn check(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const fixture: *const PartitionLocks = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        const io = tx.writer.io;
        try fixture.independent(io, "run-b");
        try expectFailure(error.Busy, fixture.peer.control(io, .{ .begin_partition = "run-a" }));
        try expectFailure(error.Busy, fixture.peer.control(io, .begin));

        try expectFailure(error.Canceled, tx.savepoint(.{ .context = context, .run = rollBackParent }));
        try fixture.independent(io, "run-b");
        try fixture.independent(io, "run-c");
        try fixture.peer.control(io, .{ .begin_partition = "run-c" });
        try expectFailure(error.Busy, tx.savepointWithOptions(.{ .context = context, .run = widened }, .{ .partition = "run-c" }));
        try fixture.peer.control(io, .rollback);
        try tx.savepointWithOptions(.{ .context = context, .run = joined }, .{ .partition = "run-b" });
        try expectFailure(error.Busy, fixture.peer.control(io, .{ .begin_partition = "run-b" }));
        try expectFailure(error.Canceled, tx.savepoint(.{ .context = context, .run = rollBackWidening }));
        try fixture.independent(io, "run-c");
        try tx.savepointWithOptions(.{ .context = context, .run = widened }, .{});
        try expectFailure(error.Busy, fixture.peer.control(io, .{ .begin_partition = "run-c" }));
    }

    fn rollBackParent(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const fixture: *const PartitionLocks = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        try expectFailure(error.Canceled, tx.savepointWithOptions(.{ .context = context, .run = reject }, .{ .partition = "run-b" }));
        try expectFailure(error.Busy, fixture.peer.control(tx.writer.io, .{ .begin_partition = "run-b" }));
        try tx.savepoint(.{ .context = context, .run = joinAnother });
        try expectFailure(error.Busy, fixture.peer.control(tx.writer.io, .{ .begin_partition = "run-c" }));
        return error.Canceled;
    }

    fn joinAnother(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        try tx.savepointWithOptions(.{ .context = context, .run = widened }, .{ .partition = "run-c" });
    }

    fn rollBackWidening(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        try tx.savepointWithOptions(.{ .context = context, .run = widened }, .{});
        return error.Canceled;
    }

    fn reject(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        try joined(context, tx);
        return error.Canceled;
    }

    fn joined(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const fixture: *const PartitionLocks = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        try expectFailure(error.Busy, fixture.peer.control(tx.writer.io, .{ .begin_partition = "run-b" }));
    }

    fn widened(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const fixture: *const PartitionLocks = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        try expectFailure(error.Busy, fixture.peer.control(tx.writer.io, .{ .begin_partition = "run-c" }));
    }

    fn independent(fixture: *const PartitionLocks, io: Io, id: []const u8) database.DatabaseError!void {
        try fixture.peer.control(io, .{ .begin_partition = id });
        try fixture.peer.control(io, .commit);
    }

    fn expectFailure(expected: Error, result: Error!void) Error!void {
        if (result) |_| return error.InvalidTransaction else |err| if (err != expected) return err;
    }
};

const Readiness = struct {
    armed: bool = false,
    fail: bool = false,
    noticed: Io.Event = .unset,

    fn ready(context: ?*anyopaque, runtime: Io, descriptor: c_int, interest: postgres.Interest, deadline: Io.Clock.Timestamp) postgres.WaitError!void {
        const state: *@This() = @ptrCast(@alignCast(context.?));
        if (state.armed and interest == .read) {
            state.noticed.set(runtime);
            if (state.fail) return error.SocketUnavailable;
        }
        return postgres.Wait.system.ready(postgres.Wait.system.context, runtime, descriptor, interest, deadline);
    }
};

const sleep_query = "SELECT pg_sleep(10) /* fixture cancellation */";

fn cancellation(allocator: Allocator, io: Io, library: *const postgres.Library, options: postgres.Options, inspector: database.SqlClient) !void {
    var ready: Readiness = .{};
    const waiter: postgres.Wait = .{ .context = &ready, .ready = Readiness.ready };
    var wired = try postgres.Connection.open(library, allocator, io, waiter, options);
    defer wired.close();
    const client = wired.service();
    try client.control(io, .begin);
    ready.armed = true;
    var pending = try io.concurrent(slowRead, .{ client, allocator, io });
    defer _ = pending.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic PostgreSQL cancellation: {s}", .{@errorName(err)}),
    };
    try ready.noticed.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } });
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        var active: i64 = 0;
        _ = try inspector.execute(allocator, io, "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE state = 'active' AND query = $1", &.{.{ .text = sleep_query }}, .{ .context = &active, .row = counted });
        if (active == 1) break;
        if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.FixtureQueryDidNotStart;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectError(error.Canceled, pending.cancel(io));
    ready.armed = false;
    if (library.cancel != null) {
        try client.control(io, .rollback);
        try testing.expectEqual(@as(i64, 3), try countRows(client, allocator, io));
    } else try testing.expectError(error.DatabaseIo, client.control(io, .rollback));

    var quarantined = try postgres.Connection.open(library, allocator, io, waiter, options);
    defer quarantined.close();
    const broken = quarantined.service();
    try broken.control(io, .begin);
    ready.fail = true;
    ready.armed = true;
    try testing.expectError(error.DatabaseIo, broken.execute(allocator, io, "SELECT pg_sleep(0.05)", &.{}, null));
    ready.armed = false;
    try testing.expectError(error.DatabaseIo, broken.control(io, .rollback));
    try testing.expectError(error.DatabaseIo, broken.execute(allocator, io, "SELECT 1", &.{}, null));
}

fn slowRead(client: database.SqlClient, allocator: Allocator, io: Io) Error!void {
    _ = try client.execute(allocator, io, sleep_query, &.{}, null);
}

fn cancellationAfterCompletion(allocator: Allocator, io: Io, library: *const postgres.Library, options: postgres.Options, inspector: database.SqlClient) !void {
    const Fixture = struct {
        armed: bool = false,
        noticed: Io.Event = .unset,
        stop: Io.Event = .unset,

        const query = "SELECT pg_catalog.pg_advisory_xact_lock(209901) /* fixture completed before cancellation */";

        fn ready(context: ?*anyopaque, runtime: Io, descriptor: c_int, interest: postgres.Interest, deadline: Io.Clock.Timestamp) postgres.WaitError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (self.armed and interest == .read) {
                self.armed = false;
                self.noticed.set(runtime);
                try self.stop.wait(runtime);
            }
            try postgres.Wait.system.ready(postgres.Wait.system.context, runtime, descriptor, interest, deadline);
        }

        fn read(client: database.SqlClient, args: Allocator, runtime: Io) Error!void {
            _ = try client.execute(args, runtime, query, &.{}, null);
        }
    };

    var fixture: Fixture = .{};
    var wired = try postgres.Connection.open(library, allocator, io, .{ .context = &fixture, .ready = Fixture.ready }, options);
    defer wired.close();
    const client = wired.service();
    try client.control(io, .begin);
    _ = try client.execute(allocator, io, "SET LOCAL lock_timeout = '0'", &.{}, null);
    try inspector.control(io, .begin);
    errdefer inspector.control(io, .rollback) catch |err| std.log.err("fixture lock rollback: {s}", .{@errorName(err)});
    _ = try inspector.execute(allocator, io, "SELECT pg_catalog.pg_advisory_xact_lock(209901)", &.{}, null);
    fixture.armed = true;
    var pending = try io.concurrent(Fixture.read, .{ client, allocator, io });
    defer _ = pending.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("fixture completed-query cancellation: {s}", .{@errorName(err)}),
    };
    try fixture.noticed.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } });
    try inspector.control(io, .commit);
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        var completed: i64 = 0;
        _ = try inspector.execute(allocator, io, "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE state = 'idle in transaction' AND query = $1", &.{.{ .text = Fixture.query }}, .{ .context = &completed, .row = counted });
        if (completed == 1) break;
        if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.FixtureQueryDidNotComplete;
        try io.sleep(.fromMilliseconds(5), .awake);
    }

    try testing.expectError(error.Canceled, pending.cancel(io));
    try client.control(io, .rollback);
    try testing.expectEqual(@as(i64, 3), try countRows(client, allocator, io));
}

fn uncertainCommit(allocator: Allocator, io: Io, library: *const postgres.Library, options: postgres.Options, setup: database.SqlClient) !void {
    _ = try setup.execute(allocator, io,
        \\CREATE FUNCTION fixture_delay() RETURNS trigger LANGUAGE plpgsql AS $$
        \\BEGIN PERFORM pg_sleep(0.15); RETURN NULL; END $$
    , &.{}, null);
    _ = try setup.execute(allocator, io,
        \\CREATE CONSTRAINT TRIGGER fixture_slow_commit AFTER INSERT ON entries
        \\DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fixture_delay()
    , &.{}, null);
    const Fixture = struct {
        readiness: Readiness = .{},
        publications: usize = 0,
        attempts: usize = 0,

        fn body(context: ?*anyopaque, writer: *database.Transaction) Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.attempts += 1;
            _ = try writer.execute("INSERT INTO entries (id) VALUES (88)", &.{}, null);
            try writer.afterCommit(.{ .context = self, .run = publish });
            self.readiness.armed = true;
            self.readiness.fail = true;
        }

        fn publish(context: ?*anyopaque, _: Io) Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.publications += 1;
        }
    };
    var fixture: Fixture = .{};
    var connection = try postgres.Connection.open(library, allocator, io, .{
        .context = &fixture.readiness,
        .ready = Readiness.ready,
    }, options);
    defer connection.close();
    var writer: database.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = observe },
    };
    try testing.expectError(error.RollbackFailed, writer.write(.{ .context = &fixture, .run = Fixture.body }));
    try testing.expectEqual(@as(usize, 1), fixture.attempts);
    try testing.expectEqual(@as(usize, 0), fixture.publications);
    try testing.expectError(error.DatabaseIo, connection.service().execute(allocator, io, "SELECT 1", &.{}, null));
}

fn countRows(client: database.SqlClient, allocator: Allocator, io: Io) Error!i64 {
    var count: i64 = -1;
    _ = try client.execute(allocator, io, "SELECT count(*) FROM entries", &.{}, .{ .context = &count, .row = counted });
    if (count < 0) return error.UnknownDatabaseFailure;
    return count;
}

fn counted(context: ?*anyopaque, fields: []const database.Field) Error!void {
    if (fields.len != 1 or fields[0].value != .integer) return error.UnknownDatabaseFailure;
    const value: *i64 = @ptrCast(@alignCast(context.?));
    value.* = fields[0].value.integer;
}

fn decodedRow(context: ?*anyopaque, fields: []const database.Field) Error!void {
    if (fields.len != 5 or !std.mem.eql(u8, fields[0].name, "id") or
        fields[0].value != .integer or fields[0].value.integer != 7 or
        fields[1].value != .real or fields[1].value.real != 1.75 or
        fields[2].value != .text or !std.mem.eql(u8, fields[2].value.text, "fixture 'quoted'; π") or
        fields[3].value != .blob or !std.mem.eql(u8, fields[3].value.blob, &.{ 0xff, 0, 0x10 }) or
        fields[4].value != .null) return error.UnknownDatabaseFailure;
    const count: *usize = @ptrCast(@alignCast(context.?));
    count.* += 1;
}

fn discard(_: ?*anyopaque, _: []const database.Field) Error!void {}
fn observe(_: ?*anyopaque, _: database.WriteObserver.Event, _: Error) void {}

const Callbacks = struct {
    committed: usize = 0,
    aborted: usize = 0,
};

fn published(context: ?*anyopaque, _: Io) Error!void {
    const callbacks: *Callbacks = @ptrCast(@alignCast(context.?));
    callbacks.committed += 1;
}

fn rolledBack(context: ?*anyopaque, _: Io) Error!void {
    const callbacks: *Callbacks = @ptrCast(@alignCast(context.?));
    callbacks.aborted += 1;
}

fn withSavepoint(context: ?*anyopaque, txn: *database.Transaction) Error!void {
    try txn.afterCommit(.{ .context = context, .run = published });
    _ = try txn.execute("INSERT INTO entries (id) VALUES (8)", &.{}, null);
    txn.savepoint(.{ .context = context, .run = failSavepoint }) catch |err| switch (err) {
        error.Constraint => return,
        else => return err,
    };
    return error.UnknownDatabaseFailure;
}

fn failSavepoint(context: ?*anyopaque, txn: *database.Transaction) Error!void {
    try txn.afterCommit(.{ .context = context, .run = published });
    try txn.afterRollback(.{ .context = context, .run = rolledBack });
    _ = try txn.execute("INSERT INTO entries (id) VALUES (7)", &.{}, null);
}

fn abortedCommit(context: ?*anyopaque, txn: *database.Transaction) Error!void {
    try txn.afterCommit(.{ .context = context, .run = published });
    _ = try txn.execute("INSERT INTO entries (id) VALUES (9)", &.{}, null);
    _ = txn.execute("INSERT INTO entries (id) VALUES (7)", &.{}, null) catch |err| switch (err) {
        error.Constraint => return,
        else => return err,
    };
    return error.UnknownDatabaseFailure;
}
pub fn runTcp(allocator: std.mem.Allocator, io: Io, path: []const u8, cert_directory: []const u8, port: u16) !void {
    var library = try postgres.Library.open(path);
    defer library.close();
    const trusted = try std.fs.path.join(allocator, &.{ cert_directory, "trusted.crt" });
    defer allocator.free(trusted);
    const untrusted = try std.fs.path.join(allocator, &.{ cert_directory, "untrusted.crt" });
    defer allocator.free(untrusted);

    var metrics: database.metrics.Registry = .{};
    const tls: postgres.Tcp = .{
        .hostname = "postgres-fixture.smithers.test",
        .address = "127.0.0.1",
        .root_cert = trusted,
        .password = "synthetic-smithers-postgres-fixture",
        .channel_binding = .require,
    };
    var options: postgres.Options = .{
        .tcp = tls,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
        .metrics_sink = metrics.sink(),
    };
    var client = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer client.close();
    var encrypted: ?i64 = null;
    _ = try client.service().execute(allocator, io, "SELECT CASE WHEN ssl THEN 1 ELSE 0 END FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid()", &.{}, .{ .context = &encrypted, .row = oneNumber });
    try testing.expectEqual(@as(?i64, 1), encrypted);

    options.tcp.?.hostname = "different-host.smithers.test";
    try rejectedTcp(allocator, io, &library, options);
    options.tcp = tls;
    options.tcp.?.root_cert = untrusted;
    try rejectedTcp(allocator, io, &library, options);
    options.tcp = tls;
    options.tcp.?.password = "incorrect-fixture-password";
    try rejectedTcp(allocator, io, &library, options);
    try testing.expectEqual(3, metrics.snapshot(io).login_failures);

    options.tcp = tls;
    options.tcp.?.address = "postgres-fixture.smithers.test";
    try testing.expectError(error.InvalidStatement, postgres.Connection.open(&library, allocator, io, .system, options));
}

fn rejectedTcp(allocator: std.mem.Allocator, io: Io, library: *const postgres.Library, options: postgres.Options) !void {
    var connection = postgres.Connection.open(library, allocator, io, .system, options) catch |err| {
        try testing.expectEqual(error.DatabaseIo, err);
        return;
    };
    defer connection.close();
    return error.UnexpectedTlsConnection;
}

fn oneNumber(context: ?*anyopaque, fields: []const database.Field) Error!void {
    const result: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
    if (result.* != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
    result.* = fields[0].value.integer;
}
