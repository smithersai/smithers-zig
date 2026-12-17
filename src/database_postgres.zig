//! A native PostgreSQL SqlClient over one explicitly owned libpq connection.
const std = @import("std");
const builtin = @import("builtin");
const database = @import("database.zig");
const native = @import("database_postgres/api.zig");
const codec = @import("database_postgres/codec.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = database.DatabaseError;
pub const WaitError = Io.Cancelable || error{ DeadlineExceeded, SocketUnavailable };
const WireError = Error || WaitError || error{ BrokenConnection, ServerCanceled, UnsupportedResult };
pub const Library = native.Library;
pub const pool = @import("database_postgres/pool.zig");
pub const testing = @import("database_postgres/conformance.zig");

pub const Interest = enum { read, write };
pub const Wait = struct {
    context: ?*anyopaque,
    ready: *const fn (?*anyopaque, Io, c_int, Interest, Io.Clock.Timestamp) WaitError!void,

    pub const system: Wait = .{ .context = null, .ready = nativeWait };

    fn nativeWait(_: ?*anyopaque, io: Io, descriptor: c_int, interest: Interest, deadline: Io.Clock.Timestamp) WaitError!void {
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SocketUnavailable;
        if (descriptor < 0) return error.SocketUnavailable;
        var descriptors = [_]std.posix.pollfd{.{
            .fd = descriptor,
            .events = if (interest == .read) std.posix.POLL.IN else std.posix.POLL.OUT,
            .revents = 0,
        }};
        while (true) {
            try check(io, deadline);
            const count = std.posix.poll(&descriptors, 0) catch return error.SocketUnavailable;
            if (count != 0) {
                if ((descriptors[0].revents & std.posix.POLL.NVAL) != 0) return error.SocketUnavailable;
                return;
            }
            try io.sleep(.fromMilliseconds(1), .awake);
        }
    }
};

pub const Options = struct {
    socket_dir: []const u8 = "",
    tcp: ?Tcp = null,
    port: u16 = 5432,
    database_name: []const u8,
    user: []const u8,
    schema: []const u8 = "smithers_flows",
    read_only: bool = false,
    connect_timeout_ms: u32 = 5_000,
    statement_timeout_ms: u32 = 30_000,
    cancellation_timeout_ms: u32 = 1_000,
    writer_lock_timeout_ms: u32 = 2_000,
    metrics_sink: ?database.metrics.Sink = null,
};

pub const Tcp = struct {
    /// The trusted hostname used for certificate verification and SNI.
    hostname: []const u8,
    /// A numeric address selected by the caller's connection policy.
    address: []const u8,
    /// Absolute path to the operator's trust roots for this connection.
    root_cert: []const u8,
    password: [:0]const u8,
    channel_binding: enum { prefer, require } = .prefer,
};

const scope_sql = "SELECT pg_catalog.set_config('search_path', pg_catalog.quote_ident($1), true)";
const lock_sql = scope_sql ++ ", pg_catalog.set_config('lock_timeout', $2, true), " ++
    "pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 2099))";
const partition_sql = scope_sql ++ ", pg_catalog.set_config('lock_timeout', $3, true), " ++
    "pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended($1, 2099)), " ++
    "pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext($1), pg_catalog.hashtext($2))";
const widen_sql = "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 2099))";
const join_sql = "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext($1), pg_catalog.hashtext($2))";
const read_begin = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
const write_begin = "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE";
const cancel_grace_ms = 10;

/// One exclusive physical connection; a DurableWriter owns its transaction
/// lease. Keep the connection stable while its service is borrowed.
pub const Connection = struct {
    library: *const Library,
    allocator: Allocator,
    handle: ?*native.Handle,
    schema: []u8,
    read_only: bool,
    wait: Wait,
    statement_timeout_ms: u32,
    cancellation_timeout_ms: u32,
    writer_lock_timeout_ms: u32,
    metrics_sink: ?database.metrics.Sink,
    gate: Io.Mutex = .init,

    const vtable: database.SqlClient.VTable = .{ .control = control, .execute = execute };

    pub fn open(library: *const Library, allocator: Allocator, io: Io, wait: Wait, options: Options) Error!Connection {
        return openWithin(library, allocator, io, wait, options, null);
    }

    /// Applies an optional absolute awake-clock deadline to connection and
    /// initial schema verification. Standalone queries keep their own budget.
    pub fn openWithin(library: *const Library, allocator: Allocator, io: Io, wait: Wait, options: Options, limit: ?Io.Timestamp) Error!Connection {
        try io.checkCancel();
        if (limit) |at| check(io, .{ .clock = .awake, .raw = at }) catch |err| return mapWire(err);
        if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;
        if (comptime !builtin.link_libc) return error.UnsupportedBackend;
        // libpq interprets an explicit empty service as a service name. Refuse
        // an ambient service before libpq can load its connection parameters.
        if (std.c.getenv("PGSERVICE") != null) return error.UnsupportedBackend;
        if (!identifier(options.database_name) or !identifier(options.user) or !identifier(options.schema) or
            options.port == 0 or options.connect_timeout_ms == 0 or options.statement_timeout_ms == 0 or
            options.cancellation_timeout_ms == 0) return error.InvalidStatement;
        const schema = try allocator.dupe(u8, options.schema);
        errdefer allocator.free(schema);
        var connection: Connection = .{
            .library = library,
            .allocator = allocator,
            .handle = try startConnection(library, allocator, options),
            .schema = schema,
            .read_only = options.read_only,
            .wait = wait,
            .statement_timeout_ms = options.statement_timeout_ms,
            .cancellation_timeout_ms = options.cancellation_timeout_ms,
            .writer_lock_timeout_ms = @max(options.writer_lock_timeout_ms, 1),
            .metrics_sink = options.metrics_sink,
        };
        errdefer connection.quarantine();
        const handle = connection.handle orelse return error.DatabaseIo;
        _ = library.api.PQsetNoticeReceiver(handle, discardNotice, null);
        connection.connect(io, handle, capExpiration(io, options.connect_timeout_ms, limit)) catch |err| {
            const expired = if (limit) |at| at.nanoseconds <= Io.Clock.awake.now(io).nanoseconds else false;
            if (err != error.Canceled and !expired) database.metrics.Sink.emit(connection.metrics_sink, io, .login_failure);
            return err;
        };
        if (library.api.PQsetnonblocking(handle, 1) != 0) return error.DatabaseIo;

        var found = false;
        _ = try connection.exchangeWithin(allocator, io, "SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = $1", &.{.{ .text = schema }}, .{
            .context = &found,
            .row = foundSchema,
        }, .opening, limit);
        if (!found) return error.Schema;
        return connection;
    }

    pub fn close(connection: *Connection) void {
        connection.quarantine();
        connection.allocator.free(connection.schema);
        connection.* = undefined;
    }

    pub fn service(connection: *Connection) database.SqlClient {
        return .{ .context = connection, .vtable = &vtable, .dialect = .postgres, .read_only = connection.read_only, .metrics_sink = connection.metrics_sink };
    }

    /// Called by the exclusive borrower after settling its last statement.
    pub fn reusable(connection: *Connection) bool {
        const status = connection.state() catch return false;
        return status == .idle;
    }

    /// Checks the nonblocking socket before an idle session is handed out.
    pub fn checkIdle(connection: *Connection) bool {
        if (!connection.reusable()) return false;
        const handle = connection.handle orelse return false;
        if (!IdleInput.healthy(&connection.library.api, handle)) {
            connection.quarantine();
            return false;
        }
        return connection.reusable();
    }

    const IdleInput = struct {
        api: *const native.Api,
        terminated: bool = false,

        fn healthy(api: *const native.Api, handle: *native.Handle) bool {
            var input: IdleInput = .{ .api = api };
            _ = api.PQsetNoticeReceiver(handle, report, &input);
            defer _ = api.PQsetNoticeReceiver(handle, discardNotice, null);
            if (api.PQconsumeInput(handle) != 1) return false;
            // libpq reports an idle backend's fatal response as a notice.
            // PQisBusy parses buffered messages without waiting for data.
            return api.PQisBusy(handle) == 0 and !input.terminated;
        }

        fn report(context: ?*anyopaque, result: *const native.Result) callconv(.c) void {
            const input: *IdleInput = @ptrCast(@alignCast(context orelse return));
            const severity = if (input.api.PQresultErrorField(result, 'V') orelse input.api.PQresultErrorField(result, 'S')) |field| std.mem.span(field) else "";
            const sqlstate = if (input.api.PQresultErrorField(result, 'C')) |field| std.mem.span(field) else "";
            if (terminal(severity, sqlstate)) input.terminated = true;
        }

        fn terminal(severity: []const u8, sqlstate: []const u8) bool {
            for ([_][]const u8{ "57P01", "57P02", "57P03" }) |shutdown| if (std.mem.eql(u8, sqlstate, shutdown)) return true;
            return std.mem.eql(u8, severity, "FATAL") or std.mem.eql(u8, severity, "PANIC");
        }
    };

    fn connect(connection: *Connection, io: Io, handle: *native.Handle, deadline: Io.Clock.Timestamp) Error!void {
        var interest: Interest = .write;
        while (true) {
            connection.wait.ready(connection.wait.context, io, connection.library.api.PQsocket(handle), interest, deadline) catch |err| return mapWire(err);
            switch (connection.library.api.PQconnectPoll(handle)) {
                .reading => interest = .read,
                .writing => interest = .write,
                .ok => return,
                else => return error.DatabaseIo,
            }
        }
    }

    fn quarantine(connection: *Connection) void {
        if (connection.handle) |handle| connection.library.api.PQfinish(handle);
        connection.handle = null;
    }

    fn state(connection: *Connection) Error!native.Transaction {
        const handle = connection.handle orelse return error.DatabaseIo;
        const api = &connection.library.api;
        if (api.PQstatus(handle) != 0) {
            connection.quarantine();
            return error.DatabaseIo;
        }
        const status = api.PQtransactionStatus(handle);
        if (status != .idle and status != .open and status != .aborted) {
            connection.quarantine();
            return error.DatabaseIo;
        }
        return status;
    }

    fn control(context: *anyopaque, io: Io, command: database.Command) Error!void {
        const connection: *Connection = @ptrCast(@alignCast(context));
        try connection.gate.lock(io);
        defer connection.gate.unlock(io);
        switch (command) {
            .begin => return connection.begin(io, !connection.read_only, null),
            .begin_partition => |partition| return connection.begin(io, true, partition),
            .write_scope => |partition| return connection.joinScope(io, partition),
            .commit => return connection.commit(io),
            .rollback => return connection.rollback(io),
            else => {},
        }
        const status = try connection.state();
        if (status != .open and !(status == .aborted and command == .rollback_to)) return error.InvalidTransaction;
        var buffer: [64]u8 = undefined;
        const sql = switch (command) {
            .savepoint => |id| try named(&buffer, "SAVEPOINT s{d}", id),
            .release => |id| try named(&buffer, "RELEASE SAVEPOINT s{d}", id),
            .rollback_to => |id| try named(&buffer, "ROLLBACK TO SAVEPOINT s{d}", id),
            else => return error.InvalidTransaction,
        };
        _ = try connection.exchange(connection.allocator, io, sql, &.{}, null, .ordinary);
        if (try connection.state() != .open) return error.InvalidTransaction;
    }

    fn begin(connection: *Connection, io: Io, writer_lock: bool, partition: ?[]const u8) Error!void {
        if (try connection.state() != .idle) return error.InvalidTransaction;
        const started: ?Io.Timestamp = if (connection.metrics_sink != null and writer_lock) Io.Clock.awake.now(io) else null;
        const allocator = connection.allocator;
        _ = connection.exchange(allocator, io, if (connection.read_only) read_begin else write_begin, &.{}, null, .ordinary) catch |err| {
            return connection.abort(io, err);
        };
        var buffer: [16]u8 = undefined;
        const timeout = std.fmt.bufPrint(&buffer, "{d}", .{connection.writer_lock_timeout_ms}) catch return error.InvalidTransaction;
        const scope: database.Value = .{ .text = connection.schema };
        _ = (if (partition) |name|
            connection.exchange(allocator, io, partition_sql, &.{ scope, .{ .text = name }, .{ .text = timeout } }, null, .writer_lock)
        else if (writer_lock)
            connection.exchange(allocator, io, lock_sql, &.{ scope, .{ .text = timeout } }, null, .writer_lock)
        else
            connection.exchange(allocator, io, scope_sql, &.{scope}, null, .ordinary)) catch |err| return connection.abort(io, err);
        connection.observeWait(io, started);
    }

    fn joinScope(connection: *Connection, io: Io, partition: ?[]const u8) Error!void {
        if (try connection.state() != .open) return error.InvalidTransaction;
        const started: ?Io.Timestamp = if (connection.metrics_sink != null) Io.Clock.awake.now(io) else null;
        const schema: database.Value = .{ .text = connection.schema };
        if (partition) |name| {
            _ = try connection.exchange(connection.allocator, io, join_sql, &.{ schema, .{ .text = name } }, null, .writer_lock);
        } else {
            _ = try connection.exchange(connection.allocator, io, widen_sql, &.{schema}, null, .writer_lock);
        }
        connection.observeWait(io, started);
    }

    fn observeWait(connection: *Connection, io: Io, started: ?Io.Timestamp) void {
        const start = started orelse return;
        database.metrics.Sink.emit(connection.metrics_sink, io, .{ .writer_lock_wait = start.durationTo(Io.Clock.awake.now(io)) });
    }

    fn commit(connection: *Connection, io: Io) Error!void {
        if (try connection.state() == .idle) return error.InvalidTransaction;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const outcome = try connection.exchange(connection.allocator, io, "COMMIT", &.{}, null, .commit);
        if (outcome.command != .commit or try connection.state() != .idle) return error.InvalidTransaction;
    }

    fn rollback(connection: *Connection, io: Io) Error!void {
        if (try connection.state() == .idle) return;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const outcome = connection.exchange(connection.allocator, io, "ROLLBACK", &.{}, null, .rollback) catch |err| {
            connection.quarantine();
            return err;
        };
        if (outcome.command != .rollback or try connection.state() != .idle) {
            connection.quarantine();
            return error.RollbackFailed;
        }
    }

    fn abort(connection: *Connection, io: Io, err: Error) Error {
        if (connection.handle == null) return err;
        connection.rollback(io) catch {
            connection.quarantine();
            return error.RollbackFailed;
        };
        return err;
    }

    fn execute(context: *anyopaque, allocator: Allocator, io: Io, sql: []const u8, args: []const database.Value, sink: ?database.RowSink) Error!u64 {
        const connection: *Connection = @ptrCast(@alignCast(context));
        try connection.gate.lock(io);
        defer connection.gate.unlock(io);
        const standalone = try connection.state() == .idle;
        if (standalone) try connection.begin(io, false, null);
        const result = connection.exchange(allocator, io, sql, args, sink, .ordinary) catch |err| {
            return if (standalone) connection.abort(io, err) else err;
        };
        if (standalone) connection.commit(io) catch |err| return connection.abort(io, err);
        return result.affected;
    }

    fn exchange(connection: *Connection, allocator: Allocator, io: Io, sql: []const u8, args: []const database.Value, sink: ?database.RowSink, phase: Phase) Error!Outcome {
        return connection.exchangeWithin(allocator, io, sql, args, sink, phase, null);
    }

    fn exchangeWithin(connection: *Connection, allocator: Allocator, io: Io, sql: []const u8, args: []const database.Value, sink: ?database.RowSink, phase: Phase, limit: ?Io.Timestamp) Error!Outcome {
        const handle = connection.handle orelse return error.DatabaseIo;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const bound = try codec.Bindings.make(arena.allocator(), sql, args);
        const milliseconds = if (phase == .rollback) connection.cancellation_timeout_ms else connection.statement_timeout_ms;
        const deadline = capExpiration(io, milliseconds, limit);
        check(io, deadline) catch |err| return mapWire(err);
        const api = &connection.library.api;
        if (api.PQsendQueryParams(handle, bound.sql.ptr, @intCast(args.len), bound.types.ptr, bound.values.ptr, bound.lengths.ptr, bound.formats.ptr, 0) != 1 or
            api.PQsetSingleRowMode(handle) != 1)
        {
            connection.quarantine();
            return error.DatabaseIo;
        }
        var query: Query = .{};
        connection.finishQuery(io, allocator, handle, deadline, sink, &query) catch |err| {
            const recovered = (phase == .ordinary or phase == .writer_lock) and (err == error.Canceled or err == error.DeadlineExceeded) and
                connection.cancelAndDrain(io, allocator, handle, &query);
            if (!recovered) connection.quarantine();
            return mapWire(err);
        };
        if (query.row_failure) |err| return err;
        if (query.server_failure) |err| {
            if (phase == .writer_lock and query.server_lock_timeout) database.metrics.Sink.emit(connection.metrics_sink, io, .writer_lock_timeout);
            return mapWire(err);
        }
        return query.final orelse error.UnsupportedBackend;
    }

    fn finishQuery(connection: *Connection, io: Io, allocator: Allocator, handle: *native.Handle, deadline: Io.Clock.Timestamp, sink: ?database.RowSink, query: *Query) WireError!void {
        const api = &connection.library.api;
        while (true) {
            try check(io, deadline);
            switch (api.PQflush(handle)) {
                0 => break,
                1 => try connection.waitFor(io, handle, .write, deadline),
                else => return error.BrokenConnection,
            }
        }
        while (true) {
            try check(io, deadline);
            if (api.PQconsumeInput(handle) != 1) return error.BrokenConnection;
            if (api.PQisBusy(handle) != 0) {
                try connection.waitFor(io, handle, .read, deadline);
                continue;
            }
            const result = api.PQgetResult(handle) orelse break;
            defer api.PQclear(result);
            if (query.final != null) return error.UnsupportedResult;
            switch (api.PQresultStatus(result)) {
                .single => if (query.row_failure == null) {
                    if (sink) |callback| codec.oneRow(api, result, allocator, callback) catch |err| {
                        query.row_failure = err;
                    };
                },
                .command, .tuples => {
                    if (api.PQntuples(result) != 0) return error.UnsupportedResult;
                    query.final = try commandOutcome(api, result);
                },
                .fatal, .nonfatal => {
                    const code = api.PQresultErrorField(result, 'C');
                    query.server_failure = classify(code);
                    if (code) |value| query.server_lock_timeout = std.mem.eql(u8, std.mem.span(value), "55P03");
                    query.final = .{};
                },
                .empty => {
                    query.server_failure = error.InvalidStatement;
                    query.final = .{};
                },
                else => return error.UnsupportedResult,
            }
        }
        if (api.PQstatus(handle) != 0 or query.final == null) return error.BrokenConnection;
    }

    fn waitFor(connection: *Connection, io: Io, handle: *native.Handle, interest: Interest, deadline: Io.Clock.Timestamp) WaitError!void {
        try connection.wait.ready(connection.wait.context, io, connection.library.api.PQsocket(handle), interest, deadline);
    }

    fn cancelAndDrain(connection: *Connection, io: Io, allocator: Allocator, handle: *native.Handle, query: *Query) bool {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        // As in Effect's PostgreSQL drain, first give the original command a
        // brief chance to reach ReadyForQuery before submitting a CancelRequest.
        // Preserve the terminal PGresult if only the ready boundary remains.
        const grace = expiration(io, @min(cancel_grace_ms, connection.cancellation_timeout_ms));
        const deadline = expiration(io, connection.cancellation_timeout_ms);
        if (connection.finishQuery(io, allocator, handle, grace, null, query)) |_| {
            return connection.drainedState(handle);
        } else |err| if (err != error.DeadlineExceeded) return false;
        if (query.final != null) {
            connection.finishQuery(io, allocator, handle, deadline, null, query) catch return false;
            return connection.drainedState(handle);
        }

        // A request still queued in libpq might reach the server after the
        // cancellation. Close the session if we cannot flush it here.
        check(io, deadline) catch return false;
        if (connection.library.api.PQflush(handle) != 0) return false;
        const api = connection.library.cancel orelse return false;
        const cancel = api.PQcancelCreate(handle) orelse return false;
        defer api.PQcancelFinish(cancel);
        if (api.PQcancelStart(cancel) != 1) return false;
        var interest: Interest = .write;
        while (true) {
            connection.wait.ready(connection.wait.context, io, api.PQcancelSocket(cancel), interest, deadline) catch return false;
            check(io, deadline) catch return false;
            interest = switch (api.PQcancelPoll(cancel)) {
                .reading => .read,
                .writing => .write,
                .ok => break,
                else => return false,
            };
        }
        connection.finishQuery(io, allocator, handle, deadline, null, query) catch return false;
        // A server-side cancellation result proves the current command observed
        // the request. Dispatch alone is insufficient across a local pooler.
        const failure = query.server_failure orelse return false;
        return failure == error.ServerCanceled and connection.drainedState(handle);
    }

    fn drainedState(connection: *Connection, handle: *native.Handle) bool {
        return switch (connection.library.api.PQtransactionStatus(handle)) {
            .idle, .open, .aborted => true,
            else => false,
        };
    }
};

fn startConnection(library: *const Library, allocator: Allocator, options: Options) Error!*native.Handle {
    if (options.tcp) |tcp| {
        if (options.socket_dir.len != 0) return error.InvalidStatement;
        return startTcp(library, allocator, options, tcp);
    }
    if (!std.fs.path.isAbsolute(options.socket_dir) or options.socket_dir.len > 90 or
        std.mem.indexOfScalar(u8, options.socket_dir, ',') != null or !codec.validText(options.socket_dir)) return error.InvalidStatement;
    const conninfo = try information(allocator, options);
    defer allocator.free(conninfo);
    return library.api.PQconnectStart(conninfo.ptr) orelse error.DatabaseIo;
}

fn startTcp(library: *const Library, allocator: Allocator, options: Options, tcp: Tcp) Error!*native.Handle {
    if (library.api.PQlibVersion() < 170000) return error.UnsupportedBackend;
    Io.net.HostName.validate(tcp.hostname) catch return error.InvalidStatement;
    _ = Io.net.IpAddress.parse(tcp.address, options.port) catch return error.InvalidStatement;
    if (!std.fs.path.isAbsolute(tcp.root_cert) or tcp.root_cert.len > 4096 or !codec.validText(tcp.root_cert) or
        tcp.password.len == 0 or tcp.password.len > 4096 or std.mem.findScalar(u8, tcp.password, 0) != null) return error.InvalidStatement;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const CString = [*:0]const u8;
    const missing = "/dev/null/smithers-no-file";
    const keys = [_:null]?CString{
        "host",                     "hostaddr",        "port",            "dbname",           "user",
        "password",                 "passfile",        "sslmode",         "sslrootcert",      "sslcertmode",
        "sslcert",                  "sslkey",          "sslcrl",          "sslcrldir",        "sslnegotiation",
        "ssl_min_protocol_version", "gssencmode",      "channel_binding", "require_auth",     "target_session_attrs",
        "replication",              "client_encoding", "options",         "application_name",
    };
    const values: [keys.len:null]?CString = .{
        try arena.dupeSentinel(u8, tcp.hostname, 0), try arena.dupeSentinel(u8, tcp.address, 0), try std.fmt.allocPrintSentinel(arena, "{d}", .{options.port}, 0), try arena.dupeSentinel(u8, options.database_name, 0), try arena.dupeSentinel(u8, options.user, 0),
        tcp.password.ptr,                            missing,                                    "verify-full",                                                    try arena.dupeSentinel(u8, tcp.root_cert, 0),         "disable",
        missing,                                     missing,                                    missing,                                                          missing,                                              "postgres",
        "TLSv1.2",                                   "disable",                                  if (tcp.channel_binding == .require) "require" else "prefer",     "scram-sha-256",                                      "any",
        "false",                                     "UTF8",                                     "-c bytea_output=hex -c search_path=",                            "smithers-zig",
    };
    return library.api.PQconnectStartParams(&keys, &values, 0) orelse error.DatabaseIo;
}

const Phase = enum { opening, ordinary, writer_lock, commit, rollback };
const Outcome = struct { affected: u64 = 0, command: enum { commit, rollback, other } = .other };
const Query = struct {
    server_lock_timeout: bool = false,
    final: ?Outcome = null,
    server_failure: ?WireError = null,
    row_failure: ?Error = null,
};

fn commandOutcome(api: *const native.Api, result: *native.Result) error{UnsupportedResult}!Outcome {
    const tag = std.mem.span(api.PQcmdStatus(result));
    if (std.mem.eql(u8, tag, "COMMIT")) return .{ .command = .commit };
    if (std.mem.eql(u8, tag, "ROLLBACK")) return .{ .command = .rollback };
    for ([_][]const u8{ "INSERT ", "UPDATE ", "DELETE ", "MERGE " }) |prefix| {
        if (std.mem.startsWith(u8, tag, prefix)) {
            const text = std.mem.span(api.PQcmdTuples(result));
            const count = std.fmt.parseInt(u64, text, 10) catch return error.UnsupportedResult;
            return .{ .affected = count };
        }
    }
    return .{};
}

fn classify(sqlstate: ?[*:0]const u8) WireError {
    const code = if (sqlstate) |value| std.mem.span(value) else return error.UnknownDatabaseFailure;
    if (code.len != 5) return error.UnknownDatabaseFailure;
    if (std.mem.eql(u8, code, "55P03") or std.mem.eql(u8, code, "40001") or std.mem.eql(u8, code, "40P01")) return error.Busy;
    if (std.mem.eql(u8, code, "25006")) return error.UnsupportedBackend;
    if (std.mem.eql(u8, code, "25P02") or std.mem.eql(u8, code, "25P01")) return error.InvalidTransaction;
    if (std.mem.eql(u8, code, "57014")) return error.ServerCanceled;
    if (std.mem.eql(u8, code, "42601") or std.mem.eql(u8, code, "42P02") or std.mem.eql(u8, code, "08P01")) return error.InvalidStatement;
    const class = code[0..2];
    if (std.mem.eql(u8, class, "23")) return error.Constraint;
    for ([_][]const u8{ "3F", "42" }) |schema_error| {
        if (std.mem.eql(u8, class, schema_error)) return error.Schema;
    }
    for ([_][]const u8{ "08", "53", "57", "58" }) |transport_error| {
        if (std.mem.eql(u8, class, transport_error)) return error.DatabaseIo;
    }
    return error.UnknownDatabaseFailure;
}

fn information(allocator: Allocator, options: Options) Error![:0]u8 {
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    const writer = &output.writer;
    try connValue(writer, "host", options.socket_dir);
    try connValue(writer, "user", options.user);
    try connValue(writer, "dbname", options.database_name);
    // Explicit empty options suppress libpq's corresponding environment defaults.
    writer.print("port={d} hostaddr='' password='' passfile='/dev/null/smithers-no-password' " ++
        "sslmode=disable gssencmode=disable target_session_attrs=any replication=false client_encoding=UTF8 " ++
        "options='-c bytea_output=hex' application_name=smithers-zig", .{options.port}) catch return error.OutOfMemory;
    return output.toOwnedSliceSentinel(0);
}

fn connValue(writer: *Io.Writer, key: []const u8, value: []const u8) Error!void {
    writer.print("{s}='", .{key}) catch return error.OutOfMemory;
    for (value) |byte| {
        if (byte == '\'' or byte == '\\') writer.writeByte('\\') catch return error.OutOfMemory;
        writer.writeByte(byte) catch return error.OutOfMemory;
    }
    writer.writeAll("' ") catch return error.OutOfMemory;
}

fn identifier(value: []const u8) bool {
    return value.len > 0 and value.len <= 63 and codec.validText(value);
}

fn discardNotice(_: ?*anyopaque, _: *const native.Result) callconv(.c) void {}

fn foundSchema(context: ?*anyopaque, _: []const database.Field) Error!void {
    const found: *bool = @ptrCast(@alignCast(context orelse return error.UnknownDatabaseFailure));
    found.* = true;
}

fn named(buffer: []u8, comptime template: []const u8, id: u32) Error![]u8 {
    if (id == 0 or id > 128) return error.InvalidTransaction;
    return std.fmt.bufPrint(buffer, template, .{id}) catch error.InvalidTransaction;
}

fn check(io: Io, deadline: Io.Clock.Timestamp) WaitError!void {
    try io.checkCancel();
    if (deadline.untilNow(io).raw.nanoseconds >= 0) return error.DeadlineExceeded;
}

fn expiration(io: Io, milliseconds: u32) Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(milliseconds) });
}

fn capExpiration(io: Io, milliseconds: u32, limit: ?Io.Timestamp) Io.Clock.Timestamp {
    const natural = expiration(io, milliseconds);
    if (limit) |cutoff| if (cutoff.nanoseconds < natural.raw.nanoseconds) return .{ .clock = .awake, .raw = cutoff };
    return natural;
}

fn mapWire(err: WireError) Error {
    return switch (err) {
        error.DeadlineExceeded, error.SocketUnavailable, error.BrokenConnection, error.ServerCanceled => error.DatabaseIo,
        error.UnsupportedResult => error.UnsupportedBackend,
        else => |specific| specific,
    };
}

test "PostgreSQL SQLSTATE distinguishes retryable aborts from uncertain transport failure" {
    try std.testing.expectEqual(error.Busy, classify("40001"));
    try std.testing.expectEqual(error.Busy, classify("40P01"));
    try std.testing.expectEqual(error.Busy, classify("55P03"));
    try std.testing.expectEqual(error.DatabaseIo, classify("08006"));
    try std.testing.expectEqual(error.Constraint, classify("23505"));
    try std.testing.expectEqual(error.Schema, classify("42P01"));
    try std.testing.expectEqual(error.ServerCanceled, classify("57014"));
}

test "PostgreSQL idle notices recognize shutdown without a fatal severity field" {
    try std.testing.expect(Connection.IdleInput.terminal("", "57P01"));
    try std.testing.expect(Connection.IdleInput.terminal("WARNING", "57P02"));
    try std.testing.expect(Connection.IdleInput.terminal("FATAL", ""));
    try std.testing.expect(!Connection.IdleInput.terminal("WARNING", "01000"));
}

test "libpq options quote socket and user values without consulting defaults" {
    const allocator = std.testing.allocator;
    const encoded = try information(allocator, .{
        .socket_dir = "/tmp/fixture ' path",
        .database_name = "fixture",
        .user = "fixture\\owner",
    });
    defer allocator.free(encoded);
    try std.testing.expect(std.mem.startsWith(u8, encoded, "host='/tmp/fixture \\' path' user='fixture\\\\owner' dbname='fixture' "));
    try std.testing.expect(std.mem.indexOf(u8, encoded, "hostaddr='' password='' ") != null);
    try std.testing.expect(std.mem.indexOf(u8, encoded, "passfile='/dev/null/smithers-no-password'") != null);
}
