//! SQLite bindings loaded from the host's explicitly selected system library.
const std = @import("std");
const builtin = @import("builtin");
const database = @import("database.zig");
pub const workspace = @import("database_sqlite_workspace.zig");

const Handle = opaque {};
const Statement = opaque {};
const Destroy = ?*const fn (?*anyopaque) callconv(.c) void;

const Api = struct {
    sqlite3_libversion_number: *const fn () callconv(.c) c_int,
    sqlite3_open_v2: *const fn ([*:0]const u8, *?*Handle, c_int, ?[*:0]const u8) callconv(.c) c_int,
    sqlite3_close_v2: *const fn (*Handle) callconv(.c) c_int,
    sqlite3_busy_timeout: *const fn (*Handle, c_int) callconv(.c) c_int,
    sqlite3_get_autocommit: *const fn (*Handle) callconv(.c) c_int,
    sqlite3_extended_errcode: *const fn (*Handle) callconv(.c) c_int,
    sqlite3_errmsg: *const fn (*Handle) callconv(.c) [*:0]const u8,
    sqlite3_prepare_v2: *const fn (*Handle, [*]const u8, c_int, *?*Statement, *?[*]const u8) callconv(.c) c_int,
    sqlite3_finalize: *const fn (*Statement) callconv(.c) c_int,
    sqlite3_step: *const fn (*Statement) callconv(.c) c_int,
    sqlite3_bind_parameter_count: *const fn (*Statement) callconv(.c) c_int,
    sqlite3_bind_null: *const fn (*Statement, c_int) callconv(.c) c_int,
    sqlite3_bind_int64: *const fn (*Statement, c_int, i64) callconv(.c) c_int,
    sqlite3_bind_double: *const fn (*Statement, c_int, f64) callconv(.c) c_int,
    sqlite3_bind_text: *const fn (*Statement, c_int, [*]const u8, c_int, Destroy) callconv(.c) c_int,
    sqlite3_bind_blob: *const fn (*Statement, c_int, [*]const u8, c_int, Destroy) callconv(.c) c_int,
    sqlite3_column_count: *const fn (*Statement) callconv(.c) c_int,
    sqlite3_column_type: *const fn (*Statement, c_int) callconv(.c) c_int,
    sqlite3_column_name: *const fn (*Statement, c_int) callconv(.c) ?[*:0]const u8,
    sqlite3_column_int64: *const fn (*Statement, c_int) callconv(.c) i64,
    sqlite3_column_double: *const fn (*Statement, c_int) callconv(.c) f64,
    sqlite3_column_text: *const fn (*Statement, c_int) callconv(.c) ?[*]const u8,
    sqlite3_column_blob: *const fn (*Statement, c_int) callconv(.c) ?[*]const u8,
    sqlite3_column_bytes: *const fn (*Statement, c_int) callconv(.c) c_int,
    sqlite3_changes64: *const fn (*Handle) callconv(.c) i64,
    sqlite3_total_changes64: *const fn (*Handle) callconv(.c) i64,
};

pub const Library = struct {
    dynamic: std.DynLib,
    api: Api,

    /// `path` names trusted operator-managed code. Keep the library alive until all connections close.
    pub fn open(path: []const u8) database.DatabaseError!Library {
        if (!builtin.link_libc or !std.fs.path.isAbsolute(path)) return error.UnsupportedBackend;
        var dynamic = std.DynLib.open(path) catch return error.UnsupportedBackend;
        errdefer dynamic.close();
        var api: Api = undefined;
        const info = @typeInfo(Api).@"struct";
        inline for (info.field_names, info.field_types) |name, Pointer| {
            @field(api, name) = dynamic.lookup(Pointer, name) orelse return error.UnsupportedBackend;
        }
        return .{ .dynamic = dynamic, .api = api };
    }

    pub fn versionNumber(library: *const Library) c_int {
        return library.api.sqlite3_libversion_number();
    }

    pub fn close(library: *Library) void {
        library.dynamic.close();
        library.* = undefined;
    }
};

pub const Connection = struct {
    api: *const Api,
    handle: *Handle,
    read_only: bool,
    metrics_sink: ?database.metrics.Sink = null,

    const vtable: database.SqlClient.VTable = .{ .control = control, .execute = execute };

    pub const Options = struct {
        read_only: bool = false,
        create: bool = true,
        busy_timeout_ms: u31 = 0,
        /// Refuse a database path containing a symlink. Requires SQLite 3.31.
        no_follow: bool = false,
        metrics_sink: ?database.metrics.Sink = null,
    };

    pub fn open(library: *const Library, io: std.Io, path: [:0]const u8, options: Options) database.DatabaseError!Connection {
        try io.checkCancel();
        if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidStatement;
        if (options.no_follow and library.versionNumber() < 3_031_000) return error.UnsupportedBackend;
        const access: c_int = if (options.read_only) 1 else if (options.create) 2 | 4 else 2;
        const no_follow: c_int = if (options.no_follow) 0x01000000 else 0;
        const flags: c_int = 0x10000 | access | no_follow;
        var raw: ?*Handle = null;
        const code = library.api.sqlite3_open_v2(path, &raw, flags, null);
        const handle = raw orelse return classify(code, "");
        var connection: Connection = .{ .api = &library.api, .handle = handle, .read_only = options.read_only, .metrics_sink = options.metrics_sink };
        errdefer connection.close() catch |err| std.log.err("SQLite connection close failed: {s}", .{@errorName(err)});
        try connection.check(code);
        try connection.check(connection.api.sqlite3_busy_timeout(handle, options.busy_timeout_ms));
        return connection;
    }

    pub fn service(connection: *Connection) database.SqlClient {
        return .{ .context = connection, .vtable = &vtable, .dialect = .sqlite, .read_only = connection.read_only, .metrics_sink = connection.metrics_sink };
    }

    /// Inspect the last failure on a handle held exclusively by its caller.
    pub fn extendedResultCode(connection: *const Connection) c_int {
        return connection.api.sqlite3_extended_errcode(connection.handle);
    }

    pub fn fileLockIoFailed(connection: *const Connection) bool {
        const sqlite_ioerr_lock = 3850;
        return connection.extendedResultCode() == sqlite_ioerr_lock;
    }

    pub fn close(connection: *Connection) database.DatabaseError!void {
        const code = connection.api.sqlite3_close_v2(connection.handle);
        if (code != 0) return classify(code, "");
        connection.* = undefined;
    }

    fn control(context: *anyopaque, io: std.Io, command: database.Command) database.DatabaseError!void {
        const connection: *Connection = @ptrCast(@alignCast(context));
        if (command == .rollback and connection.api.sqlite3_get_autocommit(connection.handle) != 0) return;
        var buffer: [64]u8 = undefined;
        const sql = switch (command) {
            .begin, .begin_partition => if (connection.read_only) "BEGIN" else "BEGIN IMMEDIATE",
            .write_scope => return,
            .commit => "COMMIT",
            .rollback => "ROLLBACK",
            .savepoint => |id| std.fmt.bufPrint(&buffer, "SAVEPOINT s{d}", .{id}) catch return error.InvalidTransaction,
            .release => |id| std.fmt.bufPrint(&buffer, "RELEASE s{d}", .{id}) catch return error.InvalidTransaction,
            .rollback_to => |id| std.fmt.bufPrint(&buffer, "ROLLBACK TO s{d}", .{id}) catch return error.InvalidTransaction,
        };
        const stmt = try connection.prepare(io, sql);
        defer connection.finalize(stmt);
        const code = connection.api.sqlite3_step(stmt);
        if (code != 101) return connection.failure(code);
    }

    fn execute(
        context: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        sql: []const u8,
        args: []const database.Value,
        sink: ?database.RowSink,
    ) database.DatabaseError!u64 {
        const connection: *Connection = @ptrCast(@alignCast(context));
        const api = connection.api;
        const stmt = try connection.prepare(io, sql);
        defer connection.finalize(stmt);
        if (args.len != api.sqlite3_bind_parameter_count(stmt)) return error.InvalidStatement;
        for (args, 1..) |value, i| try connection.bind(stmt, @intCast(i), value);
        const n: usize = if (sink != null) @intCast(api.sqlite3_column_count(stmt)) else 0;
        const fields = try allocator.alloc(database.Field, n);
        defer allocator.free(fields);
        const before = api.sqlite3_total_changes64(connection.handle);
        while (true) {
            try io.checkCancel();
            switch (api.sqlite3_step(stmt)) {
                100 => if (sink) |callback| {
                    for (fields, 0..) |*field, i| field.* = try connection.column(stmt, @intCast(i));
                    try callback.row(callback.context, fields);
                },
                101 => break,
                else => |code| return connection.failure(code),
            }
        }
        if (api.sqlite3_total_changes64(connection.handle) == before) return 0;
        return @intCast(api.sqlite3_changes64(connection.handle));
    }

    fn prepare(connection: *Connection, io: std.Io, sql: []const u8) database.DatabaseError!*Statement {
        try io.checkCancel();
        if (sql.len == 0 or std.mem.indexOfScalar(u8, sql, 0) != null) return error.InvalidStatement;
        const size = std.math.cast(c_int, sql.len) orelse return error.InvalidStatement;
        var raw: ?*Statement = null;
        var tail: ?[*]const u8 = null;
        try connection.check(connection.api.sqlite3_prepare_v2(connection.handle, sql.ptr, size, &raw, &tail));
        const stmt = raw orelse return error.InvalidStatement;
        errdefer connection.finalize(stmt);
        const next = tail orelse return error.InvalidStatement;
        const consumed = std.math.sub(usize, @intFromPtr(next), @intFromPtr(sql.ptr)) catch return error.InvalidStatement;
        if (consumed > sql.len or std.mem.trim(u8, sql[consumed..], " \r\n\t").len != 0) return error.InvalidStatement;
        return stmt;
    }

    fn bind(connection: *Connection, stmt: *Statement, index: c_int, value: database.Value) database.DatabaseError!void {
        const api = connection.api;
        const code = switch (value) {
            .null => api.sqlite3_bind_null(stmt, index),
            .integer => |n| api.sqlite3_bind_int64(stmt, index, n),
            .real => |n| api.sqlite3_bind_double(stmt, index, n),
            .text => |t| api.sqlite3_bind_text(stmt, index, slicePtr(t), try byteCount(t), null),
            .blob => |b| api.sqlite3_bind_blob(stmt, index, slicePtr(b), try byteCount(b), null),
        };
        return connection.check(code);
    }

    fn column(connection: *Connection, stmt: *Statement, index: c_int) database.DatabaseError!database.Field {
        const api = connection.api;
        const name = api.sqlite3_column_name(stmt, index) orelse return error.OutOfMemory;
        const value: database.Value = switch (api.sqlite3_column_type(stmt, index)) {
            1 => .{ .integer = api.sqlite3_column_int64(stmt, index) },
            2 => .{ .real = api.sqlite3_column_double(stmt, index) },
            3 => .{ .text = try byteSlice(api.sqlite3_column_text(stmt, index), api.sqlite3_column_bytes(stmt, index)) },
            4 => .{ .blob = try byteSlice(api.sqlite3_column_blob(stmt, index), api.sqlite3_column_bytes(stmt, index)) },
            5 => .null,
            else => return error.UnknownDatabaseFailure,
        };
        return .{ .name = std.mem.span(name), .value = value };
    }

    fn finalize(connection: *Connection, stmt: *Statement) void {
        const code = connection.api.sqlite3_finalize(stmt);
        // Finalize releases the statement even when reporting its already returned step failure.
        if (code == 21) std.log.err("SQLite statement finalized with misuse", .{});
    }

    fn check(connection: *Connection, code: c_int) database.DatabaseError!void {
        if (code != 0) return connection.failure(code);
    }

    fn failure(connection: *Connection, code: c_int) database.DatabaseError {
        return classify(code, std.mem.span(connection.api.sqlite3_errmsg(connection.handle)));
    }
};

fn slicePtr(bytes: []const u8) [*]const u8 {
    return if (bytes.len == 0) "" else bytes.ptr;
}

fn byteCount(bytes: []const u8) database.DatabaseError!c_int {
    return std.math.cast(c_int, bytes.len) orelse error.InvalidStatement;
}

fn byteSlice(ptr: ?[*]const u8, len: c_int) database.DatabaseError![]const u8 {
    if (len < 0) return error.UnknownDatabaseFailure;
    if (len == 0) return &.{};
    const bytes = ptr orelse return error.OutOfMemory;
    return bytes[0..@intCast(len)];
}

fn classify(code: c_int, message: []const u8) database.DatabaseError {
    return switch (code & 0xff) {
        5, 6 => error.Busy,
        7 => error.OutOfMemory,
        8 => error.UnsupportedBackend,
        9 => error.Canceled,
        10, 11, 13, 14, 26 => error.DatabaseIo,
        17 => error.Schema,
        19 => error.Constraint,
        1 => if (std.mem.startsWith(u8, message, "no such table:") or std.mem.startsWith(u8, message, "no such column:"))
            error.Schema
        else
            error.InvalidStatement,
        else => error.UnknownDatabaseFailure,
    };
}
