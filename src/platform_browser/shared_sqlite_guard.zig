//! Native SQLite statement authority for the browser leader's app connection.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");

pub const Mode = enum { read_only, transaction };
pub const Error = db.DatabaseError || error{ WriteRequired, ProtectedStatement, SqlGuardUnavailable };
pub const Port = struct {
    context: *anyopaque,
    /// The leader's private handle performs receipts and typed control.
    connection: db.SqlClient,
    autocommit: *const fn (*anyopaque) bool,
    /// A read-only refusal must occur before a write can take effect.
    /// Application SQL cannot control transactions or touch receipt metadata.
    statement: *const fn (*anyopaque, std.mem.Allocator, std.Io, Mode, []const u8, []const db.Value, db.RowSink) Error!void,
};

const Callback = *const fn (?*anyopaque, c_int, ?[*:0]const u8, ?[*:0]const u8, ?[*:0]const u8, ?[*:0]const u8) callconv(.c) c_int;
const SetAuthorizer = *const fn (*anyopaque, ?Callback, ?*anyopaque) callconv(.c) c_int;
const Policy = struct { mode: Mode = .read_only, refused: ?Error = null };

/// Owns the authorizer state for an exclusively borrowed connection. The
/// host owns the library and connection and keeps both alive until shutdown.
pub const Native = struct {
    connection: *sqlite.Connection,
    authorizer: SetAuthorizer,
    policy: Policy = .{},
    usable: bool = true,

    pub fn init(library: *sqlite.Library, connection: *sqlite.Connection) Error!Native {
        const set = library.dynamic.lookup(SetAuthorizer, "sqlite3_set_authorizer") orelse return error.SqlGuardUnavailable;
        return .{ .connection = connection, .authorizer = set };
    }

    pub fn service(native: *Native) Port {
        return .{ .context = native, .connection = native.connection.service(), .autocommit = autocommit, .statement = execute };
    }

    fn autocommit(context: *anyopaque) bool {
        const native: *const Native = @ptrCast(@alignCast(context));
        return native.connection.api.sqlite3_get_autocommit(native.connection.handle) != 0;
    }

    fn execute(context: *anyopaque, allocator: std.mem.Allocator, io: std.Io, mode: Mode, sql: []const u8, args: []const db.Value, sink: db.RowSink) Error!void {
        const native: *Native = @ptrCast(@alignCast(context));
        if (!native.usable) return error.SqlGuardUnavailable;
        const connection = native.connection;
        const handle: *anyopaque = @ptrCast(connection.handle);
        native.policy = .{ .mode = mode };
        if (native.authorizer(handle, authorize, &native.policy) != 0) return error.SqlGuardUnavailable;
        const result = connection.service().execute(allocator, io, sql, args, sink);
        if (native.authorizer(handle, null, null) != 0) {
            native.usable = false;
            return error.SqlGuardUnavailable;
        }
        if (native.policy.refused) |error_code| return error_code;
        _ = try result;
    }
};

const commits = "shared_sqlite_commits";
const replies = "shared_sqlite_replies";

fn reserved(maybe_name: ?[*:0]const u8) bool {
    const name = std.mem.span(maybe_name orelse return false);
    return std.ascii.eqlIgnoreCase(name, commits) or std.ascii.eqlIgnoreCase(name, replies);
}

fn authorize(context: ?*anyopaque, action: c_int, a: ?[*:0]const u8, b: ?[*:0]const u8, schema: ?[*:0]const u8, _: ?[*:0]const u8) callconv(.c) c_int {
    const policy: *Policy = @ptrCast(@alignCast(context orelse return 1));
    if (reserved(a) or reserved(b)) return refuse(policy, error.ProtectedStatement);
    if (schema) |name| if (!std.ascii.eqlIgnoreCase(std.mem.span(name), "main")) return refuse(policy, error.ProtectedStatement);
    switch (action) {
        // SQLITE_READ, SQLITE_SELECT and SQLITE_RECURSIVE.
        20, 21, 33 => return 0,
        // SQLITE_FUNCTION.
        31 => {
            const name = std.mem.span(b orelse return refuse(policy, error.ProtectedStatement));
            if (std.ascii.eqlIgnoreCase(name, "load_extension")) return refuse(policy, error.ProtectedStatement);
            return 0;
        },
        // Main schema/application rows. Temporary schema, connection
        // settings, attachments, virtual tables and transaction controls
        // belong exclusively to the trusted host or typed leader control.
        1, 2, 7, 8, 9, 10, 11, 16, 17, 18, 23, 26, 27, 28 => return if (policy.mode == .transaction) 0 else refuse(policy, error.WriteRequired),
        else => return refuse(policy, error.ProtectedStatement),
    }
}

fn refuse(policy: *Policy, err: Error) c_int {
    policy.refused = err;
    return 1;
}
