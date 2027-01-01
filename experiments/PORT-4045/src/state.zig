//! One SQLite connection to a native workspace database.
const std = @import("std");
const smithers = @import("smithers");

pub const State = struct {
    library: smithers.sqlite.Library,
    connection: smithers.sqlite.Connection,
    writer: smithers.database.DurableWriter,

    /// Initialize in final storage. The writer points into this value.
    pub fn init(state: *State, allocator: std.mem.Allocator, io: std.Io, path: []const u8, library: []const u8, read_only: bool) !void {
        state.library = try smithers.sqlite.Library.open(library);
        errdefer state.library.close();
        const name = try allocator.dupeSentinel(u8, path, 0);
        defer allocator.free(name);
        state.connection = try smithers.sqlite.Connection.open(&state.library, io, name, .{
            .read_only = read_only,
            .create = false,
            .busy_timeout_ms = 5000,
        });
        state.writer = .{
            .client = state.connection.service(),
            .io = io,
            .allocator = allocator,
            .observer = .{ .context = null, .event = record },
        };
    }

    pub fn deinit(state: *State) void {
        state.connection.close() catch |err| std.log.err("closing the state database failed: {t}", .{err});
        state.library.close();
        state.* = undefined;
    }

    /// Run a trusted statement and ignore any rows it returns.
    pub fn run(state: *State, sql: []const u8) !void {
        try state.writer.query(sql, &.{}, .{ .context = null, .row = ignore });
    }

    pub fn integer(state: *State, sql: []const u8) !i64 {
        var value: i64 = 0;
        try state.writer.query(sql, &.{}, .{ .context = &value, .row = first });
        return value;
    }

    fn ignore(_: ?*anyopaque, _: []const smithers.database.Field) smithers.database.DatabaseError!void {}

    fn first(context: ?*anyopaque, fields: []const smithers.database.Field) smithers.database.DatabaseError!void {
        const value: *i64 = @ptrCast(@alignCast(context.?));
        if (fields.len != 1 or fields[0].value != .integer) return error.Schema;
        value.* = fields[0].value.integer;
    }

    fn record(_: ?*anyopaque, event: smithers.database.WriteObserver.Event, err: smithers.database.DatabaseError) void {
        std.log.warn("state database {t} {t}", .{ event, err });
    }
};
