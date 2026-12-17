//! Real SQLite fixtures for workspace admission and concurrent WAL startup.
const std = @import("std");
const database = @import("database.zig");
const sqlite = @import("database_sqlite.zig");
const workspace = @import("database_sqlite_workspace.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;

pub fn run(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var absolute: [Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &absolute);
    const legacy = try std.fs.path.joinZ(allocator, &.{ absolute[0..len], "legacy.sqlite" });
    defer allocator.free(legacy);
    const fresh = try std.fs.path.joinZ(allocator, &.{ absolute[0..len], "fresh.sqlite" });
    defer allocator.free(fresh);
    const shared = try std.fs.path.joinZ(allocator, &.{ absolute[0..len], "contended.sqlite" });
    defer allocator.free(shared);

    try seed(allocator, io, &library, legacy, "CREATE TABLE legacy_runs (id TEXT PRIMARY KEY)");
    try testing.expectError(error.UnsupportedDatabaseFile, workspace.openExisting(&library, allocator, io, legacy, .{}, null));
    try testing.expectError(error.UnsupportedDatabaseFile, workspace.openExisting(&library, allocator, io, legacy, .{ .read_only = true }, null));
    {
        var unchanged = try sqlite.Connection.open(&library, io, legacy, .{ .read_only = true });
        defer shut(&unchanged);
        try expectMode(allocator, io, unchanged.service(), "delete");
    }

    const file = try tmp.dir.createFile(io, "fresh.sqlite", .{ .exclusive = true });
    file.close(io);
    {
        var connection = try workspace.openExisting(&library, allocator, io, fresh, .{}, null);
        defer shut(&connection);
        try expectMode(allocator, io, connection.service(), "wal");
        _ = try connection.service().execute(allocator, io, "CREATE TABLE flows_migrations (migration_id INTEGER PRIMARY KEY, name TEXT NOT NULL)", &.{}, null);
    }
    {
        var readonly = try workspace.openExisting(&library, allocator, io, fresh, .{ .read_only = true }, null);
        defer shut(&readonly);
        try testing.expect(readonly.service().read_only);
        try expectMode(allocator, io, readonly.service(), "wal");
        try testing.expectError(error.UnsupportedBackend, readonly.service().execute(allocator, io, "INSERT INTO flows_migrations VALUES (1, 'refused')", &.{}, null));
    }

    try seed(allocator, io, &library, shared, "CREATE TABLE flows_migrations (migration_id INTEGER PRIMARY KEY, name TEXT NOT NULL)");
    var reader = try sqlite.Connection.open(&library, io, shared, .{ .read_only = true });
    defer shut(&reader);
    try reader.service().control(io, .begin);
    _ = try reader.service().execute(allocator, io, "SELECT count(*) FROM flows_migrations", &.{}, null);
    const Attempt = struct {
        allocator: Allocator,
        io: Io,
        library: *const sqlite.Library,
        path: [:0]const u8,
        reported: Io.Event = .unset,
        phase: ?workspace.RetryObserver.Phase = null,

        fn open(state: *@This()) workspace.Error!void {
            var connection = try workspace.openExisting(state.library, state.allocator, state.io, state.path, .{}, .{ .context = state, .retry = observed });
            defer shut(&connection);
            try expectMode(state.allocator, state.io, connection.service(), "wal");
        }

        fn observed(context: ?*anyopaque, phase: workspace.RetryObserver.Phase, _: usize) void {
            const state: *@This() = @ptrCast(@alignCast(context orelse return));
            if (state.phase == null) state.phase = phase;
            state.reported.set(state.io);
        }
    };
    var attempt: Attempt = .{ .allocator = allocator, .io = io, .library = &library, .path = shared };
    var job = try io.concurrent(Attempt.open, .{&attempt});
    defer job.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("SQLite workspace open fixture failed: {t}", .{err}),
    };
    try attempt.reported.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } });
    try reader.service().control(io, .rollback);
    try job.await(io);
    try testing.expectEqual(@as(?workspace.RetryObserver.Phase, .opening), attempt.phase);
    var reopened = try workspace.openExisting(&library, allocator, io, shared, .{ .read_only = true }, null);
    defer shut(&reopened);
    try expectMode(allocator, io, reopened.service(), "wal");

    var exclusive = try sqlite.Connection.open(&library, io, legacy, .{ .create = false });
    defer shut(&exclusive);
    _ = try exclusive.service().execute(allocator, io, "BEGIN EXCLUSIVE", &.{}, null);
    var inspection: Attempt = .{ .allocator = allocator, .io = io, .library = &library, .path = legacy };
    var inspecting = try io.concurrent(Attempt.open, .{&inspection});
    defer inspecting.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("SQLite workspace inspection fixture failed: {t}", .{err}),
    };
    try inspection.reported.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } });
    try testing.expectError(error.Canceled, inspecting.cancel(io));
    try testing.expectEqual(@as(?workspace.RetryObserver.Phase, .inspection), inspection.phase);
    try exclusive.service().control(io, .rollback);
    try expectMode(allocator, io, exclusive.service(), "delete");
}

fn seed(allocator: Allocator, io: Io, library: *const sqlite.Library, path: [:0]const u8, sql: []const u8) database.DatabaseError!void {
    var connection = try sqlite.Connection.open(library, io, path, .{});
    defer shut(&connection);
    _ = try connection.service().execute(allocator, io, sql, &.{}, null);
}

fn expectMode(allocator: Allocator, io: Io, client: database.SqlClient, expected: []const u8) database.DatabaseError!void {
    const Mode = struct {
        expected: []const u8,
        found: bool = false,

        fn row(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
            const mode: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            if (mode.found or fields.len != 1 or fields[0].value != .text) return error.Schema;
            if (!std.mem.eql(u8, mode.expected, fields[0].value.text)) {
                std.log.err("SQLite fixture journal mode expected {s}, observed {s}", .{ mode.expected, fields[0].value.text });
                return error.Schema;
            }
            mode.found = true;
        }
    };
    var mode: Mode = .{ .expected = expected };
    _ = try client.execute(allocator, io, "PRAGMA journal_mode", &.{}, .{ .context = &mode, .row = Mode.row });
    if (!mode.found) return error.Schema;
}

fn shut(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("SQLite workspace fixture close failed: {t}", .{err});
}
