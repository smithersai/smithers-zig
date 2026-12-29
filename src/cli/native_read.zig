//! Native SQLite state shared by local control CLI commands.
const std = @import("std");
const smithers = @import("smithers");

/// How long a read waits for another process to finish a commit. A database in
/// rollback-journal mode blocks readers for that moment.
const read_wait_ms = 5_000;

pub const NativeRead = struct {
    library: smithers.sqlite.Library,
    connection: smithers.sqlite.Connection,
    writer: smithers.database.DurableWriter,
    snapshots: smithers.engine_store_sql.SqlStore,
    catalog: smithers.control.SqlCatalog,

    /// Initialize in the caller's final storage so client and catalog pointers stay valid.
    pub fn init(native: *NativeRead, allocator: std.mem.Allocator, io: std.Io, state: []const u8, sqlite_library: []const u8) !void {
        return native.initExisting(allocator, io, state, sqlite_library, true);
    }

    pub fn initExisting(native: *NativeRead, allocator: std.mem.Allocator, io: std.Io, state: []const u8, sqlite_library: []const u8, read_only: bool) !void {
        native.library = try smithers.sqlite.Library.open(sqlite_library);
        errdefer native.library.close();
        native.connection = try native.openExisting(allocator, io, state, read_only);
        errdefer native.closeConnection();
        native.writer = .{
            .client = native.connection.service(),
            .io = io,
            .allocator = allocator,
            .observer = .{ .context = null, .event = databaseFailure },
        };
        try native.require("SELECT id, revision, payload FROM smithers_native_state LIMIT 0");
        native.snapshots = .{ .writer = &native.writer };
        native.catalog = .{ .writer = &native.writer, .digest = .standard };
    }

    pub fn deinit(native: *NativeRead) void {
        native.closeConnection();
        native.library.close();
        native.* = undefined;
    }

    pub fn openExisting(native: *const NativeRead, allocator: std.mem.Allocator, io: std.Io, file: []const u8, read_only: bool) !smithers.sqlite.Connection {
        const path = try allocator.dupeSentinel(u8, file, 0);
        defer allocator.free(path);
        if (read_only) return smithers.sqlite.Connection.open(&native.library, io, path, .{ .read_only = true, .create = false, .busy_timeout_ms = read_wait_ms });
        return smithers.sqlite.workspace.openExisting(&native.library, allocator, io, path, .{}, .{ .context = null, .retry = openRetried });
    }

    pub fn require(native: *NativeRead, sql: []const u8) !void {
        try native.writer.query(sql, &.{}, .{ .context = null, .row = noRows });
    }

    pub fn hasTable(native: *NativeRead, name: []const u8) !bool {
        const Probe = struct {
            found: bool = false,

            fn read(context: ?*anyopaque, fields: []const smithers.database.Field) smithers.database.DatabaseError!void {
                const probe: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
                if (probe.found or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1)
                    return error.Schema;
                probe.found = true;
            }
        };
        var probe: Probe = .{};
        try native.writer.query("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1", &.{.{ .text = name }}, .{
            .context = &probe,
            .row = Probe.read,
        });
        return probe.found;
    }

    pub fn service(native: *NativeRead) smithers.control.ReadService {
        return .{
            .store = .{
                .allocator = native.writer.allocator,
                .io = native.writer.io,
                .backend = native.snapshots.service(),
                .digest = .standard,
                .clock = clock,
            },
            .catalog = native.catalog.service(),
        };
    }

    fn closeConnection(native: *NativeRead) void {
        native.connection.close() catch |err| std.log.err("closing SQLite state failed: {t}", .{err});
    }
};

pub const AttachedReader = struct {
    connection: smithers.sqlite.Connection,
    writer: smithers.database.DurableWriter,

    pub fn init(reader: *AttachedReader, native: *const NativeRead, path: []const u8) !void {
        const scope = &native.writer;
        reader.connection = try native.openExisting(scope.allocator, scope.io, path, true);
        reader.writer = .{ .client = reader.connection.service(), .allocator = scope.allocator, .io = scope.io, .observer = scope.observer };
    }

    pub fn deinit(reader: *AttachedReader) void {
        reader.connection.close() catch |err| std.log.err("closing attached database failed: {t}", .{err});
        reader.* = undefined;
    }
};

pub const clock: smithers.run_store.Clock = .{ .context = null, .now_ms = now };

fn now(_: ?*anyopaque, io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

fn noRows(_: ?*anyopaque, _: []const smithers.database.Field) smithers.database.DatabaseError!void {
    return error.Schema;
}

fn databaseFailure(_: ?*anyopaque, event: smithers.database.WriteObserver.Event, err: smithers.database.DatabaseError) void {
    std.log.warn("state database {t} {t}", .{ event, err });
}

fn openRetried(_: ?*anyopaque, phase: smithers.sqlite.workspace.RetryObserver.Phase, attempt: usize) void {
    std.log.warn("SQLite workspace open retry during {t} after attempt {d}", .{ phase, attempt });
}
