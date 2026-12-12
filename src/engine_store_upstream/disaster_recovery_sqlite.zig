//! Native SQLite composition for the injected disaster-recovery services.
const std = @import("std");
const crypto = @import("../crypto.zig");
const sqlite = @import("../database_sqlite.zig");
const db = @import("../database.zig");
const model = @import("disaster_recovery_model.zig");
const bundle = @import("disaster_recovery_bundle.zig");
const fence = @import("disaster_recovery_fence.zig");
const roots = @import("disaster_recovery_roots.zig");
const files = @import("disaster_recovery_files.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;

pub const Snapshot = struct {
    live: *db.DurableWriter,
    library: *const sqlite.Library,

    pub fn service(snapshot: *Snapshot) bundle.SnapshotHost {
        return .{ .context = snapshot, .capture = capture, .inspect = inspect };
    }

    fn capture(ctx: ?*anyopaque, allocator: Allocator, io: Io, directory: Io.Dir) Error!void {
        const snapshot: *Snapshot = @ptrCast(@alignCast(ctx orelse return error.Sql));
        if (snapshot.live.client.dialect != .sqlite) return error.Sql;
        const path = try databasePath(allocator, io, directory);
        defer allocator.free(path);
        // The writer gate excludes overlapping transactions on this handle.
        // VACUUM INTO itself opens SQLite's consistent read transaction.
        snapshot.live.query("VACUUM INTO ?1", &.{.{ .text = path }}, .{ .context = null, .row = unexpected }) catch |err| return map(err);
    }

    fn inspect(ctx: ?*anyopaque, allocator: Allocator, io: Io, directory: Io.Dir) Error!roots.Snapshot {
        const snapshot: *Snapshot = @ptrCast(@alignCast(ctx orelse return error.Sql));
        const path = try databasePath(allocator, io, directory);
        defer allocator.free(path);
        var connection = sqlite.Connection.open(snapshot.library, io, path, .{ .read_only = true, .no_follow = true }) catch |err| return map(err);
        errdefer reportClose(&connection);
        var reader: db.DurableWriter = .{
            .client = connection.service(),
            .io = io,
            .allocator = allocator,
            .observer = snapshot.live.observer,
        };
        var result = try roots.inspect(allocator, &reader);
        errdefer result.deinit();
        connection.close() catch |err| return map(err);
        return result;
    }
};

pub const Restore = struct {
    library: *const sqlite.Library,
    observer: db.WriteObserver,
    random: crypto.host.SecureRandom,
    migration: ?Migration = null,

    pub const Migration = struct {
        context: ?*anyopaque,
        apply: *const fn (?*anyopaque, Allocator, *db.DurableWriter) Error!void,
    };

    pub fn service(host: *Restore) bundle.FenceHost {
        return .{ .context = host, .invalidate = invalidate };
    }

    fn invalidate(ctx: ?*anyopaque, allocator: Allocator, io: Io, directory: Io.Dir, manifest: model.BackupManifest) Error!fence.Summary {
        const host: *Restore = @ptrCast(@alignCast(ctx orelse return error.Sql));
        const path = try databasePath(allocator, io, directory);
        defer allocator.free(path);
        var connection = sqlite.Connection.open(host.library, io, path, .{ .create = false, .no_follow = true }) catch |err| return map(err);
        errdefer reportClose(&connection);
        var writer: db.DurableWriter = .{
            .client = connection.service(),
            .io = io,
            .allocator = allocator,
            .observer = host.observer,
        };
        if (host.migration) |migration| try migration.apply(migration.context, allocator, &writer);
        const summary = try fence.fence(allocator, &writer, host.random, manifest);
        connection.close() catch |err| return map(err);
        return summary;
    }
};

fn databasePath(allocator: Allocator, io: Io, directory: Io.Dir) Error![:0]u8 {
    const absolute = directory.realPathFileAlloc(io, ".", allocator) catch |err| return files.fromIo(err);
    defer allocator.free(absolute);
    return std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ absolute, model.database_file_name }, 0);
}

fn unexpected(_: ?*anyopaque, _: []const db.Field) db.DatabaseError!void {
    return error.Schema;
}

fn map(err: db.DatabaseError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |specific| specific,
        else => error.Sql,
    };
}

fn reportClose(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("could not close recovery SQLite connection: {t}", .{err});
}
