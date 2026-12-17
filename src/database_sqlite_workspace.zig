//! Checked workspace opens and bounded WAL admission for a caller-selected SQLite file.
const std = @import("std");
const builtin = @import("builtin");
const database = @import("database.zig");
const sqlite = @import("database_sqlite.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const attempts = 40;
const max_delay_ms = 250;
pub const Error = database.DatabaseError || error{ UnsupportedDatabaseFile, DatabaseLocked };
const AttemptError = Error || error{WalLockIo};
pub const testing = @import("database_sqlite_workspace_conformance.zig");

pub const RetryObserver = struct {
    context: ?*anyopaque,
    retry: *const fn (?*anyopaque, Phase, usize) void,

    pub const Phase = enum { inspection, opening };
};

/// Accepts a fresh or migrated existing file and enables WAL for writers.
/// The caller provides any file creation or private staging needed upstream.
pub fn openExisting(library: *const sqlite.Library, allocator: Allocator, io: Io, file: [:0]const u8, options: sqlite.Connection.Options, observer: ?RetryObserver) Error!sqlite.Connection {
    var existing = options;
    existing.create = false;
    var delay: u32 = 5;
    for (1..attempts + 1) |trial| {
        return openAttempt(library, allocator, io, file, existing) catch |err| {
            if (trial == attempts) return switch (err) {
                error.WalLockIo => error.DatabaseIo,
                else => |cause| cause,
            };
            const phase: RetryObserver.Phase = switch (err) {
                error.Busy, error.WalLockIo => .opening,
                error.DatabaseLocked => .inspection,
                else => |cause| return cause,
            };
            if (observer) |tap| tap.retry(tap.context, phase, trial);
            try io.sleep(jitter(io, delay), .awake);
            // Even the lowest jittered delay above twice the cap saturates.
            delay = @min(delay * 2, 2 * max_delay_ms);
            continue;
        };
    }
    return error.DatabaseLocked;
}

fn openAttempt(library: *const sqlite.Library, allocator: Allocator, io: Io, file: [:0]const u8, options: sqlite.Connection.Options) AttemptError!sqlite.Connection {
    var connection = try sqlite.Connection.open(library, io, file, options);
    errdefer connection.close() catch |err| std.log.err("SQLite workspace open cleanup failed: {t}", .{err});
    const client = connection.service();
    var tables: Tables = .{};
    _ = client.execute(allocator, io, "SELECT count(*), count(CASE WHEN name='flows_migrations' THEN 1 END) FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*'", &.{}, .{
        .context = &tables,
        .row = Tables.read,
    }) catch |err| switch (err) {
        error.Busy => return error.DatabaseLocked,
        else => |cause| return cause,
    };
    if (!tables.found) return error.Schema;
    if (tables.legacy) return error.UnsupportedDatabaseFile;
    if (!options.read_only) {
        var wal = false;
        _ = client.execute(allocator, io, "PRAGMA journal_mode=WAL", &.{}, .{ .context = &wal, .row = walMode }) catch |err| {
            // Apple's SQLite can report this extended lock code while a
            // read-only peer holds the file. Other I/O failures are terminal.
            if (builtin.os.tag == .macos and err == error.DatabaseIo and connection.fileLockIoFailed()) return error.WalLockIo;
            return err;
        };
        if (!wal) return error.UnsupportedBackend;
        // Changing the mode updates the database header. Read the schema so
        // the writable handle also initializes the WAL sidecars for readers.
        _ = try client.execute(allocator, io, "SELECT name FROM sqlite_schema LIMIT 0", &.{}, null);
    }
    try io.checkCancel();
    return connection;
}

const Tables = struct {
    found: bool = false,
    legacy: bool = false,

    fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const result: *Tables = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        if (result.found or fields.len != 2 or fields[0].value != .integer or fields[1].value != .integer) return error.Schema;
        const count = fields[0].value.integer;
        const ledger = fields[1].value.integer;
        if (count < 0 or ledger < 0 or ledger > 1 or ledger > count) return error.Schema;
        result.* = .{ .found = true, .legacy = count != 0 and ledger == 0 };
    }
};

fn walMode(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
    const wal: *bool = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
    if (fields.len != 1 or fields[0].value != .text) return error.Schema;
    wal.* = std.mem.eql(u8, fields[0].value.text, "wal");
}

fn jitter(io: Io, delay: u32) Io.Duration {
    var bits: [4]u8 = undefined;
    io.random(&bits);
    const draw = @as(f64, @floatFromInt(std.mem.readInt(u32, &bits, .little))) / 4294967296.0;
    const millis = @min(@as(f64, @floatFromInt(delay)) * (0.8 + 0.4 * draw), max_delay_ms);
    return .fromNanoseconds(@intFromFloat(millis * std.time.ns_per_ms));
}
