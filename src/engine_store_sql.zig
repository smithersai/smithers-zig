//! A revision-fenced SQL adapter for the durable execution store.
const std = @import("std");
const database = @import("database.zig");
const storage = @import("engine_store.zig");

pub const SqlStore = struct {
    writer: *database.DurableWriter,
    max_bytes: usize = 32 * 1024 * 1024,

    const vtable: storage.Store.VTable = .{ .load = load, .commit = commit };

    pub fn service(store: *const SqlStore) storage.Store {
        return .{ .context = store, .vtable = &vtable };
    }

    pub fn initialize(store: *const SqlStore) storage.StoreError!void {
        const Init = struct {
            fn create(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
                try initializeInTransaction(tx);
            }
        };
        store.writer.write(.{ .context = null, .run = Init.create }) catch |err| return mapError(err);
    }

    fn load(context: *const anyopaque, allocator: std.mem.Allocator, _: std.Io, id: []const u8) storage.StoreError!?storage.Snapshot {
        const store: *const SqlStore = @ptrCast(@alignCast(context));
        return loadFrom(.{ .writer = store.writer }, allocator, store.max_bytes, id);
    }

    fn commit(
        context: *const anyopaque,
        _: std.mem.Allocator,
        _: std.Io,
        id: []const u8,
        expected: ?u64,
        bytes: []const u8,
    ) storage.StoreError!u64 {
        const store: *const SqlStore = @ptrCast(@alignCast(context));
        return commitTo(.{ .writer = store.writer }, store.max_bytes, id, expected, bytes);
    }
};

pub fn initializeInTransaction(tx: *database.Transaction) database.DatabaseError!void {
    const sql = switch (tx.writer.client.dialect) {
        .sqlite => "CREATE TABLE IF NOT EXISTS smithers_native_state (" ++
            "id TEXT PRIMARY KEY NOT NULL, revision INTEGER NOT NULL CHECK (revision > 0), payload BLOB NOT NULL)",
        .postgres => "CREATE TABLE IF NOT EXISTS smithers_native_state (" ++
            "id TEXT PRIMARY KEY, revision BIGINT NOT NULL CHECK (revision > 0), payload BYTEA NOT NULL)",
    };
    _ = try tx.execute(sql, &.{}, null);
}

/// Borrows a transaction for the duration of its write callback.
pub const TransactionStore = struct {
    transaction: *database.Transaction,
    max_bytes: usize = 32 * 1024 * 1024,

    const vtable: storage.Store.VTable = .{ .load = load, .commit = commit };

    pub fn service(store: *const TransactionStore) storage.Store {
        return .{ .context = store, .vtable = &vtable };
    }

    fn load(context: *const anyopaque, allocator: std.mem.Allocator, io: std.Io, id: []const u8) storage.StoreError!?storage.Snapshot {
        try io.checkCancel();
        const store: *const TransactionStore = @ptrCast(@alignCast(context));
        return loadFrom(.{ .transaction = store.transaction }, allocator, store.max_bytes, id);
    }

    fn commit(context: *const anyopaque, _: std.mem.Allocator, io: std.Io, id: []const u8, expected: ?u64, bytes: []const u8) storage.StoreError!u64 {
        try io.checkCancel();
        const store: *const TransactionStore = @ptrCast(@alignCast(context));
        if (store.transaction.writer.client.read_only) return error.StoreUnavailable;
        return commitTo(.{ .transaction = store.transaction }, store.max_bytes, id, expected, bytes);
    }
};

const Access = union(enum) {
    writer: *database.DurableWriter,
    transaction: *database.Transaction,

    fn read(access: Access, statement: []const u8, args: []const database.Value, sink: database.RowSink) database.DatabaseError!void {
        switch (access) {
            .writer => |writer| try writer.query(statement, args, sink),
            .transaction => |transaction| _ = try transaction.execute(statement, args, sink),
        }
    }

    fn write(access: Access, change: *Commit) database.DatabaseError!void {
        switch (access) {
            .writer => |writer| try writer.write(.{ .context = change, .run = Commit.write }),
            .transaction => |transaction| try Commit.write(change, transaction),
        }
    }
};

fn loadFrom(access: Access, allocator: std.mem.Allocator, max_bytes: usize, id: []const u8) storage.StoreError!?storage.Snapshot {
    try validateId(id);
    const writer = switch (access) {
        .writer => |writer| writer,
        .transaction => |transaction| transaction.writer,
    };
    const sql = switch (writer.client.dialect) {
        .sqlite => "SELECT revision, payload FROM smithers_native_state WHERE id = ?1",
        .postgres => "SELECT revision, payload FROM smithers_native_state WHERE id = $1",
    };
    var reader: Load = .{ .allocator = allocator, .max_bytes = max_bytes };
    errdefer if (reader.snapshot) |*snapshot| snapshot.deinit(allocator);
    access.read(sql, &.{.{ .text = id }}, .{ .context = &reader, .row = Load.read }) catch |err| {
        if (reader.bad_value) return error.IntegrityMismatch;
        if (reader.over_limit) return error.StateTooLarge;
        return mapError(err);
    };
    return reader.snapshot;
}

fn commitTo(access: Access, max_bytes: usize, id: []const u8, expected: ?u64, bytes: []const u8) storage.StoreError!u64 {
    try validateId(id);
    if (bytes.len > max_bytes) return error.StateTooLarge;
    const prior = if (expected) |rev| std.math.cast(i64, rev) orelse return error.RevisionOverflow else null;
    const revision = std.math.add(i64, prior orelse 0, 1) catch return error.RevisionOverflow;
    var change: Commit = .{ .id = id, .expected = prior, .revision = revision, .bytes = bytes };
    access.write(&change) catch |err| {
        if (change.conflict and err == error.Constraint) return error.RevisionConflict;
        return mapError(err);
    };
    return @intCast(revision);
}

const Load = struct {
    allocator: std.mem.Allocator,
    max_bytes: usize,
    snapshot: ?storage.Snapshot = null,
    bad_value: bool = false,
    over_limit: bool = false,

    fn read(context: ?*anyopaque, row: []const database.Field) database.DatabaseError!void {
        const load: *Load = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (load.snapshot != null or row.len != 2 or row[0].value != .integer or row[0].value.integer < 1 or row[1].value != .blob) {
            load.bad_value = true;
            return error.InvalidStatement;
        }
        const blob = row[1].value.blob;
        if (blob.len > load.max_bytes) {
            load.over_limit = true;
            return error.InvalidStatement;
        }
        const bytes = try load.allocator.dupe(u8, blob);
        load.snapshot = .{ .revision = @intCast(row[0].value.integer), .storage = bytes, .bytes = bytes };
    }
};

const Commit = struct {
    id: []const u8,
    expected: ?i64,
    revision: i64,
    bytes: []const u8,
    conflict: bool = false,

    fn write(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const change: *Commit = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        change.conflict = false;
        const args = [_]database.Value{
            .{ .text = change.id }, .{ .integer = change.revision }, .{ .blob = change.bytes },
        };
        const count = if (change.expected) |prior| try tx.execute(switch (tx.writer.client.dialect) {
            .sqlite => "UPDATE smithers_native_state SET revision = ?2, payload = ?3 WHERE id = ?1 AND revision = ?4",
            .postgres => "UPDATE smithers_native_state SET revision = $2, payload = $3 WHERE id = $1 AND revision = $4",
        }, &(args ++ [_]database.Value{.{ .integer = prior }}), null) else try tx.execute(switch (tx.writer.client.dialect) {
            .sqlite => "INSERT INTO smithers_native_state VALUES (?1, ?2, ?3) ON CONFLICT (id) DO NOTHING",
            .postgres => "INSERT INTO smithers_native_state VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING",
        }, &args, null);
        if (count == 0) {
            change.conflict = true;
            return error.Constraint;
        }
        if (count != 1) return error.InvalidStatement;
    }
};

fn validateId(id: []const u8) storage.StoreError!void {
    if (id.len == 0 or id.len > 4096 or !std.unicode.utf8ValidateSlice(id) or std.mem.indexOfScalar(u8, id, 0) != null) {
        return error.InvalidExecutionId;
    }
}

fn mapError(err: database.DatabaseError) storage.StoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.RollbackFailed, error.PublicationFailed => error.CommitUncertain,
        else => error.StoreUnavailable,
    };
}
