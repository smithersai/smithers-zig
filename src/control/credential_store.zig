//! Ciphertext-only storage in the pinned Control credential table.
const std = @import("std");
const database = @import("../database.zig");
const cipher = @import("credential_cipher.zig");
const protocol = @import("protocol.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const SqlError = database.DatabaseError;
const Value = database.Value;

pub const Error = Allocator.Error || Io.Cancelable || error{ Unavailable, PersistenceError };
pub const max_records: usize = 10_000;
const max_name: usize = 16 * 1024;
const max_ciphertext: usize = 384 * 1024;
const max_nonce: usize = 128;
const max_page_bytes: usize = 64 * 1024 * 1024;

pub const Record = struct {
    id: []const u8,
    name: []const u8,
    encrypted: cipher.Sealed,
    version: u64,
    updated_at_ms: u64,

    pub fn metadata(record: Record) cipher.Context {
        return .{ .id = record.id, .name = record.name, .version = record.version };
    }
};

pub const Conflict = struct { id: []const u8, expected_version: u64, actual_version: u64 };
pub const Write = union(enum) { committed, CredentialConflict: Conflict };

pub const OwnedRecord = struct {
    arena: std.heap.ArenaAllocator,
    record: Record,

    pub fn deinit(owned: *OwnedRecord) void {
        owned.arena.deinit();
        owned.* = undefined;
    }
};

pub const Page = struct {
    arena: std.heap.ArenaAllocator,
    records: []const Record,

    pub fn deinit(page: *Page) void {
        page.arena.deinit();
        page.* = undefined;
    }
};

pub const Store = struct {
    context: *const anyopaque,
    list: *const fn (*const anyopaque, Allocator, Io) Error!Page,
    read: *const fn (*const anyopaque, Allocator, Io, []const u8) Error!?OwnedRecord,
    write: *const fn (*const anyopaque, Io, Record, ?cipher.Sealed) Error!Write,
    remove: *const fn (*const anyopaque, Io, []const u8) Error!void,
    remove_if: *const fn (*const anyopaque, Io, Record) Error!bool,
};

pub const Sql = struct {
    writer: *database.DurableWriter,

    pub fn service(sql: *const Sql) Store {
        return .{ .context = sql, .list = list, .read = read, .write = write, .remove = remove, .remove_if = removeIf };
    }

    fn get(context: *const anyopaque) *const Sql {
        return @ptrCast(@alignCast(context));
    }

    fn list(context: *const anyopaque, allocator: Allocator, io: Io) Error!Page {
        try io.checkCancel();
        const writer = get(context).writer;
        var owned: std.heap.ArenaAllocator = .init(allocator);
        errdefer owned.deinit();
        var cursor: List = .{ .arena = owned.allocator() };
        writer.query(
            columns ++ " ORDER BY name LIMIT 10001",
            &.{},
            .{ .context = &cursor, .row = List.each },
        ) catch |err| return failure(err);
        try io.checkCancel();
        return .{ .arena = owned, .records = cursor.records.items };
    }

    fn read(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8) Error!?OwnedRecord {
        try io.checkCancel();
        if (!text(id, max_name)) return null;
        const writer = get(context).writer;
        var owned: std.heap.ArenaAllocator = .init(allocator);
        var handoff = false;
        defer if (!handoff) owned.deinit();
        var cursor: One = .{ .arena = owned.allocator() };
        const query = statement(writer.client.dialect, columns ++ " WHERE id=?1", columns ++ " WHERE id=$1");
        writer.query(query, &.{.{ .text = id }}, .{ .context = &cursor, .row = One.each }) catch |err| return failure(err);
        try io.checkCancel();
        const result = cursor.record orelse return null;
        if (!std.mem.eql(u8, id, result.id)) return error.PersistenceError;
        handoff = true;
        return .{ .arena = owned, .record = result };
    }

    fn write(context: *const anyopaque, io: Io, record: Record, previous: ?cipher.Sealed) Error!Write {
        try io.checkCancel();
        if (!valid(record) or (previous != null and !validSeal(previous.?))) return error.PersistenceError;
        const writer = get(context).writer;
        if (writer.client.read_only) return error.Unavailable;
        var operation: WriteRecord = .{ .record = record, .previous = previous, .io = io };
        writer.write(.{ .context = &operation, .run = WriteRecord.apply }) catch |err| return failure(err);
        return operation.result orelse error.PersistenceError;
    }

    fn remove(context: *const anyopaque, io: Io, id: []const u8) Error!void {
        try io.checkCancel();
        if (!text(id, max_name)) return error.PersistenceError;
        const writer = get(context).writer;
        if (writer.client.read_only) return error.Unavailable;
        var operation: Remove = .{ .id = id, .io = io };
        writer.write(.{ .context = &operation, .run = Remove.apply }) catch |err| return failure(err);
    }

    fn removeIf(context: *const anyopaque, io: Io, previous: Record) Error!bool {
        try io.checkCancel();
        if (!valid(previous)) return error.PersistenceError;
        const writer = get(context).writer;
        if (writer.client.read_only) return error.Unavailable;
        var operation: Remove = .{ .id = previous.id, .io = io, .previous = previous };
        writer.write(.{ .context = &operation, .run = Remove.apply }) catch |err| return failure(err);
        return operation.removed;
    }
};

const columns = "SELECT id,name,ciphertext,nonce,version,updated_at_ms FROM control_credentials";

const Seal = struct {
    version: ?u64 = null,
    previous: ?cipher.Sealed,

    fn matches(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const state: *Seal = @ptrCast(@alignCast(context orelse return error.Schema));
        if (fields.len != 3 or state.version != null) return error.Schema;
        state.version = try positive(fields[0].value);
        const old = state.previous orelse return;
        const ciphertext = try readText(fields[1].value, max_ciphertext);
        const nonce = try readText(fields[2].value, max_nonce);
        if (std.mem.eql(u8, ciphertext, old.ciphertext) and std.mem.eql(u8, nonce, old.nonce))
            state.previous = null;
    }
};

const WriteRecord = struct {
    record: Record,
    previous: ?cipher.Sealed,
    io: Io,
    result: ?Write = null,

    fn apply(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const operation: *WriteRecord = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        operation.result = null;
        try operation.io.checkCancel();
        const dialect = tx.writer.client.dialect;
        const row = operation.record;
        var comparison: Seal = .{ .previous = operation.previous };
        const query = statement(
            dialect,
            "SELECT version,ciphertext,nonce FROM control_credentials WHERE id=?1",
            "SELECT version,ciphertext,nonce FROM control_credentials WHERE id=$1 FOR UPDATE",
        );
        _ = try tx.execute(query, &.{.{ .text = row.id }}, .{ .context = &comparison, .row = Seal.matches });
        const actual = comparison.version orelse 0;
        if (actual != row.version - 1 or comparison.previous != null) {
            operation.result = .{ .CredentialConflict = .{ .id = row.id, .expected_version = row.version - 1, .actual_version = actual } };
            return;
        }
        const insert = "INSERT INTO control_credentials(id,name,ciphertext,nonce,version,updated_at_ms) VALUES ";
        const update = " ON CONFLICT(id) DO UPDATE SET name=excluded.name,ciphertext=excluded.ciphertext,nonce=excluded.nonce," ++
            "version=excluded.version,updated_at_ms=excluded.updated_at_ms WHERE control_credentials.version=excluded.version-1";
        const put = statement(dialect, insert ++ "(?1,?2,?3,?4,?5,?6)" ++ update, insert ++ "($1,$2,$3,$4,$5,$6)" ++ update);
        const rows = try tx.execute(put, &.{
            .{ .text = row.id },
            .{ .text = row.name },
            .{ .text = row.encrypted.ciphertext },
            .{ .text = row.encrypted.nonce },
            .{ .integer = @intCast(row.version) },
            .{ .integer = @intCast(row.updated_at_ms) },
        }, null);
        if (rows != 1) return error.Constraint;
        operation.result = .committed;
    }
};

const Remove = struct {
    id: []const u8,
    io: Io,
    previous: ?Record = null,
    removed: bool = false,

    fn apply(context: ?*anyopaque, tx: *database.Transaction) SqlError!void {
        const operation: *Remove = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
        try operation.io.checkCancel();
        const dialect = tx.writer.client.dialect;
        const count = if (operation.previous) |previous| try tx.execute(statement(
            dialect,
            "DELETE FROM control_credentials WHERE id=?1 AND name=?2 AND version=?3 AND ciphertext=?4 AND nonce=?5",
            "DELETE FROM control_credentials WHERE id=$1 AND name=$2 AND version=$3 AND ciphertext=$4 AND nonce=$5",
        ), &.{
            .{ .text = operation.id },
            .{ .text = previous.name },
            .{ .integer = @intCast(previous.version) },
            .{ .text = previous.encrypted.ciphertext },
            .{ .text = previous.encrypted.nonce },
        }, null) else try tx.execute(statement(
            dialect,
            "DELETE FROM control_credentials WHERE id=?1",
            "DELETE FROM control_credentials WHERE id=$1",
        ), &.{.{ .text = operation.id }}, null);
        if (count > 1) return error.Constraint;
        operation.removed = count == 1;
    }
};

const One = struct {
    arena: Allocator,
    record: ?Record = null,

    fn each(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const cursor: *One = @ptrCast(@alignCast(context orelse return error.Schema));
        if (cursor.record != null) return error.Schema;
        cursor.record = try decode(cursor.arena, fields);
    }
};

const List = struct {
    arena: Allocator,
    records: std.ArrayList(Record) = .empty,
    bytes: usize = 0,

    fn each(context: ?*anyopaque, fields: []const database.Field) SqlError!void {
        const cursor: *List = @ptrCast(@alignCast(context orelse return error.Schema));
        if (cursor.records.items.len == max_records) return error.Schema;
        const row = try decode(cursor.arena, fields);
        cursor.bytes += row.id.len + row.name.len + row.encrypted.ciphertext.len + row.encrypted.nonce.len;
        if (cursor.bytes > max_page_bytes) return error.Schema;
        try cursor.records.append(cursor.arena, row);
    }
};

fn decode(arena: Allocator, fields: []const database.Field) SqlError!Record {
    if (fields.len != 6) return error.Schema;
    return .{
        .id = try arena.dupe(u8, try readText(fields[0].value, max_name)),
        .name = try arena.dupe(u8, try readText(fields[1].value, max_name)),
        .encrypted = .{
            .ciphertext = try arena.dupe(u8, try readText(fields[2].value, max_ciphertext)),
            .nonce = try arena.dupe(u8, try readText(fields[3].value, max_nonce)),
        },
        .version = try positive(fields[4].value),
        .updated_at_ms = try counter(fields[5].value),
    };
}

fn positive(value: Value) SqlError!u64 {
    const number = try counter(value);
    if (number == 0) return error.Schema;
    return number;
}

fn counter(value: Value) SqlError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > protocol.max_safe_integer) return error.Schema;
    return @intCast(value.integer);
}

fn readText(value: Value, limit: usize) SqlError![]const u8 {
    if (value != .text or !text(value.text, limit)) return error.Schema;
    return value.text;
}

fn text(value: []const u8, limit: usize) bool {
    return value.len <= limit and std.mem.indexOfScalar(u8, value, 0) == null and std.unicode.utf8ValidateSlice(value);
}

fn validSeal(seal: cipher.Sealed) bool {
    return text(seal.ciphertext, max_ciphertext) and text(seal.nonce, max_nonce);
}

fn valid(record: Record) bool {
    return record.version > 0 and record.version <= protocol.max_safe_integer and record.updated_at_ms <= protocol.max_safe_integer and
        text(record.id, max_name) and text(record.name, max_name) and validSeal(record.encrypted);
}

fn statement(dialect: database.Dialect, comptime sqlite: []const u8, comptime postgres: []const u8) []const u8 {
    return switch (dialect) {
        .sqlite => sqlite,
        .postgres => postgres,
    };
}

fn failure(err: SqlError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.PersistenceError,
    };
}

pub const testing = @import("credential_store_conformance.zig");
