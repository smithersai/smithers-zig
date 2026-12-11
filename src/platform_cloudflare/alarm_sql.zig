//! Atomic native object state and an indexed alarm projection for a namespace.
const std = @import("std");
const crypto = @import("../crypto.zig");
const db = @import("../database.zig");
const state = @import("../engine_store.zig");
const json = @import("../rpc/json.zig");
const execution = @import("execution_object.zig");
const transport = @import("execution_transport.zig");
const routing = @import("routing.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = state.StoreError;

pub const Pending = struct {
    ticket: transport.AlarmTicket,
    memory: []u8,

    pub fn deinit(pending: *Pending, allocator: Allocator) void {
        allocator.free(pending.memory);
        pending.* = undefined;
    }
};

/// The authorized host supplies one SQLite connection and a fixed namespace.
/// Each object uses a State created by this queue for its resolved key.
pub const SqliteQueue = struct {
    writer: *db.DurableWriter,
    namespace: []const u8,

    pub fn initialize(queue: SqliteQueue) Error!void {
        try queue.admit(queue.writer.io);
        queue.writer.write(.{ .context = null, .run = install }) catch |err| return map(err);
    }

    pub fn stateFor(queue: SqliteQueue, digest: crypto.Digest, object_key: []const u8) Error!SqliteState {
        try queue.admit(queue.writer.io);
        const address = execution.stateAddress(digest, object_key) catch return error.InvalidExecutionId;
        return .{ .queue = queue, .object_key = object_key, .address = address };
    }

    /// Read the earliest alarm, including future work. The caller owns the
    /// result. A peek alone claims nothing and can safely be repeated.
    pub fn next(queue: SqliteQueue, allocator: Allocator, io: Io) Error!?Pending {
        try queue.admit(io);
        var result: PendingRead = .{ .allocator = allocator, .namespace = queue.namespace };
        errdefer if (result.pending) |*pending| pending.deinit(allocator);
        queue.writer.query(
            \\SELECT object_key, revision, due_at FROM smithers_native_execution_objects
            \\WHERE namespace=? AND due_at IS NOT NULL ORDER BY due_at, object_key LIMIT 1
        , &.{.{ .text = queue.namespace }}, .{ .context = &result, .row = PendingRead.read }) catch |err| return map(err);
        return result.pending;
    }

    fn admit(queue: SqliteQueue, io: Io) Error!void {
        try io.checkCancel();
        if (queue.writer.client.dialect != .sqlite) return error.StoreUnavailable;
        if (!routing.identifier(queue.namespace)) return error.InvalidExecutionId;
    }

    fn install(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        _ = try tx.execute(
            \\CREATE TABLE IF NOT EXISTS smithers_native_execution_objects (
            \\  namespace TEXT NOT NULL,
            \\  object_key TEXT NOT NULL,
            \\  state_address TEXT NOT NULL,
            \\  revision INTEGER NOT NULL CHECK (revision > 0),
            \\  payload BLOB NOT NULL,
            \\  due_at INTEGER CHECK (due_at BETWEEN 0 AND 9007199254740991),
            \\  PRIMARY KEY (namespace, object_key)
            \\) WITHOUT ROWID
        , &.{}, null);
        _ = try tx.execute(
            \\CREATE INDEX IF NOT EXISTS smithers_native_execution_due
            \\ON smithers_native_execution_objects(namespace, due_at, object_key)
            \\WHERE due_at IS NOT NULL
        , &.{}, null);
    }
};

pub const SqliteState = struct {
    queue: SqliteQueue,
    object_key: []const u8,
    address: ["execution-object:".len + 64]u8,

    const vtable: state.Store.VTable = .{ .load = load, .commit = commit };

    pub fn service(bound: *const SqliteState) state.Store {
        return .{ .context = bound, .vtable = &vtable };
    }

    fn require(bound: *const SqliteState, io: Io, id: []const u8) Error!void {
        try bound.queue.admit(io);
        if (!std.mem.eql(u8, id, &bound.address)) return error.InvalidExecutionId;
    }

    fn load(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8) Error!?state.Snapshot {
        const bound: *const SqliteState = @ptrCast(@alignCast(context));
        try bound.require(io, id);
        var result: StateRead = .{ .allocator = allocator, .address = &bound.address };
        errdefer if (result.snapshot) |*snapshot| snapshot.deinit(allocator);
        bound.queue.writer.query(
            \\SELECT state_address, revision, payload, due_at FROM smithers_native_execution_objects
            \\WHERE namespace=? AND object_key=?
        , &.{ .{ .text = bound.queue.namespace }, .{ .text = bound.object_key } }, .{ .context = &result, .row = StateRead.read }) catch |err| return map(err);
        return result.snapshot;
    }

    fn commit(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, expected: ?u64, bytes: []const u8) Error!u64 {
        const bound: *const SqliteState = @ptrCast(@alignCast(context));
        try bound.require(io, id);
        if (bytes.len > execution.max_record_bytes) return error.StateTooLarge;
        const previous = if (expected) |rev| std.math.cast(i64, rev) orelse return error.RevisionOverflow else null;
        const revision = std.math.add(i64, previous orelse 0, 1) catch return error.RevisionOverflow;
        const due_at = try decodeDue(allocator, bytes);
        var change: Commit = .{ .bound = bound, .expected = previous, .revision = revision, .bytes = bytes, .due_at = due_at };
        bound.queue.writer.write(.{ .context = &change, .run = Commit.write }) catch |err| {
            if (err == error.Constraint and change.conflict) return error.RevisionConflict;
            if (change.applied and (err == error.DatabaseIo or err == error.UnknownDatabaseFailure)) return error.CommitUncertain;
            return map(err);
        };
        return @intCast(revision);
    }
};

const Commit = struct {
    bound: *const SqliteState,
    expected: ?i64,
    revision: i64,
    bytes: []const u8,
    due_at: ?i64,
    conflict: bool = false,
    applied: bool = false,

    fn write(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const change: *Commit = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        change.conflict = false;
        change.applied = false;
        const bound = change.bound;
        const args: [6]db.Value = .{
            .{ .text = bound.queue.namespace }, .{ .text = bound.object_key }, .{ .text = &bound.address },
            .{ .integer = change.revision },    .{ .blob = change.bytes },     if (change.due_at) |at| .{ .integer = at } else .null,
        };
        const count = if (change.expected) |prior| try tx.execute(
            \\UPDATE smithers_native_execution_objects SET revision=?4, payload=?5, due_at=?6
            \\WHERE namespace=?1 AND object_key=?2 AND state_address=?3 AND revision=?7
        , &(args ++ [_]db.Value{.{ .integer = prior }}), null) else try tx.execute(
            \\INSERT INTO smithers_native_execution_objects(namespace,object_key,state_address,revision,payload,due_at)
            \\VALUES (?,?,?,?,?,?) ON CONFLICT(namespace,object_key) DO NOTHING
        , &args, null);
        if (count == 0) {
            change.conflict = true;
            return error.Constraint;
        }
        if (count != 1) return error.InvalidStatement;
        change.applied = true;
    }
};

const StateRead = struct {
    allocator: Allocator,
    address: []const u8,
    snapshot: ?state.Snapshot = null,

    fn read(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
        const result: *StateRead = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (result.snapshot != null or row.len != 4 or row[0].value != .text or
            !std.mem.eql(u8, row[0].value.text, result.address) or row[1].value != .integer or
            row[1].value.integer < 1 or row[2].value != .blob) return error.InvalidStatement;
        const due_at: ?i64 = switch (row[3].value) {
            .null => null,
            .integer => |at| at,
            else => return error.InvalidStatement,
        };
        const actual = decodeDue(result.allocator, row[2].value.blob) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStatement,
        };
        if (actual != due_at) return error.InvalidStatement;
        const bytes = try result.allocator.dupe(u8, row[2].value.blob);
        result.snapshot = .{ .revision = @intCast(row[1].value.integer), .storage = bytes, .bytes = bytes };
    }
};

const PendingRead = struct {
    allocator: Allocator,
    namespace: []const u8,
    pending: ?Pending = null,

    fn read(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
        const result: *PendingRead = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (result.pending != null or row.len != 3 or row[0].value != .text or row[1].value != .integer or
            row[1].value.integer < 1 or row[2].value != .integer or row[2].value.integer < 0 or
            row[2].value.integer > json.max_safe_integer) return error.InvalidStatement;
        const key = row[0].value.text;
        if (key.len == 0 or key.len > 4096 or !std.unicode.utf8ValidateSlice(key) or std.mem.findScalar(u8, key, 0) != null)
            return error.InvalidStatement;
        const memory = try std.mem.concat(result.allocator, u8, &.{ result.namespace, key });
        result.pending = .{
            .memory = memory,
            .ticket = .{
                .namespace = memory[0..result.namespace.len],
                .object_key = memory[result.namespace.len..],
                .position = .{ .revision = @intCast(row[1].value.integer), .due_at = row[2].value.integer },
            },
        };
    }
};

fn decodeDue(allocator: Allocator, bytes: []const u8) Error!?i64 {
    var parsed = execution.decodeRecord(allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidIntent => return error.IntegrityMismatch,
    };
    defer parsed.deinit();
    return parsed.value.dueAt();
}

fn map(err: db.DatabaseError) Error {
    return switch (err) {
        error.Canceled, error.OutOfMemory => |host| host,
        error.RollbackFailed, error.PublicationFailed => error.CommitUncertain,
        error.InvalidStatement => error.IntegrityMismatch,
        else => error.StoreUnavailable,
    };
}
