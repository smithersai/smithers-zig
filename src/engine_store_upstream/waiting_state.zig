//! Owner-fenced waiting state and attached execution trees over the native run schema.
const std = @import("std");
const db = @import("../database.zig");
const runs = @import("../run_store_upstream/model.zig");
const paging = @import("wake_parked_sql.zig");
const waits = @import("waits_model.zig");
const sql = @import("waiting_state_sql.zig");

const Allocator = std.mem.Allocator;
const Tx = db.Transaction;

pub const Owned = waits.Owned;
pub const WaitingRow = paging.Row;
pub const Tree = waits.Sweep(WaitingRow);
pub const waiting_tree_max_depth = sql.tree_max_depth;
pub const Error = db.DatabaseError || error{ InvalidRun, InvalidWaiting, DecodeFailed };

pub const Waiting = struct {
    reason: []const u8,
    wake_at_ms: ?i64 = null,
    token: ?[]const u8 = null,
    /// Stored byte for byte. SQL enforces the existing JSON column constraint.
    request_json: ?[]const u8 = null,
};

pub const ParkOutcome = union(enum) { parked: WaitingRow, not_found };
pub const WakeOutcome = union(enum) { woken: WaitingRow, not_waiting, not_found };
pub const TreeOptions = struct { detached: enum { skip, include } = .skip };

pub const Store = struct {
    writer: *db.DurableWriter,
    transaction: ?*Tx = null,

    /// Join the caller's authorized SQL scope with write savepoints and
    /// direct reads, without reacquiring the database writer permit.
    pub fn inTransaction(store: Store, tx: *Tx) Error!Store {
        if (tx.writer != store.writer or tx.poisoned or
            (store.transaction != null and store.transaction != tx))
            return error.InvalidTransaction;
        return .{ .writer = store.writer, .transaction = tx };
    }

    pub fn park(store: Store, allocator: Allocator, run_id: []const u8, value: Waiting, owner: runs.OwnerId) Error!Owned(ParkOutcome) {
        if (!runs.identifier(run_id)) return error.InvalidRun;
        if (!runs.validOwner(owner) or !nonEmpty(value.reason)) return error.InvalidWaiting;
        if (value.wake_at_ms) |time| if (!runs.validTime(time)) return error.InvalidWaiting;
        if (value.token) |token| if (!nonEmpty(token)) return error.InvalidWaiting;
        if (value.request_json) |text| if (!parameterText(text)) return error.InvalidWaiting;
        const saved = try store.mutate(allocator, run_id, .{ .park = .{ .value = value, .owner = owner } });
        return .{
            .arena = saved.arena,
            .value = if (saved.value.row) |row| .{ .parked = row } else .not_found,
        };
    }

    /// The caller authorizes waking the run. This clears its wait payload
    /// only, keeping ownership and run status in their existing domains.
    pub fn wake(store: Store, allocator: Allocator, run_id: []const u8) Error!Owned(WakeOutcome) {
        if (!runs.identifier(run_id)) return error.InvalidRun;
        const saved = try store.mutate(allocator, run_id, .wake);
        return .{
            .arena = saved.arena,
            .value = if (saved.value.row) |row| .{ .woken = row } else if (saved.value.exists) .not_waiting else .not_found,
        };
    }

    /// Point reads follow the recorded columns even if the run later settled.
    pub fn waiting(store: Store, allocator: Allocator, run_id: []const u8) Error!Owned(?WaitingRow) {
        if (!runs.identifier(run_id)) return error.InvalidRun;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var capture: Capture = .{ .arena = arena.allocator(), .mode = .point };
        try store.query(sql.statements(store.writer.client.dialect).waiting, &.{.{ .text = run_id }}, &capture);
        return .{ .arena = arena, .value = capture.point };
    }

    /// Deduplicate at minimum depth and keep the SQL ordering by depth,
    /// creation time, then run ID. Invalid legacy shapes are counted and skipped.
    pub fn waitingTree(store: Store, allocator: Allocator, run_id: []const u8, options: TreeOptions) Error!Owned(Tree) {
        if (!runs.identifier(run_id)) return error.InvalidRun;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var capture: Capture = .{ .arena = arena.allocator(), .mode = .tree };
        try store.query(sql.statements(store.writer.client.dialect).tree, &.{
            .{ .text = run_id },
            .{ .integer = waiting_tree_max_depth },
            .{ .integer = @intFromBool(options.detached == .include) },
        }, &capture);
        return .{ .arena = arena, .value = .{ .rows = capture.rows.items, .skipped = capture.skipped } };
    }

    fn query(store: Store, statement: []const u8, args: []const db.Value, capture: *Capture) Error!void {
        const result: db.DatabaseError!void = if (store.transaction) |tx| transaction: {
            if (tx.writer != store.writer) return error.InvalidTransaction;
            _ = tx.execute(statement, args, capture.sink()) catch |err| break :transaction err;
        } else store.writer.query(statement, args, capture.sink());
        result catch |err| return readError(err, capture.bad_row);
    }

    fn mutate(store: Store, allocator: Allocator, run_id: []const u8, command: Command) Error!Owned(Mutation) {
        if (store.writer.client.read_only) return error.UnsupportedBackend;
        var op: Operation = .{ .arena = .init(allocator), .run_id = run_id, .command = command };
        errdefer op.arena.deinit();
        const body: db.Body = .{ .context = &op, .run = Operation.apply };
        const result = if (store.transaction) |tx| transaction: {
            if (tx.writer != store.writer) return error.InvalidTransaction;
            break :transaction tx.savepoint(body);
        } else store.writer.write(body);
        result catch |err| return readError(err, op.bad_row);
        return .{ .arena = op.arena, .value = op.output };
    }
};

const Command = union(enum) {
    park: struct { value: Waiting, owner: runs.OwnerId },
    wake,
};

const Mutation = struct { exists: bool = false, row: ?WaitingRow = null };

const Operation = struct {
    arena: std.heap.ArenaAllocator,
    run_id: []const u8,
    command: Command,
    output: Mutation = .{},
    bad_row: bool = false,

    fn apply(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = op.arena.reset(.retain_capacity);
        op.output = .{};
        op.bad_row = false;
        const statements = sql.statements(tx.writer.client.dialect);
        var capture: Capture = .{ .arena = op.arena.allocator(), .mode = .point };
        defer op.bad_row = capture.bad_row;
        switch (op.command) {
            .park => |input| {
                const value = input.value;
                _ = try tx.execute(statements.park, &.{
                    .{ .text = value.reason },
                    if (value.wake_at_ms) |time| .{ .integer = time } else .null,
                    if (value.token) |token| .{ .text = token } else .null,
                    if (value.request_json) |request| .{ .text = request } else .null,
                    .{ .text = op.run_id },
                    .{ .text = input.owner.host_id },
                    .{ .integer = @intCast(input.owner.pid) },
                    .{ .text = input.owner.nonce },
                }, capture.sink());
            },
            .wake => {
                capture.mode = .allow_unparked;
                const args: []const db.Value = &.{.{ .text = op.run_id }};
                _ = try tx.execute(statements.lock_waiting, args, capture.sink());
                if (capture.point != null and try tx.execute(statements.clear, args, null) != 1)
                    return error.InvalidTransaction;
            },
        }
        op.output = .{ .exists = capture.exists, .row = capture.point };
    }
};

const Capture = struct {
    arena: Allocator,
    mode: enum { point, allow_unparked, tree },
    exists: bool = false,
    bad_row: bool = false,
    point: ?WaitingRow = null,
    rows: std.ArrayList(WaitingRow) = .empty,
    skipped: usize = 0,

    fn sink(capture: *Capture) db.RowSink {
        return .{ .context = capture, .row = accept };
    }

    fn accept(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const capture: *Capture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 5 or (capture.mode != .tree and capture.exists)) {
            capture.bad_row = true;
            return error.InvalidStatement;
        }
        capture.exists = true;
        if (capture.mode == .allow_unparked and fields[1].value == .null) return;
        const row = decodeRow(capture.arena, fields) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DecodeFailed => {
                if (capture.mode == .tree) {
                    capture.skipped += 1;
                    return;
                }
                capture.bad_row = true;
                return error.InvalidStatement;
            },
        };
        if (capture.mode == .tree) return capture.rows.append(capture.arena, row);
        capture.point = row;
    }
};

fn decodeRow(arena: Allocator, fields: []const db.Field) (Allocator.Error || error{DecodeFailed})!WaitingRow {
    if (fields[0].value != .text or !runs.identifier(fields[0].value.text) or
        fields[1].value != .text or !nonEmpty(fields[1].value.text))
        return error.DecodeFailed;
    const wake_at_ms: ?i64 = switch (fields[2].value) {
        .null => null,
        .integer => |time| if (runs.validTime(time)) time else return error.DecodeFailed,
        else => return error.DecodeFailed,
    };
    const token: ?[]const u8 = switch (fields[3].value) {
        .null => null,
        .text => |text| if (nonEmpty(text)) try arena.dupe(u8, text) else return error.DecodeFailed,
        else => return error.DecodeFailed,
    };
    const request = switch (fields[4].value) {
        .null => null,
        .text => |raw| try decodeRequest(arena, raw),
        else => return error.DecodeFailed,
    };
    return .{
        .run_id = try arena.dupe(u8, fields[0].value.text),
        .reason = try arena.dupe(u8, fields[1].value.text),
        .wake_at_ms = wake_at_ms,
        .token = token,
        .request = request,
    };
}

fn decodeRequest(arena: Allocator, text: []const u8) Allocator.Error!?std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn parameterText(text: []const u8) bool {
    return std.mem.indexOfScalar(u8, text, 0) == null and std.unicode.utf8ValidateSlice(text);
}

fn nonEmpty(text: []const u8) bool {
    return text.len != 0 and parameterText(text);
}

fn readError(err: db.DatabaseError, bad_row: bool) Error {
    return if (bad_row and err == error.InvalidStatement) error.DecodeFailed else err;
}
