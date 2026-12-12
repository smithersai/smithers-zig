//! SQLite and PostgreSQL persistence for the pinned advisory selection beliefs.
const std = @import("std");
const db = @import("../database.zig");
const wire = @import("plan_selection_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const Value = db.Value;

pub const Edge = wire.Edge;
pub const Snapshot = wire.Snapshot;
pub const Training = wire.Training;
pub const max_evidence_entries = 128;
pub const error_tag = "@smthrs/engine-store/SelectionStoreError";
pub const SelectionStoreError = error{ InvalidInput, DecodeFailed, PersistenceFailed };
pub const Error = SelectionStoreError || Allocator.Error || Io.Cancelable;

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, Io) Io.Cancelable!i64,
};

pub fn Owned(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: T,

        pub fn deinit(result: *@This()) void {
            result.arena.deinit();
            result.* = undefined;
        }
    };
}

const select_columns = "SELECT scope, affects, confidence, valid_from_ms, evidence_json FROM flows_selection_suspected_edges";
const select_all = select_columns ++ " ORDER BY scope, affects";
const upsert_prefix = "INSERT INTO flows_selection_suspected_edges (scope, affects, confidence, valid_from_ms, evidence_json) VALUES ";
const upsert_suffix = " ON CONFLICT (scope, affects) DO UPDATE SET confidence=excluded.confidence, " ++
    "valid_from_ms=excluded.valid_from_ms, evidence_json=excluded.evidence_json";

pub const Store = struct {
    writer: *db.DurableWriter,
    clock: Clock,
    transaction: ?*Tx = null,

    /// Borrows the caller's transaction for this scope. Each write still
    /// owns a savepoint, so a failed batch cannot publish partial evidence.
    pub fn inTransaction(store: Store, tx: *Tx) Error!Store {
        if (store.writer != tx.writer or (store.transaction != null and store.transaction != tx))
            return error.PersistenceFailed;
        var scoped = store;
        scoped.transaction = tx;
        return scoped;
    }

    pub fn upsert(store: Store, allocator: Allocator, edges: []const Edge) Error!void {
        var staged: std.heap.ArenaAllocator = .init(allocator);
        defer staged.deinit();
        const arena = staged.allocator();
        const changes = try arena.alloc(StagedEdge, edges.len);
        for (edges, changes) |edge, *change| {
            try store.writer.io.checkCancel();
            if (!edge.valid()) return error.InvalidInput;
            change.* = try StagedEdge.prepare(arena, edge);
        }
        var operation: Write = .{ .allocator = allocator, .action = .{ .upsert = changes } };
        return operation.commit(store);
    }

    pub fn list(store: Store, allocator: Allocator) Error!Owned([]const Edge) {
        var owned: std.heap.ArenaAllocator = .init(allocator);
        errdefer owned.deinit();
        var rows: EdgeRows = .{ .arena = owned.allocator() };
        if (store.transaction) |tx| {
            if (tx.writer != store.writer) return error.PersistenceFailed;
            _ = tx.execute(select_all, &.{}, rows.sink()) catch |err| return sqlError(err, rows.invalid);
        } else {
            store.writer.query(select_all, &.{}, rows.sink()) catch |err| return sqlError(err, rows.invalid);
        }
        return .{ .arena = owned, .value = rows.edges.items };
    }

    pub fn snapshot(store: Store, allocator: Allocator) Error!Owned(Snapshot) {
        const time = try store.clock.now_ms(store.clock.context, store.writer.io);
        const pinned = std.math.cast(u53, time) orelse return error.InvalidInput;
        const edges = try store.list(allocator);
        return .{ .arena = edges.arena, .value = .{ .pinnedAtMs = pinned, .edges = edges.value } };
    }

    pub fn train(store: Store, allocator: Allocator, observations: []const Training) Error!void {
        for (observations) |item| {
            try store.writer.io.checkCancel();
            if (!item.valid()) return error.InvalidInput;
        }
        var operation: Write = .{ .allocator = allocator, .action = .{ .train = observations } };
        return operation.commit(store);
    }
};

const StagedEdge = struct {
    edge: Edge,
    evidence: []const u8,

    fn prepare(arena: Allocator, edge: Edge) Error!StagedEdge {
        const evidence = wire.encode(arena, edge.evidence) catch |err| return wireError(err);
        return .{ .edge = edge, .evidence = evidence };
    }

    fn write(staged: StagedEdge, tx: *Tx) db.DatabaseError!void {
        const sql = if (tx.writer.client.dialect == .postgres)
            upsert_prefix ++ "($1,$2,$3,$4,$5)" ++ upsert_suffix
        else
            upsert_prefix ++ "(?1,?2,?3,?4,?5)" ++ upsert_suffix;
        _ = try tx.execute(sql, &.{
            .{ .text = staged.edge.scope },
            .{ .text = staged.edge.affects },
            .{ .real = staged.edge.confidence },
            .{ .integer = staged.edge.validFromMs },
            .{ .text = staged.evidence },
        }, null);
    }
};

const Write = struct {
    allocator: Allocator,
    action: union(enum) { upsert: []const StagedEdge, train: []const Training },
    refusal: ?SelectionStoreError = null,

    fn commit(operation: *Write, store: Store) Error!void {
        const body: db.Body = .{ .context = operation, .run = apply };
        const written = if (store.transaction) |tx| result: {
            if (tx.writer != store.writer) return error.PersistenceFailed;
            break :result tx.savepoint(body);
        } else store.writer.write(body);
        written catch |err| {
            if (err == error.InvalidStatement) return operation.refusal orelse error.PersistenceFailed;
            return sqlError(err, false);
        };
    }

    fn apply(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const operation: *Write = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        operation.refusal = null;
        switch (operation.action) {
            .upsert => |edges| for (edges) |edge| try edge.write(tx),
            .train => |observations| for (observations) |item| {
                operation.trainEdge(tx, item) catch |err| switch (err) {
                    error.DecodeFailed, error.InvalidInput, error.PersistenceFailed => |typed| {
                        operation.refusal = typed;
                        return error.InvalidStatement;
                    },
                    else => |other| return other,
                };
            },
        }
    }

    fn trainEdge(operation: *Write, tx: *Tx, item: Training) (Error || db.DatabaseError)!void {
        var scratch: std.heap.ArenaAllocator = .init(operation.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var rows: EdgeRows = .{ .arena = arena };
        // SQLite holds the immediate writer permit. PostgreSQL locks the
        // observed row so independent writers train against the latest value.
        const sql = if (tx.writer.client.dialect == .postgres)
            select_columns ++ " WHERE scope=$1 AND affects=$2 FOR UPDATE"
        else
            select_columns ++ " WHERE scope=?1 AND affects=?2";
        _ = tx.execute(sql, &.{ .{ .text = item.scope }, .{ .text = item.affects } }, rows.sink()) catch |err| {
            if (rows.invalid) return error.DecodeFailed;
            return err;
        };
        if (rows.edges.items.len == 0) return;
        if (rows.edges.items.len != 1) return error.DecodeFailed;
        var edge = rows.edges.items[0];
        edge.confidence = switch (item.outcome) {
            .hit => edge.confidence + 0.05 * (1 - edge.confidence),
            .miss => edge.confidence * 0.5,
        };
        const retained = edge.evidence[edge.evidence.len -| (max_evidence_entries - 1)..];
        const evidence = try arena.alloc([]const u8, retained.len + 1);
        @memcpy(evidence[0..retained.len], retained);
        evidence[retained.len] = wire.encode(arena, item) catch |err| return wireError(err);
        edge.evidence = evidence;
        const change = try StagedEdge.prepare(arena, edge);
        try change.write(tx);
    }
};

const EdgeRows = struct {
    arena: Allocator,
    edges: std.ArrayList(Edge) = .empty,
    invalid: bool = false,

    fn sink(rows: *EdgeRows) db.RowSink {
        return .{ .context = rows, .row = read };
    }

    fn read(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
        const rows: *EdgeRows = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const edge = decodeRow(rows.arena, row) catch |err| switch (err) {
            error.InvalidSelection => {
                rows.invalid = true;
                return error.InvalidStatement;
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
        try rows.edges.append(rows.arena, edge);
    }
};

fn decodeRow(arena: Allocator, row: []const db.Field) wire.Error!Edge {
    if (row.len != 5 or row[0].value != .text or row[1].value != .text or
        row[3].value != .integer or row[4].value != .text)
        return error.InvalidSelection;
    const confidence = switch (row[2].value) {
        .real => |value| value,
        .integer => |value| @as(f64, @floatFromInt(value)),
        else => return error.InvalidSelection,
    };
    const captured: Edge = .{
        .scope = try arena.dupe(u8, row[0].value.text),
        .affects = try arena.dupe(u8, row[1].value.text),
        .confidence = confidence,
        .validFromMs = std.math.cast(u53, row[3].value.integer) orelse return error.InvalidSelection,
        .evidence = try wire.decodeEvidence(arena, row[4].value.text),
    };
    if (!captured.valid()) return error.InvalidSelection;
    return captured;
}

fn wireError(err: wire.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidSelection => error.InvalidInput,
    };
}

fn sqlError(err: db.DatabaseError, invalid_row: bool) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |operational| operational,
        error.InvalidStatement => if (invalid_row) error.DecodeFailed else error.PersistenceFailed,
        else => error.PersistenceFailed,
    };
}
