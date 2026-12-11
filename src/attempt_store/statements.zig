const std = @import("std");
const db = @import("../database.zig");
const model = @import("model.zig");
const wire = @import("wire.zig");

const table = "smithers_native_attempts";
const predicate = " WHERE run_id = ?1 AND step_key_digest = ?2 AND attempt = ?3";
const allocator_type = std.mem.Allocator;

pub fn initialize(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const schema = switch (tx.writer.client.dialect) {
        .sqlite => createSchema("INTEGER", "BINARY"),
        .postgres => createSchema("BIGINT", "\"C\""),
    };
    _ = try tx.execute(schema, &.{}, null);
}

fn createSchema(comptime integer: []const u8, comptime collation: []const u8) []const u8 {
    return "CREATE TABLE IF NOT EXISTS " ++ table ++ " (" ++
        "run_id TEXT NOT NULL, step_key_digest TEXT COLLATE " ++ collation ++ " NOT NULL, " ++
        "attempt " ++ integer ++ " NOT NULL CHECK (attempt >= 0 AND attempt <= 9007199254740991), " ++
        "state TEXT NOT NULL, started_at_ms " ++ integer ++ " NOT NULL, " ++
        "finished_at_ms " ++ integer ++ ", heartbeat_at_ms " ++ integer ++ ", " ++
        "checkpoint_json TEXT, error_json TEXT, outcome_json TEXT, meta_json TEXT NOT NULL, " ++
        "PRIMARY KEY (run_id, step_key_digest, attempt))";
}

pub fn selectOne(dialect: db.Dialect) []const u8 {
    return wire.sql("SELECT " ++ wire.columns ++ " FROM " ++ table ++ predicate, dialect);
}

pub fn selectState(dialect: db.Dialect) []const u8 {
    return wire.sql("SELECT state FROM " ++ table ++ predicate, dialect);
}

pub fn list(writer: *db.DurableWriter, id: []const u8, cursor: ?model.Cursor, limit: usize, sink: db.RowSink) db.DatabaseError!void {
    const dialect = writer.client.dialect;
    const base = "SELECT " ++ wire.columns ++ " FROM " ++ table ++ " WHERE run_id = ?1";
    const order = " ORDER BY step_key_digest, attempt";
    if (cursor) |position| {
        const query = wire.sql(base ++ " AND (step_key_digest, attempt) > (?2, ?3)" ++ order ++ " LIMIT ?4", dialect);
        return writer.query(query, &.{
            .{ .text = id },
            .{ .text = position.step_key_digest },
            .{ .integer = position.attempt },
            .{ .integer = @intCast(limit) },
        }, sink);
    }
    return writer.query(wire.sql(base ++ order ++ " LIMIT ?2", dialect), &.{
        .{ .text = id }, .{ .integer = @intCast(limit) },
    }, sink);
}

pub fn insert(tx: *db.Transaction, row: wire.Row) db.DatabaseError!void {
    return changeOne(tx, "INSERT INTO " ++ table ++ " (" ++ wire.columns ++ ")" ++
        " VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)", &row.bindings());
}

pub fn replace(tx: *db.Transaction, row: wire.Row) db.DatabaseError!void {
    return changeOne(tx, "UPDATE " ++ table ++ " SET state = ?4, started_at_ms = ?5, finished_at_ms = ?6, " ++
        "heartbeat_at_ms = ?7, checkpoint_json = ?8, error_json = ?9, outcome_json = ?10, meta_json = ?11" ++ predicate, &row.bindings());
}

pub fn heartbeat(tx: *db.Transaction, id: model.AttemptId, now: u64, checkpoint: ?[]const u8) db.DatabaseError!void {
    const bindings = wire.idBindings(id) ++ [_]db.Value{ .{ .integer = @intCast(now) }, wire.textOption(checkpoint) };
    return changeOne(tx, "UPDATE " ++ table ++ " SET heartbeat_at_ms = " ++
        "CASE WHEN heartbeat_at_ms IS NULL OR heartbeat_at_ms < ?4 THEN ?4 ELSE heartbeat_at_ms END, " ++
        "checkpoint_json = COALESCE(?5, checkpoint_json)" ++ predicate, &bindings);
}

pub fn finish(tx: *db.Transaction, id: model.AttemptId, state: []const u8, at: u64, fields: wire.Fields) db.DatabaseError!void {
    const bindings = wire.idBindings(id) ++ [_]db.Value{
        .{ .text = state },           .{ .integer = @intCast(at) },
        wire.textOption(fields.err),  wire.textOption(fields.outcome),
        wire.textOption(fields.meta),
    };
    return changeOne(tx, "UPDATE " ++ table ++ " SET state = ?4, finished_at_ms = ?5, " ++
        "error_json = COALESCE(?6, error_json), outcome_json = COALESCE(?7, outcome_json), " ++
        "meta_json = COALESCE(?8, meta_json)" ++ predicate, &bindings);
}

pub fn patch(tx: *db.Transaction, id: model.AttemptId, fields: wire.Fields) db.DatabaseError!void {
    const bindings = wire.idBindings(id) ++ fields.bindings();
    return changeOne(tx, "UPDATE " ++ table ++ " SET checkpoint_json = COALESCE(?4, checkpoint_json), " ++
        "error_json = COALESCE(?5, error_json), outcome_json = COALESCE(?6, outcome_json), " ++
        "meta_json = COALESCE(?7, meta_json)" ++ predicate, &bindings);
}

fn changeOne(tx: *db.Transaction, comptime statement: []const u8, params: []const db.Value) db.DatabaseError!void {
    const changed = try tx.execute(wire.sql(statement, tx.writer.client.dialect), params, null);
    if (changed != 1) return error.InvalidStatement;
}

pub const StateReader = struct {
    allocator: allocator_type,
    value: ?[]const u8 = null,
    corrupt: bool = false,

    pub fn sink(reader: *StateReader) db.RowSink {
        return .{ .context = reader, .row = read };
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *StateReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (reader.value != null or fields.len != 1 or fields[0].value != .text or
            !model.validIdentifier(fields[0].value.text))
        {
            reader.corrupt = true;
            return error.InvalidStatement;
        }
        reader.value = try reader.allocator.dupe(u8, fields[0].value.text);
    }
};

pub const RowReader = struct {
    allocator: allocator_type,
    found: ?wire.Row = null,
    failure: ?model.AttemptStoreError = null,

    pub fn sink(reader: *RowReader) db.RowSink {
        return .{ .context = reader, .row = read };
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *RowReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (reader.found != null) {
            reader.failure = error.DecodeFailed;
            return error.InvalidStatement;
        }
        reader.found = wire.Row.read(reader.allocator, fields) catch |err| return preserve(&reader.failure, err);
    }
};

pub const AttemptReader = struct {
    allocator: allocator_type,
    rows: std.ArrayList(model.Attempt) = .empty,
    failure: ?model.AttemptStoreError = null,

    pub fn sink(reader: *AttemptReader) db.RowSink {
        return .{ .context = reader, .row = read };
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const reader: *AttemptReader = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const row = wire.Row.read(reader.allocator, fields) catch |err| return preserve(&reader.failure, err);
        const attempt = row.decode(reader.allocator) catch |err| return preserve(&reader.failure, err);
        try reader.rows.append(reader.allocator, attempt);
    }
};

fn preserve(slot: *?model.AttemptStoreError, err: model.AttemptStoreError) db.DatabaseError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (err == error.Canceled) return error.Canceled;
    slot.* = err;
    return error.InvalidStatement;
}
