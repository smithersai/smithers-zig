//! Authoritative memory full-text projections, updated in the caller's SQL transaction.
const std = @import("std");
const db = @import("../database.zig");
const scope = @import("namespace.zig");
const notes = @import("notes.zig");
const model = @import("model.zig");

const Tx = db.Transaction;
const Error = db.DatabaseError;
pub const RecordKind = enum { fact, note };

pub const postgres_search = "search TSVECTOR GENERATED ALWAYS AS (to_tsvector('simple'," ++
    postgresWords("record_key || ' ' || text") ++ ")) STORED";

pub fn postgresWords(comptime expression: []const u8) []const u8 {
    return "regexp_replace(normalize(regexp_replace(normalize((" ++ expression ++
        ") COLLATE \"pg_c_utf8\",NFD),'[\\u0300-\\u036f]+','','g'),NFC),'[^[:alnum:]]+',' ','g')";
}

pub fn enable(writer: *db.DurableWriter, kind: scope.Kind, now_ms: i64) model.Error!void {
    if (!model.validTime(now_ms)) return error.InvalidArgument;
    const Setup = struct {
        kind: scope.Kind,
        time: i64,
        fn run(context: ?*anyopaque, tx: *Tx) Error!void {
            const request: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            try enableInTransaction(tx, request.kind, request.time);
        }
    };
    var request: Setup = .{ .kind = kind, .time = now_ms };
    writer.write(.{ .context = &request, .run = Setup.run }) catch |err| return model.fromDatabase(err);
}

fn enableInTransaction(tx: *Tx, kind: scope.Kind, now_ms: i64) Error!void {
    if (try enabled(tx, kind)) return;
    const fields = "(record_id,record_kind,namespace_id,record_key,text)";
    const prefix = "CREATE TABLE IF NOT EXISTS ";
    const dialect = tx.writer.client.dialect;
    switch (kind) {
        inline else => |tag| {
            const table = "memory_fts_" ++ @tagName(tag);
            if (dialect == .sqlite) {
                _ = try tx.execute("CREATE VIRTUAL TABLE IF NOT EXISTS " ++ table ++
                    " USING fts5(record_id UNINDEXED,record_kind UNINDEXED,namespace_id UNINDEXED,record_key,text)", &.{}, null);
            } else {
                _ = try tx.execute(prefix ++ table ++ "(record_id TEXT NOT NULL,record_kind TEXT NOT NULL,namespace_id TEXT NOT NULL," ++
                    "record_key TEXT NOT NULL,text TEXT NOT NULL," ++ postgres_search ++ ")", &.{}, null);
                _ = try tx.execute("CREATE INDEX IF NOT EXISTS " ++ table ++ "_search ON " ++ table ++ " USING GIN (search)", &.{}, null);
            }
            const args: [1]db.Value = .{.{ .text = @tagName(tag) }};
            const enable_kind = "INSERT INTO memory_fts_kinds (namespace_kind,enabled_at_ms) VALUES (?1,?2)";
            _ = try tx.execute(db.bindSql(enable_kind, dialect), &(args ++ [_]db.Value{.{ .integer = now_ms }}), null);
            _ = try tx.execute("DELETE FROM " ++ table, &.{}, null);
            const facts = "INSERT INTO " ++ table ++ fields ++ " SELECT fact_key,'fact',namespace_id,fact_key,";
            const from_facts = " FROM memory_facts WHERE namespace_kind=?1";
            _ = try tx.execute(if (dialect == .sqlite)
                facts ++ searchable_sqlite ++ from_facts
            else
                db.bindSql(facts ++ searchable_postgres ++ from_facts, .postgres), &args, null);
            const insert_notes = "INSERT INTO " ++ table ++ fields ++
                " SELECT id,'note',namespace_id,id,text FROM memory_notes WHERE namespace_kind=?1";
            _ = try tx.execute(db.bindSql(insert_notes, dialect), &args, null);
        },
    }
}

const searchable_sqlite =
    "CASE WHEN json_type(value_json)='text' THEN json_extract(value_json,'$') " ++
    "WHEN json_type(value_json)='object' AND json_type(value_json,'$.content')='text' THEN json_extract(value_json,'$.content') " ++
    "ELSE value_json END";
const searchable_postgres =
    "CASE WHEN jsonb_typeof(value_json::jsonb)='string' THEN value_json::jsonb #>> '{}' " ++
    "WHEN jsonb_typeof(value_json::jsonb -> 'content')='string' THEN value_json::jsonb ->> 'content' " ++
    "ELSE value_json END";

pub fn searchableExpression(comptime dialect: db.Dialect) []const u8 {
    return if (dialect == .sqlite) searchable_sqlite else searchable_postgres;
}

pub fn enabled(tx: *Tx, kind: scope.Kind) Error!bool {
    const Result = struct {
        fn read(context: ?*anyopaque, fields: []const db.Field) Error!void {
            const found: *bool = @ptrCast(@alignCast(context orelse return error.Schema));
            if (found.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
            found.* = true;
        }
    };
    var found = false;
    const statement = "SELECT 1 FROM memory_fts_kinds WHERE namespace_kind=?1";
    _ = try tx.execute(db.bindSql(statement, tx.writer.client.dialect), &.{.{ .text = @tagName(kind) }}, .{ .context = &found, .row = Result.read });
    return found;
}

pub const Record = struct {
    namespace: scope.Namespace,
    record_kind: RecordKind,
    id: []const u8,
};

pub fn replace(tx: *Tx, record: Record, key: []const u8, text: []const u8) Error!void {
    if (!try enabled(tx, record.namespace.kind)) return;
    try deleteInstalled(tx, record);
    const dialect = tx.writer.client.dialect;
    const sql = switch (record.namespace.kind) {
        inline else => |tag| db.bindSql("INSERT INTO memory_fts_" ++ @tagName(tag) ++
            "(record_id,record_kind,namespace_id,record_key,text) VALUES (?1,?2,?3,?4,?5)", dialect),
    };
    _ = try tx.execute(sql, &.{
        .{ .text = record.id }, .{ .text = @tagName(record.record_kind) }, .{ .text = record.namespace.id }, .{ .text = key }, .{ .text = text },
    }, null);
}

pub fn delete(tx: *Tx, record: Record) Error!void {
    if (!try enabled(tx, record.namespace.kind)) return;
    try deleteInstalled(tx, record);
}

pub fn deleteFacts(tx: *Tx, namespace: scope.Namespace, keys_json: []const u8) Error!void {
    if (!try enabled(tx, namespace.kind)) return;
    const dialect = tx.writer.client.dialect;
    const sql = switch (namespace.kind) {
        inline else => |tag| switch (dialect) {
            inline else => |backend| db.bindSql("DELETE FROM memory_fts_" ++ @tagName(tag) ++
                " WHERE record_kind='fact' AND namespace_id=?1 AND record_id IN (" ++
                (if (backend == .sqlite) "SELECT value FROM json_each(?2))" else "SELECT json_array_elements_text(?2::json))"), backend),
        },
    };
    _ = try tx.execute(sql, &.{ .{ .text = namespace.id }, .{ .text = keys_json } }, null);
}

fn deleteInstalled(tx: *Tx, record: Record) Error!void {
    const dialect = tx.writer.client.dialect;
    const sql = switch (record.namespace.kind) {
        inline else => |tag| db.bindSql("DELETE FROM memory_fts_" ++ @tagName(tag) ++
            " WHERE record_id=?1 AND record_kind=?2 AND namespace_id=?3", dialect),
    };
    _ = try tx.execute(sql, &.{
        .{ .text = record.id }, .{ .text = @tagName(record.record_kind) }, .{ .text = record.namespace.id },
    }, null);
}

/// Bind the native FTS projection to a note store whose memory ladder is installed.
pub fn noteIndex() notes.Index {
    return .{ .context = null, .insert = publishNote };
}

fn publishNote(_: ?*anyopaque, tx: *Tx, note: model.Note) Error!void {
    try replace(tx, .{ .namespace = note.namespace, .record_kind = .note, .id = note.id }, note.id, note.text);
}
