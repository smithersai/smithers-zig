//! Installation and compatibility admission for the scoped durable note tables.
const std = @import("std");
const db = @import("../database.zig");

const notes_ddl =
    \\CREATE TABLE {s}{s} (
    \\  namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('flow', 'agent', 'user', 'global')),
    \\  namespace_id TEXT NOT NULL CHECK (length(namespace_id) > 0),
    \\  id TEXT NOT NULL CHECK (length(id) > 0),
    \\  text TEXT NOT NULL,
    \\  tags_json TEXT NOT NULL CHECK ({s}),
    \\  provenance_json TEXT NOT NULL CHECK ({s}),
    \\  status TEXT NOT NULL DEFAULT 'accepted' CHECK (status IN ('pending', 'accepted', 'rejected')),
    \\  created_at_ms {s} NOT NULL,
    \\  status_at_ms {s},
    \\  accepted_todo TEXT,
    \\  PRIMARY KEY (namespace_kind, namespace_id, id)
    \\)
;

const edges_ddl =
    \\CREATE TABLE {s}{s} (
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  superseder_id TEXT NOT NULL,
    \\  target_id TEXT NOT NULL,
    \\  created_at_ms {s} NOT NULL,
    \\  PRIMARY KEY (namespace_kind, namespace_id, superseder_id, target_id),
    \\  FOREIGN KEY (namespace_kind, namespace_id, superseder_id)
    \\    REFERENCES {s} (namespace_kind, namespace_id, id),
    \\  FOREIGN KEY (namespace_kind, namespace_id, target_id)
    \\    REFERENCES {s} (namespace_kind, namespace_id, id),
    \\  CHECK (superseder_id <> target_id)
    \\)
;

const order_index = "CREATE INDEX IF NOT EXISTS memory_notes_namespace_order_idx " ++
    "ON memory_notes (namespace_kind, namespace_id, created_at_ms, id)";
const edges_index = "CREATE INDEX IF NOT EXISTS memory_note_supersedes_target_idx " ++
    "ON memory_note_supersedes (namespace_kind, namespace_id, target_id, superseder_id)";

/// Installs only the note schema. Databases with unscoped legacy keys need
/// the upstream namespace migration before they can use this service.
pub fn install(writer: *db.DurableWriter) db.DatabaseError!void {
    try writer.write(.{ .context = null, .run = installTransaction });
}

fn installTransaction(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try createScoped(tx, .installed);
    try verify(tx);
    try ensureIndexes(tx);
}

pub fn createScoped(tx: *db.Transaction, comptime location: enum { installed, staging }) db.DatabaseError!void {
    const if_missing = if (location == .installed) "IF NOT EXISTS " else "";
    const notes = if (location == .installed) "memory_notes" else "memory_notes_scoped";
    const edges = if (location == .installed) "memory_note_supersedes" else "memory_note_supersedes_scoped";
    switch (tx.writer.client.dialect) {
        inline else => |backend| {
            const integer = if (backend == .sqlite) "INTEGER" else "NUMERIC";
            const tags = if (backend == .sqlite) "json_valid(tags_json)" else "tags_json IS JSON";
            const provenance = if (backend == .sqlite) "json_valid(provenance_json)" else "provenance_json IS JSON";
            _ = try tx.execute(comptime std.fmt.comptimePrint(notes_ddl, .{ if_missing, notes, tags, provenance, integer, integer }), &.{}, null);
            _ = try tx.execute(comptime std.fmt.comptimePrint(edges_ddl, .{ if_missing, edges, integer, notes, notes }), &.{}, null);
        },
    }
}

pub fn ensureIndexes(tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute(order_index, &.{}, null);
    _ = try tx.execute(edges_index, &.{}, null);
}

pub fn verify(tx: *db.Transaction) db.DatabaseError!void {
    var notes: ColumnSet = .{ .columns = &.{
        .{ "namespace_kind", 1 },
        .{ "namespace_id", 2 },
        .{ "id", 3 },
        .{ "text", 0 },
        .{ "tags_json", 0 },
        .{ "provenance_json", 0 },
        .{ "status", 0 },
        .{ "created_at_ms", 0 },
        .{ "status_at_ms", 0 },
        .{ "accepted_todo", 0 },
    } };
    try readColumns(tx, "memory_notes", notes.sink());
    if (!notes.complete()) return error.Schema;
    var edges: ColumnSet = .{ .columns = &.{
        .{ "namespace_kind", 1 }, .{ "namespace_id", 2 }, .{ "superseder_id", 3 }, .{ "target_id", 4 },
        .{ "created_at_ms", 0 },
    } };
    try readColumns(tx, "memory_note_supersedes", edges.sink());
    if (!edges.complete()) return error.Schema;
}

pub fn readColumns(tx: *db.Transaction, table: []const u8, sink: db.RowSink) db.DatabaseError!void {
    const statement = switch (tx.writer.client.dialect) {
        .sqlite => "SELECT name,pk FROM pragma_table_info(?1)",
        .postgres =>
        \\SELECT cols.column_name,COALESCE(primary_key.ordinal_position,0)
        \\FROM information_schema.columns cols LEFT JOIN (
        \\  SELECT keys.table_schema,keys.table_name,keys.column_name,keys.ordinal_position
        \\  FROM information_schema.key_column_usage keys JOIN information_schema.table_constraints cons
        \\    ON (keys.constraint_schema,keys.constraint_name,keys.table_schema,keys.table_name) =
        \\       (cons.constraint_schema,cons.constraint_name,cons.table_schema,cons.table_name)
        \\  WHERE cons.constraint_type='PRIMARY KEY'
        \\) primary_key USING (table_schema,table_name,column_name)
        \\WHERE cols.table_schema=current_schema() AND cols.table_name=$1
        ,
    };
    _ = try tx.execute(statement, &.{.{ .text = table }}, sink);
}

const ColumnSet = struct {
    const Column = struct { []const u8, i64 };
    columns: []const Column,
    found: u16 = 0,

    fn sink(set: *ColumnSet) db.RowSink {
        return .{ .context = set, .row = scan };
    }

    fn scan(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const set: *ColumnSet = @ptrCast(@alignCast(ctx orelse return error.Schema));
        if (fields.len != 2 or fields[0].value != .text or fields[1].value != .integer) return error.Schema;
        for (set.columns, 0..) |column, i| {
            if (!std.mem.eql(u8, column[0], fields[0].value.text)) continue;
            if (column[1] != fields[1].value.integer) return error.Schema;
            set.found |= @as(u16, 1) << @intCast(i);
            return;
        }
        if (fields[1].value.integer != 0) return error.Schema;
    }

    fn complete(set: ColumnSet) bool {
        return set.found == (@as(u16, 1) << @intCast(set.columns.len)) - 1;
    }
};
