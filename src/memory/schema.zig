//! Installation and compatibility admission for the scoped SQLite note tables.
const std = @import("std");
const db = @import("../database.zig");

const create_notes =
    \\CREATE TABLE IF NOT EXISTS memory_notes (
    \\  namespace_kind TEXT NOT NULL CHECK (namespace_kind IN ('flow', 'agent', 'user', 'global')),
    \\  namespace_id TEXT NOT NULL CHECK (length(namespace_id) > 0),
    \\  id TEXT NOT NULL CHECK (length(id) > 0),
    \\  text TEXT NOT NULL,
    \\  tags_json TEXT NOT NULL CHECK (json_valid(tags_json)),
    \\  provenance_json TEXT NOT NULL CHECK (json_valid(provenance_json)),
    \\  status TEXT NOT NULL DEFAULT 'accepted' CHECK (status IN ('pending', 'accepted', 'rejected')),
    \\  created_at_ms INTEGER NOT NULL,
    \\  status_at_ms INTEGER,
    \\  accepted_todo TEXT,
    \\  PRIMARY KEY (namespace_kind, namespace_id, id)
    \\)
;

const create_edges =
    \\CREATE TABLE IF NOT EXISTS memory_note_supersedes (
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  superseder_id TEXT NOT NULL,
    \\  target_id TEXT NOT NULL,
    \\  created_at_ms INTEGER NOT NULL,
    \\  PRIMARY KEY (namespace_kind, namespace_id, superseder_id, target_id),
    \\  FOREIGN KEY (namespace_kind, namespace_id, superseder_id)
    \\    REFERENCES memory_notes (namespace_kind, namespace_id, id),
    \\  FOREIGN KEY (namespace_kind, namespace_id, target_id)
    \\    REFERENCES memory_notes (namespace_kind, namespace_id, id),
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
    if (writer.client.dialect != .sqlite) return error.UnsupportedBackend;
    try writer.write(.{ .context = null, .run = installTransaction });
}

fn installTransaction(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute(create_notes, &.{}, null);
    _ = try tx.execute(create_edges, &.{}, null);
    try verifyTransaction(tx);
    _ = try tx.execute(order_index, &.{}, null);
    _ = try tx.execute(edges_index, &.{}, null);
}

fn verifyTransaction(tx: *db.Transaction) db.DatabaseError!void {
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
    _ = try tx.execute("PRAGMA table_info(memory_notes)", &.{}, notes.sink());
    if (!notes.complete()) return error.Schema;
    var edges: ColumnSet = .{ .columns = &.{
        .{ "namespace_kind", 1 }, .{ "namespace_id", 2 }, .{ "superseder_id", 3 }, .{ "target_id", 4 },
        .{ "created_at_ms", 0 },
    } };
    _ = try tx.execute("PRAGMA table_info(memory_note_supersedes)", &.{}, edges.sink());
    if (!edges.complete()) return error.Schema;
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
        if (fields.len != 6 or fields[1].value != .text or fields[5].value != .integer) return error.Schema;
        for (set.columns, 0..) |column, i| {
            if (!std.mem.eql(u8, column[0], fields[1].value.text)) continue;
            if (column[1] != fields[5].value.integer) return error.Schema;
            set.found |= @as(u16, 1) << @intCast(i);
            return;
        }
        if (fields[5].value.integer != 0) return error.Schema;
    }

    fn complete(set: ColumnSet) bool {
        return set.found == (@as(u16, 1) << @intCast(set.columns.len)) - 1;
    }
};
