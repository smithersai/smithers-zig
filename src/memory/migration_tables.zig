//! Dialect-specific column forms for the pinned historical memory catalogs.
const std = @import("std");
const db = @import("../database.zig");
const Tx = db.Transaction;
const Error = db.DatabaseError;
const format = std.fmt.comptimePrint;

const namespace_constraint = "CHECK (namespace_kind IN ('flow', 'agent', 'user', 'global'))";
const namespace_id_constraint = "CHECK (length(namespace_id) > 0)";
const status_constraint = "CHECK (status IN ('pending', 'accepted', 'rejected'))";

const facts =
    \\CREATE TABLE IF NOT EXISTS memory_facts (
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  fact_key TEXT NOT NULL,
    \\  value_json TEXT NOT NULL CHECK ({s}),
    \\  tags_json TEXT CHECK (tags_json IS NULL OR {s}),
    \\  ttl_ms {s},
    \\  provenance_json TEXT NOT NULL CHECK ({s}),
    \\  created_at_ms {s} NOT NULL,
    \\  updated_at_ms {s} NOT NULL,
    \\  PRIMARY KEY (namespace_kind, namespace_id, fact_key),
    \\  {s}, {s}, CHECK (length(fact_key) > 0), CHECK (ttl_ms IS NULL OR ttl_ms >= 0)
    \\)
;

const threads =
    \\CREATE TABLE IF NOT EXISTS memory_threads (
    \\  thread_id TEXT PRIMARY KEY CHECK (length(thread_id) > 0),
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  title TEXT,
    \\  metadata_json TEXT CHECK (metadata_json IS NULL OR {s}),
    \\  created_at_ms {s} NOT NULL,
    \\  updated_at_ms {s} NOT NULL,
    \\  {s}, {s}
    \\)
;

const messages =
    \\CREATE TABLE {s} (
    \\  id TEXT NOT NULL CHECK (length(id) > 0),
    \\  thread_id TEXT NOT NULL,
    \\  role TEXT NOT NULL,
    \\  text TEXT NOT NULL,
    \\  at_ms {s} NOT NULL,
    \\  PRIMARY KEY (thread_id, id),
    \\  FOREIGN KEY (thread_id) REFERENCES memory_threads (thread_id)
    \\)
;

const notes =
    \\CREATE TABLE IF NOT EXISTS memory_notes (
    \\  id TEXT PRIMARY KEY CHECK (length(id) > 0),
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  text TEXT NOT NULL,
    \\  tags_json TEXT NOT NULL CHECK ({s}),
    \\  provenance_json TEXT NOT NULL CHECK ({s}),
    \\  status TEXT NOT NULL DEFAULT 'accepted',
    \\  created_at_ms {s} NOT NULL,
    \\  {s}, {s}, {s}
    \\)
;

const edges =
    \\CREATE TABLE IF NOT EXISTS memory_note_supersedes (
    \\  superseder_id TEXT NOT NULL,
    \\  target_id TEXT NOT NULL,
    \\  created_at_ms {s} NOT NULL,
    \\  PRIMARY KEY (superseder_id, target_id),
    \\  FOREIGN KEY (superseder_id) REFERENCES memory_notes (id),
    \\  FOREIGN KEY (target_id) REFERENCES memory_notes (id),
    \\  CHECK (superseder_id <> target_id)
    \\)
;

const kinds =
    \\CREATE TABLE IF NOT EXISTS memory_fts_kinds (
    \\  namespace_kind TEXT PRIMARY KEY,
    \\  enabled_at_ms {s} NOT NULL,
    \\  {s}
    \\)
;

const vectors =
    \\CREATE TABLE IF NOT EXISTS memory_vectors (
    \\  {s}
    \\  record_kind TEXT NOT NULL,
    \\  record_id TEXT NOT NULL,
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  embedding_model TEXT NOT NULL,
    \\  content_digest TEXT NOT NULL,
    \\  dimensions {s} NOT NULL,
    \\  vector_bytes {s} NOT NULL,
    \\  updated_at_ms {s} NOT NULL,
    \\  PRIMARY KEY (namespace_kind, namespace_id, record_kind, record_id, embedding_model),
    \\  CHECK (record_kind IN ('fact', 'note')), {s}, {s},
    \\  CHECK (length(record_id) > 0), CHECK (length(embedding_model) > 0),
    \\  CHECK (length(content_digest) > 0), CHECK (dimensions > 0)
    \\)
;

const scoped_threads =
    \\CREATE TABLE memory_threads_scoped (
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  thread_id TEXT NOT NULL CHECK (length(thread_id) > 0),
    \\  title TEXT,
    \\  metadata_json TEXT CHECK (metadata_json IS NULL OR {s}),
    \\  created_at_ms {s} NOT NULL,
    \\  updated_at_ms {s} NOT NULL,
    \\  PRIMARY KEY (namespace_kind, namespace_id, thread_id),
    \\  {s}, {s}
    \\)
;

const scoped_messages =
    \\CREATE TABLE memory_messages_scoped (
    \\  namespace_kind TEXT NOT NULL,
    \\  namespace_id TEXT NOT NULL,
    \\  thread_id TEXT NOT NULL,
    \\  id TEXT NOT NULL CHECK (length(id) > 0),
    \\  role TEXT NOT NULL,
    \\  text TEXT NOT NULL,
    \\  at_ms {s} NOT NULL,
    \\  PRIMARY KEY (namespace_kind, namespace_id, thread_id, id),
    \\  FOREIGN KEY (namespace_kind, namespace_id, thread_id)
    \\    REFERENCES memory_threads_scoped (namespace_kind, namespace_id, thread_id)
    \\)
;

pub fn createLegacy(tx: *Tx) Error!void {
    @setEvalBranchQuota(20_000);
    switch (tx.writer.client.dialect) {
        inline else => |dialect| {
            const integer = comptime integerType(dialect);
            const binary = if (dialect == .sqlite) "BLOB" else "BYTEA";
            const rowid = if (dialect == .sqlite) "" else "rowid BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,";
            const tags = comptime json(dialect, "tags_json");
            const value = comptime json(dialect, "value_json");
            const provenance = comptime json(dialect, "provenance_json");
            const metadata = comptime json(dialect, "metadata_json");
            for (comptime [_][]const u8{
                format(facts, .{ value, tags, integer, provenance, integer, integer, namespace_constraint, namespace_id_constraint }),
                format(threads, .{ metadata, integer, integer, namespace_constraint, namespace_id_constraint }),
                format(messages, .{ "IF NOT EXISTS memory_messages", integer }),
                format(notes, .{ tags, provenance, integer, namespace_constraint, namespace_id_constraint, status_constraint }),
                format(edges, .{integer}),
                format(kinds, .{ integer, namespace_constraint }),
                format(vectors, .{ rowid, integer, binary, integer, namespace_constraint, namespace_id_constraint }),
                "CREATE INDEX IF NOT EXISTS memory_vectors_namespace_idx " ++
                    "ON memory_vectors (namespace_kind, namespace_id, embedding_model, updated_at_ms)",
            }) |statement| _ = try tx.execute(statement, &.{}, null);
        },
    }
}

pub fn createScopedThreads(tx: *Tx) Error!void {
    switch (tx.writer.client.dialect) {
        inline else => |dialect| {
            const integer = comptime integerType(dialect);
            const metadata = comptime json(dialect, "metadata_json");
            _ = try tx.execute(comptime format(scoped_threads, .{ metadata, integer, integer, namespace_constraint, namespace_id_constraint }), &.{}, null);
            _ = try tx.execute(comptime format(scoped_messages, .{integer}), &.{}, null);
        },
    }
}

pub fn sqliteRepairMessages(tx: *Tx) Error!void {
    for ([_][]const u8{
        format(messages, .{ "memory_messages_v2", "INTEGER" }),
        "INSERT INTO memory_messages_v2 (id, thread_id, role, text, at_ms) SELECT id, thread_id, role, text, at_ms FROM memory_messages",
        "DROP TABLE memory_messages",
        "ALTER TABLE memory_messages_v2 RENAME TO memory_messages",
    }) |statement| _ = try tx.execute(statement, &.{}, null);
}

fn integerType(comptime dialect: db.Dialect) []const u8 {
    return if (dialect == .sqlite) "INTEGER" else "NUMERIC";
}

fn json(comptime dialect: db.Dialect, comptime column: []const u8) []const u8 {
    return if (dialect == .sqlite) "json_valid(" ++ column ++ ")" else column ++ " IS JSON";
}
