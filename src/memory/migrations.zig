//! Pinned memory migration ladder. The catalog and its receipts commit together.
const std = @import("std");
const db = @import("../database.zig");
const loader = @import("../migrations.zig");
const schema = @import("schema.zig");
const scope = @import("namespace.zig");
const ddl = @import("migration_tables.zig");

const Tx = db.Transaction;
const Error = db.DatabaseError;
const Allocator = std.mem.Allocator;
pub const testing = @import("migration_conformance.zig");

pub const set: loader.MigrationSet = .{
    .namespace = "memory",
    .id_offset = 7 * loader.id_block,
    .migrations = &.{
        migration("0001_initial", initial),
        migration("0002_indexes", indexes),
        migration("0003_fts_fold", ftsFold),
        migration("0004_note_lifecycle", lifecycle),
        migration("0005_namespace_keys", scopeKeys),
        migration("0006_recall_order_index", recallOrder),
    },
};

pub fn run(allocator: Allocator, writer: *db.DurableWriter) loader.MigrationError!loader.Applied {
    return loader.run(allocator, writer, &.{set});
}

fn migration(comptime key: []const u8, comptime body: fn (*Tx) Error!void) loader.Migration {
    const Callback = struct {
        fn apply(_: ?*anyopaque, tx: *Tx) Error!void {
            return body(tx);
        }
    };
    return .{ .key = key, .body = .{ .context = null, .run = Callback.apply } };
}

fn initial(tx: *Tx) Error!void {
    try ddl.createLegacy(tx);
    if (try keyPosition(tx, "memory_facts", "tags_json") == null) {
        const sqlite = "ALTER TABLE memory_facts ADD COLUMN tags_json TEXT CHECK (tags_json IS NULL OR json_valid(tags_json))";
        const postgres = "ALTER TABLE memory_facts ADD COLUMN tags_json TEXT CHECK (tags_json IS NULL OR tags_json IS JSON)";
        _ = try tx.execute(if (tx.writer.client.dialect == .sqlite) sqlite else postgres, &.{}, null);
    }
    const scoped_messages = try keyPosition(tx, "memory_messages", "namespace_kind") != null;
    if (!scoped_messages and tx.writer.client.dialect == .sqlite and
        (try keyPosition(tx, "memory_messages", "thread_id") != 1 or try keyPosition(tx, "memory_messages", "id") != 2))
    {
        try ddl.sqliteRepairMessages(tx);
    }
    const index = "CREATE INDEX IF NOT EXISTS memory_messages_thread_order_idx ON memory_messages (";
    _ = try tx.execute(if (scoped_messages) index ++ "namespace_kind, namespace_id, thread_id, at_ms, id)" else index ++ "thread_id, at_ms, id)", &.{}, null);
    try ensureFoundations(tx);
}

fn indexes(tx: *Tx) Error!void {
    _ = try tx.execute("DROP INDEX IF EXISTS memory_facts_expiry_idx", &.{}, null);
    try ensureFoundations(tx);
}

fn ensureFoundations(tx: *Tx) Error!void {
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS memory_facts_expires_at_idx " ++
        "ON memory_facts ((updated_at_ms + ttl_ms)) WHERE ttl_ms IS NOT NULL", &.{}, null);
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS memory_notes_namespace_order_idx " ++
        "ON memory_notes (namespace_kind, namespace_id, created_at_ms, id)", &.{}, null);
    const edge_scope = try keyPosition(tx, "memory_note_supersedes", "namespace_kind") != null;
    const edge_base = "CREATE INDEX IF NOT EXISTS memory_note_supersedes_target_idx ON memory_note_supersedes ";
    _ = try tx.execute(if (edge_scope)
        edge_base ++ "(namespace_kind, namespace_id, target_id, superseder_id)"
    else
        edge_base ++ "(target_id, superseder_id)", &.{}, null);
}

fn lifecycle(tx: *Tx) Error!void {
    if (try keyPosition(tx, "memory_notes", "status_at_ms") == null) {
        const prefix = "ALTER TABLE memory_notes ADD COLUMN status_at_ms ";
        _ = try tx.execute(if (tx.writer.client.dialect == .sqlite) prefix ++ "INTEGER" else prefix ++ "NUMERIC", &.{}, null);
    }
    if (try keyPosition(tx, "memory_notes", "accepted_todo") == null) {
        _ = try tx.execute("ALTER TABLE memory_notes ADD COLUMN accepted_todo TEXT", &.{}, null);
    }
}

fn scopeKeys(tx: *Tx) Error!void {
    const notes_scoped = try keyPosition(tx, "memory_notes", "namespace_kind") == 1;
    const edges_scoped = try keyPosition(tx, "memory_note_supersedes", "namespace_kind") == 1;
    if (notes_scoped != edges_scoped) return error.Schema;
    if (!notes_scoped) {
        try schema.createScoped(tx, .staging);
        try executeAll(tx, &.{
            "INSERT INTO memory_notes_scoped(namespace_kind,namespace_id,id,text,tags_json,provenance_json,status,created_at_ms,status_at_ms,accepted_todo) " ++
                "SELECT namespace_kind,namespace_id,id,text,tags_json,provenance_json,status,created_at_ms,status_at_ms,accepted_todo FROM memory_notes",
            "INSERT INTO memory_note_supersedes_scoped(namespace_kind,namespace_id,superseder_id,target_id,created_at_ms) " ++
                "SELECT prior.namespace_kind,prior.namespace_id,edge.superseder_id,edge.target_id,edge.created_at_ms " ++
                "FROM memory_note_supersedes edge JOIN memory_notes prior ON prior.id=edge.superseder_id " ++
                "JOIN memory_notes target ON target.id=edge.target_id " ++
                "AND target.namespace_kind=prior.namespace_kind AND target.namespace_id=prior.namespace_id",
            "DROP TABLE memory_note_supersedes",
            "DROP TABLE memory_notes",
            "ALTER TABLE memory_notes_scoped RENAME TO memory_notes",
            "ALTER TABLE memory_note_supersedes_scoped RENAME TO memory_note_supersedes",
        });
    }
    try schema.verify(tx);
    try schema.ensureIndexes(tx);

    const threads_scoped = try keyPosition(tx, "memory_threads", "namespace_kind") == 1;
    const messages_scoped = try keyPosition(tx, "memory_messages", "namespace_kind") == 1;
    if (threads_scoped != messages_scoped) return error.Schema;
    if (!threads_scoped) {
        try ddl.createScopedThreads(tx);
        try executeAll(tx, &.{
            "INSERT INTO memory_threads_scoped(namespace_kind,namespace_id,thread_id,title,metadata_json,created_at_ms,updated_at_ms) " ++
                "SELECT namespace_kind,namespace_id,thread_id,title,metadata_json,created_at_ms,updated_at_ms FROM memory_threads",
            "INSERT INTO memory_messages_scoped(namespace_kind,namespace_id,thread_id,id,role,text,at_ms) " ++
                "SELECT thread.namespace_kind,thread.namespace_id,message.thread_id,message.id,message.role,message.text,message.at_ms " ++
                "FROM memory_messages message JOIN memory_threads thread ON thread.thread_id=message.thread_id",
            "DROP TABLE memory_messages",
            "DROP TABLE memory_threads",
            "ALTER TABLE memory_threads_scoped RENAME TO memory_threads",
            "ALTER TABLE memory_messages_scoped RENAME TO memory_messages",
        });
    }
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS memory_messages_thread_order_idx " ++
        "ON memory_messages (namespace_kind, namespace_id, thread_id, at_ms, id)", &.{}, null);
}

fn recallOrder(tx: *Tx) Error!void {
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS memory_facts_recall_order_idx " ++
        "ON memory_facts (namespace_kind, namespace_id, updated_at_ms DESC, fact_key)", &.{}, null);
}

const postgres_search =
    \\search TSVECTOR GENERATED ALWAYS AS (
    \\  to_tsvector('simple', regexp_replace(normalize(regexp_replace(
    \\    normalize((record_key || ' ' || text) COLLATE "pg_c_utf8", NFD),
    \\    '[\u0300-\u036f]+', '', 'g'), NFC), '[^[:alnum:]]+', ' ', 'g'))
    \\) STORED
;

fn ftsFold(tx: *Tx) Error!void {
    if (tx.writer.client.dialect == .sqlite) return;
    const Kinds = struct {
        installed: std.EnumSet(scope.Kind) = .{},
        fn read(context: ?*anyopaque, fields: []const db.Field) Error!void {
            const kinds: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            if (fields.len != 1 or fields[0].value != .text) return error.Schema;
            const kind = std.meta.stringToEnum(scope.Kind, fields[0].value.text) orelse return error.Schema;
            kinds.installed.insert(kind);
        }
    };
    var kinds: Kinds = .{};
    _ = try tx.execute("SELECT namespace_kind FROM memory_fts_kinds", &.{}, .{ .context = &kinds, .row = Kinds.read });
    inline for ([_]scope.Kind{ .flow, .agent, .user, .global }) |kind| {
        if (kinds.installed.contains(kind)) {
            const table = "memory_fts_" ++ @tagName(kind);
            try executeAll(tx, &.{
                "ALTER TABLE " ++ table ++ " DROP COLUMN search",
                "ALTER TABLE " ++ table ++ " ADD COLUMN " ++ postgres_search,
                "CREATE INDEX IF NOT EXISTS " ++ table ++ "_search ON " ++ table ++ " USING GIN (search)",
            });
        }
    }
}

fn executeAll(tx: *Tx, statements: []const []const u8) Error!void {
    for (statements) |statement| _ = try tx.execute(statement, &.{}, null);
}

fn keyPosition(tx: *Tx, table: []const u8, name: []const u8) Error!?i64 {
    const Column = struct {
        name: []const u8,
        position: ?i64 = null,
        fn read(context: ?*anyopaque, fields: []const db.Field) Error!void {
            const column: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            if (fields.len != 2 or fields[0].value != .text or fields[1].value != .integer) return error.Schema;
            if (!std.mem.eql(u8, fields[0].value.text, column.name)) return;
            if (column.position != null or fields[1].value.integer < 0) return error.Schema;
            column.position = fields[1].value.integer;
        }
    };
    var column: Column = .{ .name = name };
    try schema.readColumns(tx, table, .{ .context = &column, .row = Column.read });
    return column.position;
}
