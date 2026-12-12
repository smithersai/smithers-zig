//! The default SQL PersistedQueue schema from Effect 4.1.1.
const std = @import("std");
const db = @import("database.zig");

pub const Error = db.DatabaseError || error{UnsupportedQueueSchema};

/// Installs or upgrades the default Effect queue and returns the number of new receipts.
pub fn initialize(writer: *db.DurableWriter) Error!u2 {
    var request: Migration = .{};
    writer.write(.{ .context = &request, .run = Migration.apply }) catch |err| {
        if (err == error.Schema and request.unsupported) return error.UnsupportedQueueSchema;
        return err;
    };
    return request.applied;
}

const Migration = struct {
    applied: u2 = 0,
    unsupported: bool = false,
    recorded: u2 = 0,

    fn apply(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const migration: *Migration = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        migration.* = .{};
        const postgres = tx.writer.client.dialect == .postgres;
        if (postgres) _ = try tx.execute(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext(pg_catalog.current_schema()), 451102)",
            &.{},
            null,
        );
        _ = try tx.execute(if (postgres) create_ledger_pg else create_ledger_sqlite, &.{}, null);
        if (postgres) _ = try tx.execute("LOCK TABLE effect_queue_migrations IN ACCESS EXCLUSIVE MODE", &.{}, null);
        _ = try tx.execute("SELECT migration_id, name FROM effect_queue_migrations ORDER BY migration_id", &.{}, .{
            .context = migration,
            .row = Migration.receive,
        });
        if (migration.recorded == 0) try migration.run(tx, 1, "create_table", if (postgres) &create_pg else &create_sqlite);
        if (migration.recorded < 2) try migration.run(tx, 2, "upgrade_schema", if (postgres) &upgrade_pg else &upgrade_sqlite);
    }

    fn receive(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
        const migration: *Migration = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 2 or row[0].value != .integer or row[1].value != .text or migration.recorded == 2) {
            migration.unsupported = true;
            return error.Schema;
        }
        const id = @as(i64, migration.recorded) + 1;
        const name = if (id == 1) "create_table" else "upgrade_schema";
        if (row[0].value.integer != id or !std.mem.eql(u8, row[1].value.text, name)) {
            migration.unsupported = true;
            return error.Schema;
        }
        migration.recorded += 1;
    }

    fn run(migration: *Migration, tx: *db.Transaction, id: i64, name: []const u8, statements: []const []const u8) db.DatabaseError!void {
        for (statements) |statement| _ = try tx.execute(statement, &.{}, null);
        const insert = if (tx.writer.client.dialect == .postgres)
            "INSERT INTO effect_queue_migrations (migration_id,name) VALUES($1,$2)"
        else
            "INSERT INTO effect_queue_migrations (migration_id,name) VALUES(?1,?2)";
        _ = try tx.execute(insert, &.{ .{ .integer = id }, .{ .text = name } }, null);
        migration.applied += 1;
    }
};

const create_ledger_sqlite =
    "CREATE TABLE IF NOT EXISTS effect_queue_migrations (" ++
    "migration_id integer PRIMARY KEY NOT NULL, created_at datetime NOT NULL DEFAULT current_timestamp," ++
    "name VARCHAR(255) NOT NULL)";

const create_ledger_pg =
    "CREATE TABLE IF NOT EXISTS effect_queue_migrations (" ++
    "migration_id integer primary key, created_at timestamp with time zone not null default now(), " ++
    "name text not null)";

const take_index_v1 = "CREATE INDEX IF NOT EXISTS idx_effect_queue_take ON effect_queue (queue_name, completed, attempts, acquired_at)";
const id_index_v1 = "CREATE UNIQUE INDEX IF NOT EXISTS idx_effect_queue_id ON effect_queue (id, queue_name)";
const update_index_v1 = "CREATE INDEX IF NOT EXISTS idx_effect_queue_update ON effect_queue (sequence, acquired_by)";
const take_index_v2 = "CREATE INDEX idx_effect_queue_take ON effect_queue(queue_name,visible_at) WHERE state='pending'";

const create_sqlite = [_][]const u8{
    "CREATE TABLE IF NOT EXISTS effect_queue (" ++
        "sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL,queue_name TEXT NOT NULL,element TEXT NOT NULL," ++
        "completed BOOLEAN NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_failure TEXT NULL,acquired_at DATETIME NULL," ++
        "acquired_by TEXT NULL,created_at DATETIME NOT NULL,updated_at DATETIME NOT NULL)",
    id_index_v1,
    take_index_v1,
    update_index_v1,
};

const create_pg = [_][]const u8{
    "CREATE TABLE IF NOT EXISTS effect_queue (" ++
        "sequence SERIAL PRIMARY KEY,id VARCHAR(36) NOT NULL,queue_name VARCHAR(100) NOT NULL,element TEXT NOT NULL," ++
        "completed BOOLEAN NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_failure TEXT NULL,acquired_at TIMESTAMP NULL," ++
        "acquired_by UUID NULL,created_at TIMESTAMP NOT NULL,updated_at TIMESTAMP NOT NULL)",
    id_index_v1,
    take_index_v1,
    update_index_v1,
};

const upgrade_sqlite = [_][]const u8{
    "DROP INDEX IF EXISTS idx_effect_queue_take",
    "CREATE TABLE effect_queue_upgrade (" ++
        "sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL,queue_name TEXT NOT NULL,element TEXT NOT NULL," ++
        "state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_failure TEXT NULL,visible_at DATETIME NOT NULL," ++
        "acquired_at DATETIME NULL,acquired_by TEXT NULL,created_at DATETIME NOT NULL,updated_at DATETIME NOT NULL)",
    "INSERT INTO effect_queue_upgrade (sequence,id,queue_name,element,state,attempts,last_failure,visible_at," ++
        "acquired_at,acquired_by,created_at,updated_at) SELECT sequence,id,queue_name,element," ++
        "CASE WHEN completed THEN 'completed' ELSE 'pending' END,attempts,last_failure,updated_at," ++
        "acquired_at,acquired_by,created_at,updated_at FROM effect_queue",
    "DROP TABLE effect_queue",
    "ALTER TABLE effect_queue_upgrade RENAME TO effect_queue",
    "CREATE UNIQUE INDEX idx_effect_queue_id ON effect_queue (id,queue_name)",
    "CREATE INDEX idx_effect_queue_update ON effect_queue (sequence,acquired_by)",
    take_index_v2,
};

const upgrade_pg = [_][]const u8{
    "DROP INDEX IF EXISTS idx_effect_queue_take",
    "ALTER TABLE effect_queue ADD COLUMN state VARCHAR(10), ADD COLUMN visible_at TIMESTAMP",
    "UPDATE effect_queue SET state = CASE WHEN completed THEN 'completed' ELSE 'pending' END, visible_at = updated_at",
    "ALTER TABLE effect_queue ALTER COLUMN sequence TYPE BIGINT, ALTER COLUMN id TYPE VARCHAR(255)," ++
        " ALTER COLUMN queue_name TYPE VARCHAR(255), ALTER COLUMN state SET NOT NULL," ++
        " ALTER COLUMN visible_at SET NOT NULL, DROP COLUMN completed",
    take_index_v2,
};
