//! Upstream triggers migrations and their Effect SQL ledger.
const std = @import("std");

const Migration = struct { name: []const u8, statements: []const []const u8 };

const migrations = [_]Migration{
    .{ .name = "triggers", .statements = &.{
        \\CREATE TABLE IF NOT EXISTS flows_triggers (
        \\  trigger_id TEXT PRIMARY KEY,
        \\  flow_id TEXT NOT NULL,
        \\  input_json TEXT NOT NULL,
        \\  cron TEXT NOT NULL,
        \\  timezone TEXT,
        \\  overlap TEXT NOT NULL CHECK (overlap IN ('skip', 'buffer-one', 'supersede')),
        \\  catch_up TEXT NOT NULL CHECK (catch_up IN ('none', 'one', 'all')),
        \\  max_catch_up INTEGER NOT NULL CHECK (max_catch_up >= 0),
        \\  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
        \\  revision INTEGER NOT NULL,
        \\  last_fired_at_ms INTEGER,
        \\  pending_at_ms INTEGER,
        \\  active_run_id TEXT
        \\)
        ,
        \\CREATE TABLE IF NOT EXISTS flows_trigger_fires (
        \\  trigger_id TEXT NOT NULL,
        \\  occurrence_at_ms INTEGER NOT NULL,
        \\  outcome TEXT,
        \\  run_id TEXT,
        \\  error TEXT,
        \\  PRIMARY KEY (trigger_id, occurrence_at_ms),
        \\  FOREIGN KEY (trigger_id) REFERENCES flows_triggers (trigger_id)
        \\)
    } },
    .{ .name = "reservation_lease", .statements = &.{
        "ALTER TABLE flows_triggers ADD COLUMN active_claimed_at_ms INTEGER",
    } },
    .{ .name = "heartbeat", .statements = &.{
        \\CREATE TABLE IF NOT EXISTS flows_scheduler_heartbeat (
        \\  host TEXT PRIMARY KEY,
        \\  ticked_at_ms INTEGER NOT NULL
        \\)
    } },
    .{ .name = "fire_run_index", .statements = &.{
        "CREATE INDEX IF NOT EXISTS flows_trigger_fires_run_id ON flows_trigger_fires (run_id)",
    } },
    .{ .name = "registered_at", .statements = &.{
        "ALTER TABLE flows_triggers ADD COLUMN registered_at_ms INTEGER",
    } },
    .{ .name = "fire_newest_index", .statements = &.{
        \\CREATE INDEX IF NOT EXISTS flows_trigger_fires_newest
        \\  ON flows_trigger_fires (occurrence_at_ms DESC, trigger_id DESC)
    } },
};

pub fn migrate(comptime db: type, writer: *db.DurableWriter) db.DatabaseError!void {
    if (writer.client.dialect != .sqlite) return error.UnsupportedBackend;
    const Transaction = struct {
        fn run(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute(
                \\CREATE TABLE IF NOT EXISTS flows_trigger_migrations (
                \\  migration_id INTEGER PRIMARY KEY NOT NULL,
                \\  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                \\  name VARCHAR(255) NOT NULL
                \\)
            , &.{}, null);
            var ledger: Ledger = .{};
            _ = try tx.execute(
                "SELECT migration_id, name FROM flows_trigger_migrations ORDER BY migration_id",
                &.{},
                .{ .context = &ledger, .row = Ledger.read },
            );
            while (ledger.applied < migrations.len) : (ledger.applied += 1) {
                const migration = migrations[ledger.applied];
                for (migration.statements) |statement| _ = try tx.execute(statement, &.{}, null);
                const count = try tx.execute(
                    "INSERT INTO flows_trigger_migrations (migration_id, name) VALUES (?1, ?2)",
                    &.{ .{ .integer = @intCast(ledger.applied + 1) }, .{ .text = migration.name } },
                    null,
                );
                if (count != 1) return error.Schema;
            }
        }

        const Ledger = struct {
            applied: usize = 0,

            fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const self: *Ledger = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                if (fields.len != 2 or fields[0].value != .integer or fields[1].value != .text) return error.Schema;
                if (self.applied >= migrations.len or fields[0].value.integer != self.applied + 1) return error.Schema;
                if (!std.mem.eql(u8, migrations[self.applied].name, fields[1].value.text)) return error.Schema;
                self.applied += 1;
            }
        };
    };
    return writer.write(.{ .context = null, .run = Transaction.run });
}
