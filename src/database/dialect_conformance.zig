//! Synthetic dual-dialect tests for the migrated run and engine trigger patterns.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const dialect = @import("../database_dialect.zig");

const Error = db.DatabaseError;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const Sql = dialect.TrustedSql;

const revision_triggers = [_]dialect.DeferredTrigger{
    .{ .table = "flows_runs", .name = "flows_runs_revision_insert" },
    .{ .table = "flows_runs", .name = "flows_runs_revision_update" },
    .{ .table = "flows_runs", .name = "flows_runs_revision_delete" },
};

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var sqlite_library = try sqlite.Library.open(sqlite_path);
    defer sqlite_library.close();
    var memory = try sqlite.Connection.open(&sqlite_library, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("fixture SQLite close failed: {s}", .{@errorName(err)});
    try contract(allocator, io, memory.service());

    var postgres_library = try postgres.Library.open(postgres_path);
    defer postgres_library.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    var admin = try postgres.Connection.open(&postgres_library, allocator, io, .system, options);
    defer admin.close();
    const control = admin.service();
    _ = try control.execute(allocator, io, "CREATE SCHEMA \"dialect primary\"", &.{}, null);
    _ = try control.execute(allocator, io, "CREATE SCHEMA \"dialect shadow\"", &.{}, null);
    options.schema = "dialect primary";
    var primary = try postgres.Connection.open(&postgres_library, allocator, io, .system, options);
    defer primary.close();
    try contract(allocator, io, primary.service());
    options.schema = "dialect shadow";
    var shadow = try postgres.Connection.open(&postgres_library, allocator, io, .system, options);
    defer shadow.close();
    var shadow_writer = writer(allocator, io, shadow.service());
    try shadow_writer.write(.{ .context = null, .run = createRevisionTable });
    var primary_writer = writer(allocator, io, primary.service());
    try primary_writer.write(.{ .context = null, .run = scopeAcrossSchemas });
    // The shadow trigger's unqualified body shares the transaction search path.
    // Its audit row lands in the primary schema when the commit fires it.
    try testing.expectEqual(@as(i64, 1), try scalar(shadow.service(), allocator, io, "SELECT count(*) FROM flows_runs WHERE id = 99"));
    try testing.expectEqual(@as(i64, 1), try scalar(primary.service(), allocator, io, "SELECT count(*) FROM revision_audit WHERE id = 99"));
    try primary_writer.write(.{ .context = null, .run = createCollision });
    try testing.expectError(error.Schema, primary_writer.write(.{ .context = null, .run = failCollision }));
}

fn contract(allocator: Allocator, io: Io, client: db.SqlClient) !void {
    var durable = writer(allocator, io, client);
    try durable.write(.{ .context = null, .run = ordinaryTriggers });
    try testing.expectEqual(@as(i64, 1), try scalar(client, allocator, io, "SELECT count(*) FROM sample"));
    try testing.expectError(error.Constraint, durable.write(.{ .context = null, .run = immutableWrite }));
    if (client.dialect == .postgres) {
        try testing.expectError(error.Schema, durable.write(.{ .context = null, .run = reuseGuardOnPinned }));
    }
    try testing.expectError(error.Constraint, durable.write(.{ .context = null, .run = guardedDelete }));
    try testing.expectEqual(@as(i64, 1), try scalar(client, allocator, io, "SELECT count(*) FROM ordinary_audit WHERE action = 'insert' AND id = 7"));
    try durable.write(.{ .context = null, .run = allowDelete });
    try testing.expectEqual(@as(i64, 0), try scalar(client, allocator, io, "SELECT count(*) FROM sample"));
    try testing.expectEqual(@as(i64, 1), try scalar(client, allocator, io, "SELECT count(*) FROM ordinary_audit WHERE action = 'delete' AND id = 7"));
    if (client.dialect == .postgres) {
        try testing.expectEqual(@as(i64, 1), try scalar(client, allocator, io,
            \\SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
            \\WHERE n.nspname = current_schema() AND p.proname = 'guard" owner_fn'
        ));
    }
    try durable.write(.{ .context = null, .run = createRevisionTable });
    try durable.write(.{ .context = null, .run = deferredOrder });
    const expected = [_]Entry{
        .{ .operation = 'I', .id = 1 }, .{ .operation = 'U', .id = 1 }, .{ .operation = 'D', .id = 1 }, .{ .operation = 'I', .id = 2 },
        .{ .operation = 'I', .id = 3 }, .{ .operation = 'I', .id = 4 }, .{ .operation = 'I', .id = 5 },
    };
    var entries: Records = .{};
    _ = try client.execute(allocator, io, "SELECT action, id FROM revision_audit ORDER BY seq", &.{}, entries.sink());
    try testing.expectEqualSlices(Entry, &expected, entries.items[0..entries.len]);

    try durable.write(.{ .context = null, .run = rejectingDeferred });
    try testing.expectError(error.Constraint, durable.write(.{ .context = null, .run = flushRejected }));
    try testing.expectEqual(@as(i64, 0), try scalar(client, allocator, io, "SELECT count(*) FROM rejected"));
    try testing.expectEqual(@as(i64, 7), try scalar(client, allocator, io, "SELECT count(*) FROM revision_audit"));
}

fn writer(allocator: Allocator, io: Io, client: db.SqlClient) db.DurableWriter {
    return .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}

fn execute(tx: *db.Transaction, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}

fn ordinaryTriggers(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE TABLE sample (id INTEGER PRIMARY KEY, identity TEXT NOT NULL, value INTEGER NOT NULL)");
    try execute(tx, "CREATE TABLE pinned (id INTEGER PRIMARY KEY)");
    try execute(tx, "CREATE TABLE ordinary_audit (action TEXT, id INTEGER)");
    try dialect.trigger(tx, .{
        .name = "sample_identity_immutable",
        .table = "sample",
        .timing = .before,
        .event = .{ .update_of = &.{"identity"} },
        .condition = Sql.both("NEW.identity IS DISTINCT FROM OLD.identity"),
        .action = .{ .reject = "fixture's 100% immutable \\ identity" },
    });
    try dialect.trigger(tx, .{
        .name = "sample_ignore",
        .table = "sample",
        .timing = .before,
        .event = .insert,
        .condition = Sql.both("NEW.value = 999 -- reserved value"),
        .action = .ignore,
    });
    try dialect.trigger(tx, .{
        .name = "guard\" owner",
        .table = "sample",
        .timing = .before,
        .event = .delete,
        .condition = Sql.both("EXISTS (SELECT 1 FROM pinned WHERE id = OLD.id)"),
        .action = .{ .reject = "fixture belongs to its run" },
    });
    try dialect.trigger(tx, .{
        .name = "sample_after_insert",
        .table = "sample",
        .timing = .after,
        .event = .insert,
        .action = .{ .body = Sql.byDialect(
            "INSERT INTO ordinary_audit VALUES ('insert', NEW.id);",
            "IF NEW.value >= 0 THEN INSERT INTO ordinary_audit VALUES ('insert', NEW.id); END IF;",
        ) },
    });
    try dialect.trigger(tx, .{
        .name = "sample_after_delete",
        .table = "sample",
        .timing = .after,
        .event = .delete,
        .action = .{ .body = Sql.both("INSERT INTO ordinary_audit VALUES ('delete', OLD.id);") },
    });
    try dialect.setTriggerMode(tx, &.{.{ .table = "sample", .name = "sample_after_insert" }}, .immediate);
    try dialect.flushDeferredTriggers(tx, &.{.{ .table = "missing", .name = "missing" }});
    try dialect.flushDeferredTriggers(tx, &.{});
    try execute(tx, "INSERT INTO sample VALUES (7, 'fixture', 1)");
    try execute(tx, "INSERT INTO sample VALUES (8, 'ignored', 999)");
    try execute(tx, "INSERT INTO pinned VALUES (7)");
    try execute(tx, "UPDATE sample SET value = 2 WHERE id = 7");
}

fn immutableWrite(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    return execute(tx, "UPDATE sample SET identity = 'changed' WHERE id = 7");
}

fn guardedDelete(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    return execute(tx, "DELETE FROM sample WHERE id = 7");
}

fn reuseGuardOnPinned(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try dialect.trigger(tx, .{
        .name = "guard\" owner",
        .table = "pinned",
        .timing = .before,
        .event = .delete,
        .action = .ignore,
    });
}

fn allowDelete(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try dialect.dropTrigger(tx, "guard\" owner", "sample");
    try dialect.trigger(tx, .{
        .name = "guard\" owner",
        .table = "sample",
        .timing = .before,
        .event = .delete,
        .condition = Sql.both("OLD.id <> 7"),
        .action = .{ .reject = "only fixture 7 may be removed" },
    });
    try guardedDelete(null, tx);
    try dialect.dropTrigger(tx, "guard\" owner", "sample");
}

fn createRevisionTable(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE TABLE flows_runs (id INTEGER PRIMARY KEY)");
    try execute(tx, switch (tx.writer.client.dialect) {
        .sqlite => "CREATE TABLE revision_audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, id INTEGER)",
        .postgres => "CREATE TABLE revision_audit (seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, action TEXT, id INTEGER)",
    });
    const operations = [_]dialect.RowOperation{ .insert, .update, .delete };
    var deferred: [revision_triggers.len]dialect.DeferredInstall = undefined;
    inline for (operations, revision_triggers, 0..) |operation, target, index| {
        const action = switch (operation) {
            .insert => "I",
            .update => "U",
            .delete => "D",
        };
        const row = if (operation == .delete) "OLD" else "NEW";
        try dialect.trigger(tx, .{
            .name = target.name,
            .table = target.table,
            .timing = .after,
            .event = switch (operation) {
                .insert => .insert,
                .update => .update,
                .delete => .delete,
            },
            .action = .{ .body = Sql.both("INSERT INTO revision_audit (action,id) VALUES ('" ++ action ++ "', " ++ row ++ ".id);") },
        });
        deferred[index] = .{ .trigger = target, .operation = operation };
    }
    try dialect.deferExistingTriggers(tx, &deferred);
}

fn deferredOrder(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    const pg = tx.writer.client.dialect == .postgres;
    try execute(tx, "INSERT INTO flows_runs VALUES (1)");
    try execute(tx, "UPDATE flows_runs SET id = 1 WHERE id = 1");
    try execute(tx, "DELETE FROM flows_runs WHERE id = 1");
    try execute(tx, "INSERT INTO flows_runs VALUES (2)");
    try requireCount(tx, "revision_audit", if (pg) 0 else 4);
    try dialect.flushDeferredTriggers(tx, &revision_triggers);
    try requireCount(tx, "revision_audit", 4);
    try execute(tx, "INSERT INTO flows_runs VALUES (3)");
    try requireCount(tx, "revision_audit", if (pg) 4 else 5);
    try dialect.setTriggerMode(tx, &revision_triggers, .immediate);
    try requireCount(tx, "revision_audit", 5);
    try execute(tx, "INSERT INTO flows_runs VALUES (4)");
    try requireCount(tx, "revision_audit", 6);
    try dialect.setTriggerMode(tx, &revision_triggers, .deferred);
    try execute(tx, "INSERT INTO flows_runs VALUES (5)");
    try requireCount(tx, "revision_audit", if (pg) 6 else 7);
}

const rejecting = dialect.DeferredTrigger{ .table = "rejected", .name = "reject_fixture" };

fn rejectingDeferred(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE TABLE rejected (id INTEGER)");
    try dialect.trigger(tx, .{
        .table = rejecting.table,
        .name = rejecting.name,
        .timing = .after,
        .event = .insert,
        .action = .{ .reject = "fixture refused insertion" },
    });
    try dialect.deferExistingTriggers(tx, &.{.{ .trigger = rejecting, .operation = .insert }});
}

fn flushRejected(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "INSERT INTO revision_audit (action,id) VALUES ('I',90)");
    try execute(tx, "INSERT INTO rejected VALUES (90)");
    try dialect.flushDeferredTriggers(tx, &.{rejecting});
    return error.UnknownDatabaseFailure;
}

fn scopeAcrossSchemas(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_runs VALUES (98)");
    try execute(tx, "INSERT INTO \"dialect shadow\".flows_runs VALUES (99)");
    try dialect.flushDeferredTriggers(tx, &revision_triggers);
    try requireCount(tx, "revision_audit", 8);
    try requireCount(tx, "\"dialect shadow\".revision_audit", 0);
}

fn createCollision(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try execute(tx, "CREATE TABLE other_runs (id INTEGER PRIMARY KEY)");
    try execute(tx,
        \\CREATE CONSTRAINT TRIGGER flows_runs_revision_insert AFTER INSERT ON other_runs
        \\DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION flows_runs_revision_insert_fn()
    );
}

fn failCollision(_: ?*anyopaque, tx: *db.Transaction) Error!void {
    try dialect.flushDeferredTriggers(tx, &revision_triggers);
}

fn requireCount(tx: *db.Transaction, comptime table: []const u8, wanted: i64) Error!void {
    var value: i64 = -1;
    _ = try tx.execute("SELECT count(*) FROM " ++ table, &.{}, .{ .context = &value, .row = count });
    if (value != wanted) return error.UnknownDatabaseFailure;
}

fn scalar(client: db.SqlClient, allocator: Allocator, io: Io, sql: []const u8) Error!i64 {
    var value: i64 = -1;
    _ = try client.execute(allocator, io, sql, &.{}, .{ .context = &value, .row = count });
    return value;
}

fn count(context: ?*anyopaque, row: []const db.Field) Error!void {
    if (row.len != 1 or row[0].value != .integer) return error.Schema;
    const value: *i64 = @ptrCast(@alignCast(context orelse return error.Schema));
    value.* = row[0].value.integer;
}

const Entry = struct { operation: u8, id: i64 };
const Records = struct {
    items: [16]Entry = undefined,
    len: usize = 0,

    fn sink(records: *Records) db.RowSink {
        return .{ .context = records, .row = row };
    }

    fn row(context: ?*anyopaque, fields: []const db.Field) Error!void {
        const records: *Records = @ptrCast(@alignCast(context orelse return error.Schema));
        if (records.len == records.items.len or fields.len != 2 or fields[0].value != .text or
            fields[0].value.text.len != 1 or fields[1].value != .integer) return error.Schema;
        records.items[records.len] = .{ .operation = fields[0].value.text[0], .id = fields[1].value.integer };
        records.len += 1;
    }
};
