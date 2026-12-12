//! Upgrade durable memory from the catalog at migration 7001.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const loader = @import("../migrations.zig");
const migrations = @import("migrations.zig");
const schema = @import("schema.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const observer: db.WriteObserver = .{ .context = null, .event = observe };

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("memory migration SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    try execute(&writer, "PRAGMA foreign_keys=ON");
    try execute(&writer, "CREATE TABLE memory_threads (thread_id TEXT PRIMARY KEY,namespace_kind TEXT NOT NULL," ++
        "namespace_id TEXT NOT NULL,title TEXT,metadata_json TEXT,created_at_ms INTEGER NOT NULL,updated_at_ms INTEGER NOT NULL)");
    try execute(&writer, "CREATE TABLE memory_messages(id TEXT PRIMARY KEY,thread_id TEXT NOT NULL REFERENCES memory_threads(thread_id)," ++
        "role TEXT NOT NULL,text TEXT NOT NULL,at_ms INTEGER NOT NULL)");
    try execute(&writer, "INSERT INTO memory_threads VALUES('before','flow','first',NULL,NULL,0,0)");
    try execute(&writer, "INSERT INTO memory_messages VALUES('old-message','before','user','old text',0)");
    try execute(&writer, "CREATE TABLE memory_facts (namespace_kind TEXT NOT NULL,namespace_id TEXT NOT NULL,fact_key TEXT NOT NULL," ++
        "value_json TEXT NOT NULL,ttl_ms INTEGER,provenance_json TEXT NOT NULL,created_at_ms INTEGER NOT NULL,updated_at_ms INTEGER NOT NULL," ++
        "PRIMARY KEY(namespace_kind,namespace_id,fact_key))");
    try execute(&writer, "INSERT INTO memory_facts VALUES('flow','first','old-fact','null',NULL,'{}',0,0)");
    try upgrade(&writer);
    try expectCount(&writer, "SELECT count(*) FROM memory_messages WHERE id='old-message' AND namespace_id='first'", 1);
    try expectCount(&writer, "SELECT count(*) FROM memory_facts WHERE fact_key='old-fact' AND tags_json IS NULL", 1);

    var native = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer native.close() catch |err| std.log.err("native note migration SQLite close: {t}", .{err});
    var adopted: db.DurableWriter = .{ .client = native.service(), .io = io, .allocator = allocator, .observer = observer };
    try adoptNative(&adopted);
}

pub fn runPostgres(allocator: Allocator, io: Io, library_path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA memory_migration_fixture", &.{}, null);
    }
    options.schema = "memory_migration_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    try upgrade(&writer);
}

fn adoptNative(writer: *db.DurableWriter) !void {
    try schema.install(writer);
    try execute(writer, "INSERT INTO memory_notes(namespace_kind,namespace_id,id,text,tags_json,provenance_json,created_at_ms) " ++
        "VALUES ('flow','first','same','first','[]','{}',1),('flow','second','same','second','[]','{}',2)");
    var initial = try migrations.run(writer.allocator, writer);
    defer initial.deinit();
    try std.testing.expectEqual(@as(usize, 6), initial.entries.len);
    try expectCount(writer, "SELECT count(*) FROM memory_notes WHERE id='same'", 2);
    try expectCount(writer, "SELECT count(*) FROM memory_messages", 0);
}

fn upgrade(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var historical = migrations.set;
    historical.migrations = historical.migrations[0..1];
    var initial = try loader.run(allocator, writer, &.{historical});
    defer initial.deinit();
    try std.testing.expectEqual(@as(usize, 1), initial.entries.len);
    try std.testing.expectEqual(@as(i32, 7001), initial.entries[0].id);
    try std.testing.expectEqualStrings("memory_initial", initial.entries[0].name);
    for ([_][]const u8{
        "INSERT INTO memory_notes(id,namespace_kind,namespace_id,text,tags_json,provenance_json,created_at_ms) VALUES " ++
            "('superseder','flow','first','étude','[]','{}',2),('target','flow','first','café','[]','{}',1)," ++
            "('foreign-target','flow','other','foreign','[]','{}',1)",
        "INSERT INTO memory_note_supersedes VALUES ('superseder','target',3),('superseder','foreign-target',4)",
        "INSERT INTO memory_threads(thread_id,namespace_kind,namespace_id,title,metadata_json,created_at_ms,updated_at_ms) " ++
            "VALUES ('thread','flow','first','title','{}',1,2)",
        "INSERT INTO memory_messages(id,thread_id,role,text,at_ms) VALUES ('message','thread','user','message body',3)",
        "CREATE INDEX memory_facts_expiry_idx ON memory_facts(updated_at_ms,ttl_ms)",
    }) |statement| try execute(writer, statement);
    if (writer.client.dialect == .postgres) {
        for ([_][]const u8{
            "CREATE TABLE memory_fts_flow(record_id TEXT NOT NULL,record_kind TEXT NOT NULL,namespace_id TEXT NOT NULL," ++
                "record_key TEXT NOT NULL,text TEXT NOT NULL,search TSVECTOR GENERATED ALWAYS AS " ++
                "(to_tsvector('simple',record_key || ' ' || text)) STORED)",
            "CREATE INDEX memory_fts_flow_search ON memory_fts_flow USING GIN (search)",
            "INSERT INTO memory_fts_kinds VALUES('flow',1)",
            "INSERT INTO memory_fts_flow(record_id,record_kind,namespace_id,record_key,text) VALUES ('target','note','first','target','café')",
        }) |statement| try execute(writer, statement);
        try expectCount(writer, "SELECT count(*) FROM memory_fts_flow WHERE search @@ to_tsquery('simple','cafe')", 0);
    }
    var migrated = try migrations.run(allocator, writer);
    defer migrated.deinit();
    const names = [_][]const u8{ "memory_indexes", "memory_fts_fold", "memory_note_lifecycle", "memory_namespace_keys", "memory_recall_order_index" };
    try std.testing.expectEqual(names.len, migrated.entries.len);
    for (migrated.entries, names, 7002..) |entry, name, id| {
        try std.testing.expectEqual(@as(i32, @intCast(id)), entry.id);
        try std.testing.expectEqualStrings(name, entry.name);
    }
    try expectCount(writer, "SELECT count(*) FROM memory_notes WHERE id='target' AND namespace_id='first' " ++
        "AND status_at_ms IS NULL AND accepted_todo IS NULL", 1);
    try expectCount(writer, "SELECT count(*) FROM memory_note_supersedes WHERE namespace_kind='flow' AND namespace_id='first' " ++
        "AND superseder_id='superseder' AND target_id='target' AND created_at_ms=3", 1);
    try expectCount(writer, "SELECT count(*) FROM memory_note_supersedes", 1);
    try expectCount(writer, "SELECT count(*) FROM memory_messages WHERE id='message' AND namespace_id='first' AND at_ms=3", 1);
    if (writer.client.dialect == .postgres) {
        try expectCount(writer, "SELECT count(*) FROM memory_fts_flow WHERE search @@ to_tsquery('simple','cafe')", 1);
    }

    for ([_][]const u8{
        "INSERT INTO memory_notes(namespace_kind,namespace_id,id,text,tags_json,provenance_json,created_at_ms) " ++
            "VALUES ('flow','second','target','second namespace','[]','{}',10)",
        "INSERT INTO memory_threads(namespace_kind,namespace_id,thread_id,created_at_ms,updated_at_ms) " ++
            "VALUES ('flow','second','thread',10,10)",
        "INSERT INTO memory_messages(namespace_kind,namespace_id,thread_id,id,role,text,at_ms) " ++
            "VALUES ('flow','second','thread','message','user','second message',10)",
    }) |statement| try execute(writer, statement);
    try expectCount(writer, "SELECT count(*) FROM memory_messages WHERE id='message' AND thread_id='thread'", 2);
    try expectCount(writer, "SELECT count(*) FROM memory_notes WHERE id='target'", 2);
    var again = try migrations.run(allocator, writer);
    defer again.deinit();
    try std.testing.expectEqual(@as(usize, 0), again.entries.len);
}

fn expectCount(writer: *db.DurableWriter, statement: []const u8, expected: i64) !void {
    const Counter = struct {
        fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const count: *?i64 = @ptrCast(@alignCast(context orelse return error.Schema));
            if (count.* != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
            count.* = fields[0].value.integer;
        }
    };
    var count: ?i64 = null;
    try writer.query(statement, &.{}, .{ .context = &count, .row = Counter.read });
    try std.testing.expectEqual(@as(?i64, expected), count);
}

fn execute(writer: *db.DurableWriter, statement: []const u8) db.DatabaseError!void {
    _ = try writer.client.execute(writer.allocator, writer.io, statement, &.{}, null);
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
