//! Upgrade durable memory from the catalog at migration 7001.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const loader = @import("../migrations.zig");
const migrations = @import("migrations.zig");
const schema = @import("schema.zig");
const facts = @import("facts.zig");
const threads = @import("threads_conformance.zig");
const recall = @import("recall_conformance.zig");
const semantic = @import("semantic_conformance.zig");
const maintenance = @import("maintenance_conformance.zig");
const fts = @import("fts.zig");
const caps = @import("../capability.zig");
const scope = @import("namespace.zig");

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
    try verifyFacts(&writer);
    try threads.verify(&writer);
    try recall.verify(&writer);
    try semantic.verify(&writer);
    try expectCount(&writer, "SELECT count(*) FROM memory_messages WHERE id='old-message' AND namespace_id='first'", 1);
    try expectCount(&writer, "SELECT count(*) FROM memory_facts WHERE namespace_kind='flow' AND namespace_id='first' " ++
        "AND fact_key='old-fact' AND tags_json IS NULL", 1);
    try maintenance.verify(&writer);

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
    try verifyFacts(&writer);
    try threads.verify(&writer);
    try recall.verify(&writer);
    try semantic.verify(&writer);
    try maintenance.verify(&writer);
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

fn verifyFacts(writer: *db.DurableWriter) !void {
    const Clock = struct {
        time: i64 = 100,

        fn now(context: ?*const anyopaque, _: Io) Io.Cancelable!i64 {
            const clock: *const @This() = @ptrCast(@alignCast(context.?));
            return clock.time;
        }

        fn authorize(_: ?*anyopaque, _: Io, _: facts.Administration.Operation) Io.Cancelable!bool {
            return true;
        }
    };
    const allocator = writer.allocator;
    var grants = try caps.CapabilitySet.fromPatterns(allocator, &.{try caps.parsePattern("memory:*:user-native-fixture")});
    defer grants.deinit();
    const authority: scope.ScopedAuthority = .{
        .namespaces = &.{.{ .kind = .user, .id = "native-fixture" }},
        .capabilities = &grants,
    };
    var clock: Clock = .{};
    var store: facts.Store = .{ .writer = writer, .authority = authority.authority(), .clock = .{ .context = &clock, .now_ms = Clock.now } };
    const namespace: scope.Input = .{ .bank = "user-native-fixture" };
    const provenance: std.json.Value = .{ .object = .empty };
    try std.testing.expectError(error.InvalidNamespace, store.listAllFacts(allocator));
    store.administration = .{ .context = null, .check = Clock.authorize };

    var attributes: std.json.Value = .{ .object = .empty };
    defer attributes.object.deinit(allocator);
    try attributes.object.put(allocator, "content", .{ .string = "préférences" });
    try attributes.object.put(allocator, "nonfinite", .{ .float = std.math.inf(f64) });
    const first: facts.PutFactInput = .{
        .namespace = namespace,
        .key = "primary",
        .value = attributes,
        .provenance = provenance,
        .tags = &.{"source:fixture"},
        .ttl_ms = 50,
    };
    try store.putFact(allocator, first);
    const identity: facts.GetFactInput = .{ .namespace = namespace, .key = "primary" };
    var saved = (try store.getFact(allocator, identity)) orelse return error.FactMissing;
    defer saved.deinit();
    try std.testing.expectEqual(@as(i64, 100), saved.value.created_at_ms);
    try std.testing.expectEqual(@as(?i64, 50), saved.value.ttl_ms);
    try std.testing.expect(saved.value.value.object.get("nonfinite").? == .null);
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"source:fixture"}), saved.value.tags.?);
    try fts.enable(writer, .user, clock.time);
    try fts.enable(writer, .user, clock.time);
    try expectCount(writer, "SELECT count(*) FROM memory_fts_user WHERE record_id='primary' AND text='préférences'", 1);

    clock.time = 150;
    try std.testing.expect((try store.getFact(allocator, identity)) == null);
    var expired = try store.listFacts(allocator, .{ .namespace = namespace });
    defer expired.deinit();
    try std.testing.expectEqual(@as(usize, 0), expired.value.len);
    var renewed = first;
    renewed.value = .{ .string = "replacement text" };
    renewed.ttl_ms = null;
    renewed.tags = null;
    try store.putFact(allocator, renewed);
    var updated = (try store.getFact(allocator, identity)) orelse return error.FactMissing;
    defer updated.deinit();
    try std.testing.expectEqual(@as(i64, 100), updated.value.created_at_ms);
    try std.testing.expectEqual(@as(i64, 150), updated.value.updated_at_ms);
    try std.testing.expect(updated.value.ttl_ms == null and updated.value.tags == null);
    try expectCount(writer, "SELECT count(*) FROM memory_fts_user WHERE record_id='primary' AND text='replacement text'", 1);
    try expectCount(writer, "SELECT count(*) FROM memory_fts_user WHERE record_id='primary'", 1);
    try execute(writer, "ALTER TABLE memory_fts_user RENAME TO broken_fixture_projection");
    renewed.value = .{ .string = "failed replacement" };
    try std.testing.expectError(error.Store, store.putFact(allocator, renewed));
    try execute(writer, "ALTER TABLE broken_fixture_projection RENAME TO memory_fts_user");
    var rolled_back = (try store.getFact(allocator, identity)) orelse return error.FactMissing;
    defer rolled_back.deinit();
    try std.testing.expectEqualStrings("replacement text", rolled_back.value.value.string);

    try store.putFact(allocator, .{ .namespace = namespace, .key = "secondary", .value = .null, .provenance = provenance });
    var exact = try store.readFacts(allocator, .{ .namespace = namespace, .prefix = "sec", .limit = 1 }, .{
        .newest_first = true,
        .keys = &.{ "primary", "secondary" },
        .after = .{ .updated_at_ms = 150, .key = "primary" },
    });
    defer exact.deinit();
    try std.testing.expectEqual(@as(usize, 1), exact.value.len);
    try std.testing.expectEqualStrings("secondary", exact.value[0].key);
    var all = try store.listAllFacts(allocator);
    defer all.deinit();
    try std.testing.expect(all.value.len >= 2);

    const insert = "INSERT INTO memory_vectors(record_kind,record_id,namespace_kind,namespace_id,embedding_model,content_digest,dimensions,vector_bytes,updated_at_ms)" ++
        " VALUES ('fact','primary','user','native-fixture','fixture-model','fixture-digest',1,";
    try execute(writer, if (writer.client.dialect == .sqlite)
        insert ++ "X'00',1)"
    else
        insert ++ "decode('00','hex'),1)");
    try std.testing.expect(try store.deleteFact(allocator, identity));
    try std.testing.expect(!try store.deleteFact(allocator, identity));
    try expectCount(writer, "SELECT count(*) FROM memory_vectors WHERE record_id='primary'", 0);
    try expectCount(writer, "SELECT count(*) FROM memory_fts_user WHERE record_id='primary'", 0);

    try execute(writer, "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<257) " ++
        "INSERT INTO memory_facts(namespace_kind,namespace_id,fact_key,value_json,ttl_ms,provenance_json,created_at_ms,updated_at_ms) " ++
        "SELECT 'user','native-fixture','expire-' || CAST(n AS TEXT),'null',1,'{}',1,1 FROM ids");
    try execute(writer, "INSERT INTO memory_fts_user(record_id,record_kind,namespace_id,record_key,text) " ++
        "SELECT fact_key,'fact',namespace_id,fact_key,'expired' FROM memory_facts WHERE fact_key LIKE 'expire-%'");
    try std.testing.expectEqual(@as(u64, 257), try store.deleteExpiredFacts());
    try std.testing.expectEqual(@as(u64, 0), try store.deleteExpiredFacts());
    try expectCount(writer, "SELECT count(*) FROM memory_fts_user WHERE record_id LIKE 'expire-%'", 0);
    try expectCount(writer, "SELECT count(*) FROM memory_facts WHERE fact_key='secondary'", 1);
}

fn execute(writer: *db.DurableWriter, statement: []const u8) db.DatabaseError!void {
    _ = try writer.client.execute(writer.allocator, writer.io, statement, &.{}, null);
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
