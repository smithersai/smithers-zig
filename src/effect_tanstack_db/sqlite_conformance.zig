const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const collection = @import("collection.zig");
const schema = @import("schema.zig");
const local = @import("sqlite.zig");
const wire = @import("sqlite_wire.zig");

const Allocator = std.mem.Allocator;
const packed_tag = "{\"__tanstack_db_persisted_type__\":\"Temporal.Instant\",\"value\":\"x\"}";
const first: collection.Definition = .{ .id = "notes", .schemaVersion = 1 };
const second: collection.Definition = .{ .id = "notes", .schemaVersion = 2 };
const observer: db.WriteObserver = .{ .context = null, .event = observe };
const clock: local.Clock = .{ .context = null, .now_ms = now };
const history: local.LocalHistory = .{ .first = 1, .projector = .{ .forward = migrate } };

const Note = struct { id: []const u8, text: []const u8 };
const Notes = collection.Collection(Note);
const codec = schema.JsonCodec(Note, noteKey, validNote);

pub fn conformance(allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base: [std.fs.max_path_bytes]u8 = undefined;
    const size = try tmp.dir.realPath(io, &base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/collection.sqlite", .{base[0..size]}, 0);
    defer allocator.free(path);

    var a = try sqlite.Connection.open(&library, io, path, .{});
    defer a.close() catch |err| std.log.err("closing collection writer: {t}", .{err});
    var b = try sqlite.Connection.open(&library, io, path, .{});
    defer b.close() catch |err| std.log.err("closing collection reader: {t}", .{err});
    var writer_a: db.DurableWriter = .{ .client = a.service(), .allocator = allocator, .io = io, .observer = observer };
    var writer_b: db.DurableWriter = .{ .client = b.service(), .allocator = allocator, .io = io, .observer = observer };
    const store_a: local.Store = .{ .writer = &writer_a, .clock = clock };
    const store_b: local.Store = .{ .writer = &writer_b, .clock = clock };

    const absent = try store_a.migrateLocal(first, history);
    try std.testing.expectEqual(.absent, absent.ok.outcome);
    try expectInt(&writer_a, "SELECT count(*) FROM sqlite_master WHERE name = 'collection_registry'", 0);
    var seed = (try Notes.open(allocator, io, .{ .id = "fixture-seed" }, codec, .{}, store_a.storage())).ok;
    seed.deinit();
    try pinnedFixture(&writer_a);
    var notes = (try Notes.open(allocator, io, first, codec, .{}, store_a.storage())).ok;
    defer notes.deinit();
    try std.testing.expectEqualStrings("original", notes.get(.{ .string = "good" }).?.text);

    var stale = (try Notes.open(allocator, io, first, codec, .{}, store_b.storage())).ok;
    defer stale.deinit();
    const batch = (try notes.prepare(&.{
        .{ .update = .{ .key = .{ .string = "good" }, .value = "{\"id\":\"good\",\"text\":\"updated\"}" } },
        .{ .insert = "{\"id\":\"new\",\"text\":\"created\"}" },
        .{ .delete = .{ .string = "gone" } },
    })).ok;
    try std.testing.expectEqual(.persisted, try notes.persist(io, batch));
    try expectInt(&writer_b, "SELECT latest_row_version FROM collection_version WHERE collection_id = 'notes'", 8);
    try expectInt(&writer_b, "SELECT count(*) FROM c_cbycxwk_5 WHERE row_version = 8", 2);
    try expectInt(&writer_b, "SELECT count(*) FROM c_cbycxwk_5 WHERE key = 's:good' AND metadata = '{\"note\":true}'", 1);
    try expectInt(&writer_b, "SELECT count(*) FROM t_cbycxwk_5 WHERE key = 's:gone' AND row_version = 8 AND deleted_at = '2023-11-14T22:13:20.123Z'", 1);

    const clash = (try stale.insert(&.{
        "{\"id\":\"must-rollback\",\"text\":\"x\"}",
        "{\"id\":\"new\",\"text\":\"duplicate\"}",
    })).ok;
    const conflict = try stale.persist(io, clash);
    try std.testing.expectEqual(error.WriteConflict, conflict.failed.cause);
    try std.testing.expect(stale.get(.{ .string = "must-rollback" }) == null);
    try expectInt(&writer_a, "SELECT count(*) FROM collection_expected_keys WHERE key = 's:must-rollback'", 0);
    try expectInt(&writer_a, "SELECT count(*) FROM c_cbycxwk_5 WHERE key = 's:must-rollback'", 0);

    try execute(&writer_a, "INSERT INTO c_cbycxwk_5 VALUES ('s:bad',?,NULL,8)", &.{.{ .text = packed_tag }});
    try execute(&writer_a, "CREATE TRIGGER fixture_failure BEFORE DELETE ON c_cbycxwk_5 WHEN OLD.key = 's:bad' BEGIN SELECT RAISE(ABORT,'synthetic migration failure'); END", &.{});
    const failed = try store_b.migrateLocal(second, history);
    try std.testing.expectEqualStrings("MigrationFailed", failed.fail._tag);
    try expectInt(&writer_a, "SELECT schema_version FROM collection_registry WHERE collection_id = 'notes'", 1);
    try expectInt(&writer_a, "SELECT count(*) FROM c_cbycxwk_5 WHERE row_version = 8", 3);
    try expectInt(&writer_a, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'device_kept'", 0);
    try execute(&writer_a, "DROP TRIGGER fixture_failure", &.{});
    const migrated = (try store_b.migrateLocal(second, history)).ok;
    try std.testing.expectEqualDeep(local.MigrationReport{ .outcome = .migrated, .from = 1, .to = 2, .migrated = 1, .kept = 2 }, migrated);
    try expectInt(&writer_a, "SELECT count(*) FROM device_kept WHERE version = 1 AND kept_at = 1700000000123", 2);
    try expectInt(&writer_a, "SELECT count(*) FROM device_kept WHERE key = 's:bad' AND reason = 'unreadable' AND value = '" ++ packed_tag ++ "'", 1);
    try expectInt(&writer_a, "SELECT count(*) FROM device_kept WHERE key = 's:new' AND reason = 'key'", 1);
    try expectInt(&writer_a, "SELECT count(*) FROM collection_expected_keys WHERE collection_id = 'notes'", 1);
    try expectInt(&writer_a, "SELECT latest_row_version FROM collection_version WHERE collection_id = 'notes'", 9);
    try std.testing.expectEqual(.current, (try store_a.migrateLocal(second, history)).ok.outcome);

    const old = (try notes.insert(&.{"{\"id\":\"stale\",\"text\":\"x\"}"})).ok;
    try std.testing.expectEqual(error.SchemaVersionMismatch, (try notes.persist(io, old)).failed.cause);
    var reopened = (try Notes.open(allocator, io, second, codec, .{}, store_b.storage())).ok;
    defer reopened.deinit();
    try std.testing.expectEqualStrings("migrated", reopened.get(.{ .string = "good" }).?.text);
    try std.testing.expect(reopened.get(.{ .string = "new" }) == null);

    const fresh: collection.Definition = .{ .id = "unicode-😀", .schemaVersion = 1 };
    var another = (try Notes.open(allocator, io, fresh, codec, .{}, store_a.storage())).ok;
    defer another.deinit();
    const save = (try another.insert(&.{"{\"id\":\"q'\",\"text\":\"native\"}"})).ok;
    try std.testing.expectEqual(.persisted, try another.persist(io, save));
    try expectInt(&writer_b, "SELECT count(*) FROM c_dbj4gg2_a WHERE key = 's:q'''", 1);
    var another_reopened = (try Notes.open(allocator, io, fresh, codec, .{}, store_b.storage())).ok;
    defer another_reopened.deinit();
    try std.testing.expectEqualStrings("native", another_reopened.get(.{ .string = "q'" }).?.text);

    const zero: collection.Definition = .{ .id = "numeric-keys", .schemaVersion = 1 };
    const storage = store_a.storage();
    var initial: std.heap.ArenaAllocator = .init(allocator);
    defer initial.deinit();
    _ = try storage.load(storage.context, initial.allocator(), io, zero, .{});
    try storage.apply(storage.context, io, zero, 1, &.{
        .{ .type = .insert, .key = .{ .number = -0.0 }, .value = "{\"id\":0,\"text\":\"before\"}" },
    });
    try std.testing.expectError(error.WriteConflict, storage.apply(storage.context, io, zero, 2, &.{
        .{ .type = .insert, .key = .{ .number = 0 }, .value = "{\"id\":0,\"text\":\"duplicate\"}" },
    }));
    try storage.apply(storage.context, io, zero, 3, &.{
        .{ .type = .update, .key = .{ .number = 0 }, .value = "{\"id\":0,\"text\":\"updated\"}" },
    });
    const numbers = try storage.load(storage.context, initial.allocator(), io, zero, .{});
    try std.testing.expectEqual(@as(usize, 1), numbers.len);
    try std.testing.expectEqualStrings("{\"id\":0,\"text\":\"updated\"}", numbers[0]);
    const table = try wire.tableName(initial.allocator(), zero.id, false);
    const query = try std.fmt.allocPrint(initial.allocator(), "SELECT count(*) FROM {s} WHERE key = 'n:-0'", .{table});
    try expectInt(&writer_a, query, 1);
}

fn pinnedFixture(writer: *db.DurableWriter) !void {
    // TanStack DB 0.4.11 table names and schema, with mixed row versions.
    try execute(writer, "CREATE TABLE c_cbycxwk_5 (key TEXT PRIMARY KEY,value TEXT NOT NULL,metadata TEXT,row_version INTEGER NOT NULL)", &.{});
    try execute(writer, "CREATE TABLE t_cbycxwk_5 (key TEXT PRIMARY KEY,value TEXT,row_version INTEGER NOT NULL,deleted_at TEXT NOT NULL)", &.{});
    try execute(writer, "INSERT INTO collection_registry VALUES ('notes','c_cbycxwk_5','t_cbycxwk_5',1,0)", &.{});
    try execute(writer, "INSERT INTO collection_version VALUES ('notes',7,1,0)", &.{});
    try execute(writer, "INSERT INTO collection_expected_keys VALUES ('notes','s:good'),('notes','s:gone')", &.{});
    try execute(writer, "INSERT INTO c_cbycxwk_5 VALUES ('s:good',?, ?,7),('s:gone',?,NULL,2)", &.{
        .{ .text = "{\"id\":\"good\",\"text\":\"original\"}" },
        .{ .text = "{\"note\":true}" },
        .{ .text = "{\"id\":\"gone\",\"text\":\"old\"}" },
    });
}

fn migrate(_: ?*const anyopaque, _: Allocator, from: u32, raw: []const u8) collection.HostError!local.LocalHistory.Projection {
    if (from != 1) return .{ .keep = "decode" };
    if (std.mem.indexOf(u8, raw, "\"id\":\"good\"") != null)
        return .{ .row = .{ .key = .{ .string = "good" }, .json = "{\"id\":\"good\",\"text\":\"migrated\"}" } };
    return .{ .row = .{ .key = .{ .string = "different" }, .json = "{\"id\":\"different\",\"text\":\"changed key\"}" } };
}

fn noteKey(note: Note) schema.Key {
    return .{ .string = note.id };
}

fn validNote(_: Note) bool {
    return true;
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn now(_: ?*anyopaque, _: std.Io) i64 {
    return 1_700_000_000_123;
}

fn execute(writer: *db.DurableWriter, sql: []const u8, args: []const db.Value) !void {
    const Request = struct {
        sql: []const u8,
        args: []const db.Value,
        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const request: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            _ = try tx.execute(request.sql, request.args, null);
        }
    };
    var request: Request = .{ .sql = sql, .args = args };
    try writer.write(.{ .context = &request, .run = Request.run });
}

fn expectInt(writer: *db.DurableWriter, sql: []const u8, expected: i64) !void {
    const Query = struct {
        value: ?i64 = null,
        fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const query: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (query.value != null or fields.len != 1 or fields[0].value != .integer) return error.Schema;
            query.value = fields[0].value.integer;
        }
    };
    var query: Query = .{};
    try writer.query(sql, &.{}, .{ .context = &query, .row = Query.row });
    try std.testing.expectEqual(@as(?i64, expected), query.value);
}
