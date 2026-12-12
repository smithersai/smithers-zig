//! Tests the default Effect SQL queue on guarded SQLite and PostgreSQL fixtures.
const std = @import("std");
const db = @import("database.zig");
const postgres = @import("database_postgres.zig");
const sqlite = @import("database_sqlite.zig");
const queue = @import("effect_queue.zig");
const worker = @import("flow_queue_worker_conformance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectStrings = std.testing.expectEqualStrings;

pub fn runSqlite(allocator: Allocator, io: Io, path: []const u8) !void {
    var library = try sqlite.Library.open(path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Closing the queue's SQLite fixture failed {t}", .{err});
    var writer: db.DurableWriter = .{ .allocator = allocator, .io = io, .client = connection.service(), .observer = observer };
    try contract(&writer);
}

pub fn runPostgres(allocator: Allocator, io: Io, path: []const u8, directory: []const u8, port: u16) !void {
    var library = try postgres.Library.open(path);
    defer library.close();
    var options: postgres.Options = .{
        .socket_dir = directory,
        .port = port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
    };
    var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer setup.close();
    _ = try setup.service().execute(allocator, io, "CREATE SCHEMA effect_queue_fixture", &.{}, null);
    options.schema = "effect_queue_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .allocator = allocator, .io = io, .client = connection.service(), .observer = observer };
    try contract(&writer);
}

const observer: db.WriteObserver = .{ .context = null, .event = observe };

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn contract(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    try expectEqual(@as(u2, 2), try queue.schema.initialize(writer));
    try expectEqual(@as(u2, 0), try queue.schema.initialize(writer));
    const store: queue.Store = .{ .writer = writer, .random = .system };
    try std.testing.expectError(error.InvalidQueueItem, store.apply(allocator, .{ .offer = .{
        .queue = "main",
        .id = "bad",
        .element_json = "[",
    } }));
    try expect(try offer(store, .{ .queue = "main", .id = "item", .element_json = "{ \"value\": 1 }" }));
    try expect(!try offer(store, .{ .queue = "main", .id = "item", .element_json = "true" }));
    try expect(try offer(store, .{ .queue = "other", .id = "item", .element_json = "true" }));
    try expect(try offer(store, .{ .queue = "main", .id = "later", .element_json = "7", .delay_ms = 60_001 }));
    const options: queue.Take = .{ .queue = "main", .count = 2, .max_attempts = 2 };
    var first = try store.apply(allocator, .{ .take = options });
    defer first.deinit();
    try expectEqual(@as(usize, 1), first.outcome.taken.items.len);
    const item = first.outcome.taken.items[0];
    try expectStrings("item", item.claim.id);
    try expectStrings("{ \"value\": 1 }", item.element_json);
    try expectEqual(@as(u31, 1), item.claim.attempt);
    var renewed = try store.apply(allocator, .{ .renew = item.claim });
    defer renewed.deinit();
    try expect(renewed.outcome.renewed);
    try expect(try finish(store, item.claim, .interrupted));
    var second = try store.apply(allocator, .{ .take = options });
    defer second.deinit();
    const reclaimed = second.outcome.taken.items[0].claim;
    try expectEqual(item.claim.sequence, reclaimed.sequence);
    try expect(!std.mem.eql(u8, &item.claim.lock.bytes, &reclaimed.lock.bytes));
    try expectEqual(@as(u31, 1), reclaimed.attempt);
    try expect(!try finish(store, item.claim, .completed));
    try expect(try finish(store, reclaimed, .{ .retry = .{ .reason = "fixture transient", .delay_ms = 0 } }));
    var last = try store.apply(allocator, .{ .take = options });
    defer last.deinit();
    const attempted = last.outcome.taken.items[0].claim;
    try expectEqual(@as(u31, 2), attempted.attempt);
    try expect(try finish(store, attempted, .{ .retry = .{ .reason = "fixture attempts exhausted", .delay_ms = 0 } }));
    var none = try store.apply(allocator, .{ .take = options });
    defer none.deinit();
    try expectEqual(@as(usize, 0), none.outcome.taken.items.len);
    try exerciseRecovery(store);
    try worker.run(store);
    try exerciseLegacyUpgrade(store);
}

fn offer(store: queue.Store, item: queue.Offer) !bool {
    var receipt = try store.apply(store.writer.allocator, .{ .offer = item });
    defer receipt.deinit();
    return receipt.outcome.offered == .inserted;
}

fn finish(store: queue.Store, claim: queue.Claim, disposition: queue.Settlement) !bool {
    var receipt = try store.apply(store.writer.allocator, .{ .settle = .{ .claim = claim, .disposition = disposition } });
    defer receipt.deinit();
    return receipt.outcome.settled;
}

fn exerciseRecovery(store: queue.Store) !void {
    const allocator = store.writer.allocator;
    try expect(try offer(store, .{ .queue = "crash", .id = "final", .element_json = "null" }));
    const options: queue.Take = .{ .queue = "crash", .max_attempts = 1 };
    var claim = try store.apply(allocator, .{ .take = options });
    defer claim.deinit();
    try expectEqual(@as(usize, 1), claim.outcome.taken.items.len);
    var ignored = try store.apply(allocator, .{ .recover_exhausted = options });
    defer ignored.deinit();
    try expectEqual(@as(u64, 0), ignored.outcome.recovered);
    try update(store.writer, "UPDATE effect_queue SET acquired_at='2000-01-01 00:00:00' WHERE queue_name='crash'");
    var recovered = try store.apply(allocator, .{ .recover_exhausted = options });
    defer recovered.deinit();
    try expectEqual(@as(u64, 1), recovered.outcome.recovered);
    try expect(!try finish(store, claim.outcome.taken.items[0].claim, .completed));

    try expect(try offer(store, .{ .queue = "corrupt", .id = "fixture", .element_json = "false" }));
    try update(store.writer, "UPDATE effect_queue SET element='malformed JSON' WHERE queue_name='corrupt'");
    var corrupt = try store.apply(allocator, .{ .take = .{ .queue = "corrupt" } });
    defer corrupt.deinit();
    try expectEqual(@as(usize, 0), corrupt.outcome.taken.items.len);
    try expectEqual(@as(usize, 1), corrupt.outcome.taken.dead_lettered);
    var prune = try store.apply(allocator, .{ .prune = .{ .state = .failed, .ttl_ms = 0 } });
    defer prune.deinit();
    try expectEqual(@as(u64, 3), prune.outcome.pruned);

    var scope = store;
    try std.testing.expectError(error.Canceled, store.writer.write(.{ .context = &scope, .run = rollbackOffer }));
    try expect(try offer(store, .{ .queue = "rollback", .id = "probe", .element_json = "1" }));
}

fn update(writer: *db.DurableWriter, statement: []const u8) !void {
    try expectEqual(
        @as(u64, 1),
        try writer.client.execute(writer.allocator, writer.io, statement, &.{}, null),
    );
}

fn rollbackOffer(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const store: *const queue.Store = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    const scoped = store.inTransaction(tx) catch return error.InvalidTransaction;
    if (!(offer(scoped, .{ .queue = "rollback", .id = "probe", .element_json = "2" }) catch return error.InvalidStatement))
        return error.InvalidStatement;
    return error.Canceled;
}

fn exerciseLegacyUpgrade(store: queue.Store) !void {
    const writer = store.writer;
    // Both callers own disposable databases with a private default queue namespace.
    try writer.write(.{ .context = null, .run = installLegacy });
    try expectEqual(@as(u2, 1), try queue.schema.initialize(writer));
    try expectEqual(@as(u2, 0), try queue.schema.initialize(writer));
    var taken = try store.apply(writer.allocator, .{ .take = .{ .queue = "legacy", .count = 2 } });
    defer taken.deinit();
    try expectEqual(@as(usize, 1), taken.outcome.taken.items.len);
    const item = taken.outcome.taken.items[0];
    try expectStrings("pending", item.claim.id);
    try expectEqual(@as(i64, 2), item.claim.sequence);
    try expectEqual(@as(u31, 4), item.claim.attempt);
    try expectStrings("{ \"legacy\": true }", item.element_json);
    try expectStrings("2000-01-01 01:02:03", item.visible_at);
    try expect(try finish(store, item.claim, .completed));
}

fn installLegacy(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    const pg = tx.writer.client.dialect == .postgres;
    _ = try tx.execute("DROP TABLE effect_queue", &.{}, null);
    _ = try tx.execute("DROP TABLE effect_queue_migrations", &.{}, null);
    _ = try tx.execute(
        "CREATE TABLE effect_queue_migrations (migration_id INTEGER PRIMARY KEY, name TEXT NOT NULL," ++
            "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        &.{},
        null,
    );
    _ = try tx.execute("INSERT INTO effect_queue_migrations(migration_id,name) VALUES(1,'create_table')", &.{}, null);
    _ = try tx.execute(if (pg) legacy_pg else legacy_sqlite, &.{}, null);
    _ = try tx.execute("CREATE UNIQUE INDEX idx_effect_queue_id ON effect_queue(id,queue_name)", &.{}, null);
    _ = try tx.execute("CREATE INDEX idx_effect_queue_take ON effect_queue(queue_name,completed,attempts,acquired_at)", &.{}, null);
    _ = try tx.execute("CREATE INDEX idx_effect_queue_update ON effect_queue(sequence,acquired_by)", &.{}, null);
    _ = try tx.execute(
        "INSERT INTO effect_queue(id,queue_name,element,completed,attempts,created_at,updated_at) VALUES" ++
            "('old-done','legacy','null',TRUE,1,'2000-01-01 01:02:00','2000-01-01 01:02:01')," ++
            "('pending','legacy','{ \"legacy\": true }',FALSE,3,'2000-01-01 01:02:00','2000-01-01 01:02:03')",
        &.{},
        null,
    );
}

const legacy_pg =
    "CREATE TABLE effect_queue (sequence SERIAL PRIMARY KEY,id VARCHAR(36) NOT NULL,queue_name VARCHAR(100) NOT NULL," ++
    "element TEXT NOT NULL,completed BOOLEAN NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_failure TEXT," ++
    "acquired_at TIMESTAMP,acquired_by UUID,created_at TIMESTAMP NOT NULL,updated_at TIMESTAMP NOT NULL)";
const legacy_sqlite =
    "CREATE TABLE effect_queue (sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL,queue_name TEXT NOT NULL," ++
    "element TEXT NOT NULL,completed BOOLEAN NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,last_failure TEXT," ++
    "acquired_at DATETIME,acquired_by TEXT,created_at DATETIME NOT NULL,updated_at DATETIME NOT NULL)";
