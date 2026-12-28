const std = @import("std");
const smithers = @import("smithers");
const db = smithers.database;
const sqlite = smithers.sqlite;
const lib = @import("sqlite_options").path;

test "SQLite workspace opens reject legacy files and retry contended WAL conversion" {
    try sqlite.workspace.testing.run(std.testing.allocator, std.testing.io, lib);
}

test "Score observations migrate and commit idempotent claims on SQLite" {
    try smithers.scorers.ScoreStore.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "Effect SQL queue fences claims and preserves retry and delayed delivery on SQLite" {
    try smithers.effect_queue.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "indexed step cache preserves immutable provenance across SQLite writers and rollback" {
    try smithers.step_cache.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "Cloudflare routing holds one read snapshot across concurrent SQLite commits" {
    try smithers.platform_cloudflare.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "headless sh reads the pinned Hub schema and scopes sandbox visibility" {
    try smithers.sh_headless.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "attempt lifecycle and owner fencing share the SQLite write transaction" {
    try smithers.attempt_store.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "time travel reserves, reclaims, and fences durable fork intents" {
    try smithers.time_travel.testing.sqliteStoreConformance(std.testing.allocator, std.testing.io, lib);
}

test "rewind audit quarantine and compensation receipts are atomic and fenced" {
    try smithers.time_travel.testing.sqliteRewindConformance(std.testing.allocator, std.testing.io, lib);
}

test "rewind archives the fenced journal suffix in the caller transaction" {
    try smithers.time_travel.testing.sqliteArchiveConformance(std.testing.allocator, std.testing.io, lib);
}

test "rewind quarantine fences native run claims in the audit transaction" {
    try smithers.time_travel.testing.sqliteNativeQuarantineConformance(std.testing.allocator, std.testing.io, lib);
}

test "native SQLite trigger registration and claims are fenced across connections" {
    try smithers.triggers.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "native runtime publishes state through the same row that fences run ownership" {
    try smithers.claimed_runtime.testing.sqliteClaimedRuntimeConformance(std.testing.allocator, std.testing.io, lib);
}

test "upstream run-store ownership and journal transitions share SQLite transactions" {
    try smithers.run_store_upstream.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "upstream engine linked-child admission shares its SQLite provenance transaction" {
    try smithers.engine_store_upstream.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "Electric commits eager rows and wake cursors together on SQLite" {
    try smithers.effect_electric.sqlite_testing.conformance(std.testing.allocator, std.testing.io, lib);
}

test "control authorizes native SQLite run pages and binds pagination to the principal" {
    try smithers.control.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "control cancel atomically records authenticated requests and rolls back journal failures" {
    try smithers.control.testing.sqliteCancelConformance(std.testing.allocator, std.testing.io, lib);
}

test "control observes execution ancestry and tombstones within one migrated SQLite snapshot" {
    try smithers.control.testing.sqliteExecutionConformance(std.testing.allocator, std.testing.io, lib);
}

test "notification queue admission, cutoff and promotions stay atomic across SQLite connections" {
    try smithers.notifications.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "browser SQLite leader commits data and replay receipts together across failover" {
    try smithers.platform_browser.testing.sqliteLeaderConformance(std.testing.allocator, std.testing.io, lib);
}

test "hosted action cache reopens isolated native namespaces after atomic installation" {
    try smithers.artifacts.testing.hostedCacheSqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "D1 action cache preserves first publication and fences deletion across SQLite connections" {
    try smithers.artifacts.testing.d1SqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "SQLite journal atomically fences writes, compacts and follows across connections" {
    try smithers.journal.sqlite_testing.conformance(std.testing.allocator, std.testing.io, lib);
}

test "upstream SQLite journal validates fenced appends and checkpoint-aware cursor pages" {
    try smithers.journal_upstream_store.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "upstream SQLite journal preserves deferred and lossy commit boundaries" {
    try smithers.journal_upstream_store.deferred_testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native engine journal projects one authorized root into a separate Control catalog" {
    try smithers.journal.engine_projection.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native engine supervisor fences root terminal order and recovers across lost receipts" {
    try smithers.journal.engine_supervisor.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "authorized engine graph projection verifies descendant generation and continuation order" {
    try smithers.journal.engine_projection_graph.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native graph supervision releases a root separately from its detached children" {
    try smithers.journal.engine_supervisor_graph.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native supervisor discovers accepted roots across pinned Control and engine databases" {
    try smithers.journal.engine_supervisor_recovery.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native Chain journal publication confirms immutable scoped evidence on SQLite" {
    try smithers.chain.journal_projection.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native Chain outbox verifies the published prefix before reclaiming on SQLite" {
    try smithers.chain.outbox.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native Chain steering recovers exact authorized queue promotions on SQLite" {
    try smithers.chain.steering.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native Harness compaction replays authorized summaries and settlement on SQLite" {
    try smithers.harness.compaction_driver.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native flow composition reopens durable storage and resumes with pinned plans and ownership" {
    try smithers.flows.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "hosted Pins shard sequences v2 receipts, compacts, and resumes backfill over SQLite" {
    try smithers.mvp.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "SQLite notes enforce namespace boundaries and atomic supersession" {
    try smithers.memory.testing.sqliteConformance(std.testing.allocator, std.testing.io, lib);
}

test "SQLite memory schema refuses unsafe legacy namespace keys atomically" {
    try smithers.memory.testing.sqliteSchemaConformance(std.testing.allocator, std.testing.io, lib);
}

test "SQLite memory migrations retain historical scoped data and publish one ladder" {
    try smithers.memory.migrations.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "SQLite binds text, empty blobs, and NULL distinctly" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var library = try sqlite.Library.open(lib);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch @panic("closing the test SQLite connection failed");
    const client = connection.service();
    _ = try client.execute(allocator, io, "CREATE TABLE t (id INTEGER PRIMARY KEY, s TEXT, b BLOB, n INTEGER)", &.{}, null);
    try std.testing.expectEqual(@as(u64, 1), try client.execute(allocator, io, "INSERT INTO t VALUES (1, ?1, ?2, ?3)", &.{
        .{ .text = "東京\x00field" },
        .{ .blob = &.{} },
        .null,
    }, null));
    const Reader = struct {
        rows: usize = 0,

        fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (fields.len != 3) return error.InvalidStatement;
            if (fields[0].value != .text or !std.mem.eql(u8, fields[0].value.text, "東京\x00field")) return error.InvalidStatement;
            if (fields[1].value != .blob or fields[1].value.blob.len != 0) return error.InvalidStatement;
            if (fields[2].value != .null) return error.InvalidStatement;
            self.rows += 1;
        }
    };
    var reader: Reader = .{};
    const sink: db.RowSink = .{ .context = &reader, .row = Reader.read };
    try std.testing.expectEqual(@as(u64, 0), try client.execute(allocator, io, "SELECT s, b, n FROM t", &.{}, sink));
    try std.testing.expectEqual(@as(usize, 1), reader.rows);
    try std.testing.expectError(error.Constraint, client.execute(allocator, io, "INSERT INTO t (id) VALUES (1)", &.{}, null));
    try std.testing.expectError(error.Schema, client.execute(allocator, io, "SELECT * FROM missing", &.{}, null));
    try std.testing.expectError(error.InvalidStatement, client.execute(allocator, io, "SELECT 1; SELECT 2", &.{}, null));
}

test "a caught savepoint failure leaves parent writes and discards the savepoint publication" {
    const Harness = struct {
        publishes: u32 = 0,
        undos: u32 = 0,

        fn event(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

        fn outer(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute("INSERT INTO t VALUES (10)", &.{}, null);
            tx.savepoint(.{ .context = context, .run = inner }) catch |err| {
                if (err != error.Constraint) return err;
            };
            try tx.afterCommit(.{ .context = context, .run = publish });
        }

        fn inner(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute("INSERT INTO t VALUES (20)", &.{}, null);
            try tx.afterCommit(.{ .context = context, .run = publish });
            try tx.afterRollback(.{ .context = context, .run = undo });
            _ = try tx.execute("INSERT INTO t VALUES (10)", &.{}, null);
        }

        fn publish(context: ?*anyopaque, _: std.Io) db.DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.publishes += 1;
        }

        fn undo(context: ?*anyopaque, _: std.Io) db.DatabaseError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.undos += 1;
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var library = try sqlite.Library.open(lib);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch @panic("closing the test SQLite connection failed");
    const client = connection.service();
    _ = try client.execute(allocator, io, "CREATE TABLE t (id INTEGER PRIMARY KEY)", &.{}, null);
    var harness: Harness = .{};
    var writer: db.DurableWriter = .{
        .client = client,
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Harness.event },
    };
    try writer.write(.{ .context = &harness, .run = Harness.outer });
    try std.testing.expectEqual(@as(u32, 1), harness.publishes);
    try std.testing.expectEqual(@as(u32, 1), harness.undos);
    try std.testing.expectEqual(@as(u64, 1), try client.execute(allocator, io, "DELETE FROM t WHERE id = 10", &.{}, null));
    try std.testing.expectEqual(@as(u64, 0), try client.execute(allocator, io, "DELETE FROM t WHERE id = 20", &.{}, null));
}

test "SQLite store shares revision fences across database connections" {
    const Observe = struct {
        fn event(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const path_len = try tmp.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/store.sqlite", .{path[0..path_len]}, 0);
    defer allocator.free(filename);
    var library = try sqlite.Library.open(lib);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, filename, .{});
    defer first.close() catch @panic("closing the first test SQLite connection failed");
    var second = try sqlite.Connection.open(&library, io, filename, .{});
    defer second.close() catch @panic("closing the second test SQLite connection failed");
    const observe: db.WriteObserver = .{ .context = null, .event = Observe.event };
    var writer_a: db.DurableWriter = .{ .client = first.service(), .io = io, .allocator = allocator, .observer = observe };
    var writer_b: db.DurableWriter = .{ .client = second.service(), .io = io, .allocator = allocator, .observer = observe };
    const a: smithers.engine_store_sql.SqlStore = .{ .writer = &writer_a };
    const b: smithers.engine_store_sql.SqlStore = .{ .writer = &writer_b };
    try a.initialize();
    try std.testing.expect(try b.service().load(allocator, io, "db-run") == null);
    try std.testing.expectEqual(@as(u64, 1), try a.service().commit(allocator, io, "db-run", null, "first"));
    try std.testing.expectError(error.RevisionConflict, b.service().commit(allocator, io, "db-run", null, "wrong"));
    try std.testing.expectEqual(@as(u64, 2), try b.service().commit(allocator, io, "db-run", 1, "second"));
    try std.testing.expectError(error.RevisionConflict, a.service().commit(allocator, io, "db-run", 1, "stale"));
    var snapshot = (try a.service().load(allocator, io, "db-run")).?;
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 2), snapshot.revision);
    try std.testing.expectEqualStrings("second", snapshot.bytes);
}

test "SQLite migration ledger admits lower-block appends and retains previous names" {
    const Harness = struct {
        fn event(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

        fn base(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute("CREATE TABLE records (name TEXT NOT NULL)", &.{}, null);
        }

        fn add(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute("INSERT INTO records VALUES ('added')", &.{}, null);
        }
    };
    const m = smithers.migrations;
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var library = try sqlite.Library.open(lib);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch @panic("closing the migration test connection failed");
    var writer: db.DurableWriter = .{
        .client = connection.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Harness.event },
    };
    const base: db.Body = .{ .context = null, .run = Harness.base };
    const add: db.Body = .{ .context = null, .run = Harness.add };
    const high: m.MigrationSet = .{ .namespace = "audit", .id_offset = 2000, .migrations = &.{.{ .key = "01_seed", .body = add }} };
    var first = try m.run(allocator, &writer, &.{
        high,
        .{ .namespace = "base", .id_offset = 0, .migrations = &.{.{ .key = "00_init", .body = base }} },
    });
    defer first.deinit();
    try std.testing.expectEqual(@as(usize, 2), first.entries.len);
    try std.testing.expectEqual(@as(i32, 0), first.entries[0].id);
    try std.testing.expectEqual(@as(i32, 2001), first.entries[1].id);
    const renamed: m.Migration = .{ .key = "00_create", .body = base, .previous_names = &.{"init"} };
    const updated: m.MigrationSet = .{
        .namespace = "base",
        .id_offset = 0,
        .migrations = &.{ renamed, .{ .key = "01_sample", .body = add } },
    };
    var appended = try m.run(allocator, &writer, &.{ updated, high });
    defer appended.deinit();
    try std.testing.expectEqual(@as(usize, 1), appended.entries.len);
    try std.testing.expectEqualStrings("base_sample", appended.entries[0].name);
    var replayed = try m.run(allocator, &writer, &.{ updated, high });
    defer replayed.deinit();
    try std.testing.expectEqual(@as(usize, 0), replayed.entries.len);
    try std.testing.expectError(error.SkippedMigration, m.run(allocator, &writer, &.{
        .{ .namespace = "missing", .id_offset = 1000, .migrations = &.{.{ .key = "1_seed", .body = add }} },
    }));
    try std.testing.expectError(error.NameMismatch, m.run(allocator, &writer, &.{
        .{ .namespace = "base", .id_offset = 0, .migrations = &.{.{ .key = "00_replaced", .body = add }} },
    }));
}

test "native authenticated flow proxy joins, scopes and durably requests cancellation" {
    try smithers.flows.testing.proxyConformance(std.testing.allocator, std.testing.io, lib);
}

test "local TanStack SQLite receipts and migrations commit on the pinned schema" {
    try smithers.effect_tanstack_db.sqlite_testing.conformance(std.testing.allocator, std.testing.io, lib);
}

test "continuous trigger hosts fence leases and resume durable checkpoints across SQLite connections" {
    try smithers.triggers.testing.sqliteHostConformance(std.testing.allocator, std.testing.io, lib);
}

test "Cloudflare routing persists scoped writes and receipts across SQLite connections" {
    try smithers.platform_cloudflare.testing.sqliteWriterConformance(std.testing.allocator, std.testing.io, lib);
}

test "Cloudflare typed signals and answers commit scoped inbox receipts before waking" {
    try smithers.platform_cloudflare.testing.sqliteInboxConformance(std.testing.allocator, std.testing.io, lib);
}

test "Cloudflare SQLite alarm state replays expired leases and fences stale deliveries" {
    try smithers.platform_cloudflare.testing.sqliteAlarmConformance(std.testing.allocator, std.testing.io, lib);
}

test "disaster recovery fences every pre-backup SQLite owner without deleting attempts" {
    try smithers.engine_store_upstream.disaster_recovery.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "disaster recovery captures, verifies and fences a real SQLite snapshot and artifact" {
    try smithers.engine_store_upstream.disaster_recovery.testing.runBackup(std.testing.allocator, std.testing.io, lib);
}

test "native parked wake delivery uses committed SQLite state" {
    try smithers.engine_store_upstream.wake_parked.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "terminal children repair parked parent wakes from committed SQLite evidence" {
    try smithers.engine_store_upstream.wake_parent_delivery.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native retention previews and deletes terminal SQLite histories child first" {
    try smithers.engine_store_upstream.retention.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "cross-store SQLite execution roots preserve live ancestors and validate their identities" {
    try smithers.engine_store_upstream.execution_snapshot_roots.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native artifact collection preserves marked SQLite roots and the backup lease" {
    try smithers.engine_store_upstream.artifact_gc.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native SQLite execution facts and lineage cancellation share the durable journal transaction" {
    try smithers.engine_store_upstream.execution_facts.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "annotated SQLite steps and cache hits persist invocation and settlement facts" {
    try smithers.engine_store_upstream.action_facts.testing.runSqlite(std.testing.allocator, std.testing.io, lib);
}

test "native whole-tree snapshots agree with the mediated transcript and reject unsafe entries" {
    var scratch = std.testing.tmpDir(.{});
    defer scratch.cleanup();
    try smithers.engine_store_upstream.step_boundary_tree.testing.verify(std.testing.allocator, std.testing.io, scratch.dir);
}
