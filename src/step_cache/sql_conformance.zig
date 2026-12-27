//! Native conformance against a synthetic, disposable SQLite cache.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const model = @import("model.zig");
const adapter = @import("sql.zig");
const failure_conformance = @import("failure_conformance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Observed = failure_conformance.Observed;
const repeat = failure_conformance.repeat;

pub fn sqliteConformance(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var directory = std.testing.tmpDir(.{});
    defer directory.cleanup();
    var absolute: [std.fs.max_path_bytes]u8 = undefined;
    const path_len = try directory.dir.realPath(io, &absolute);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/step-cache.sqlite", .{absolute[0..path_len]}, 0);
    defer allocator.free(path);

    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var left = try sqlite.Connection.open(&library, io, path, .{ .busy_timeout_ms = 100 });
    defer close(&left);
    var right = try sqlite.Connection.open(&library, io, path, .{ .busy_timeout_ms = 100 });
    defer close(&right);
    var writer = makeWriter(left.service(), allocator, io);
    var peer = makeWriter(right.service(), allocator, io);
    const clock: model.Clock = .{ .now_fn = Fixture.now };
    const store: adapter.SqliteStore = .{ .writer = &writer, .clock = clock };
    const other: adapter.SqliteStore = .{ .writer = &peer, .clock = clock };

    // Start with the two pinned 0001 tables to exercise the additive index step.
    for (adapter.schema[0..2]) |statement| _ = try left.service().execute(allocator, io, statement, &.{}, null);
    _ = try left.service().execute(
        allocator,
        io,
        "INSERT INTO flows_step_cache_recorded VALUES ('legacy','{ \"raw\": true }','null',12,'old',0)",
        &.{},
        null,
    );
    try store.initialize();
    try other.initialize();
    var index_count: Scalar = .{};
    try writer.query(
        "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('flows_step_cache_created_at_ms','flows_step_cache_recorded_created_at_ms')",
        &.{},
        .{ .context = &index_count, .row = Scalar.read },
    );
    try std.testing.expectEqual(@as(?i64, 2), index_count.value);

    try publications(allocator, io, store.service(), other.service());
    try race(allocator, io, store.service(), other.service());
    try rebuildAndSweep(allocator, io, &store);
    try scopedRollback(allocator, io, &store, &other);
    try persistenceBoundaries(allocator, io, &store, other.service());
    try storedRows(allocator, io, store);
    try refusedWrites(allocator, io, store);
}

const Fixture = struct {
    fn now(_: ?*const anyopaque, _: Io) i64 {
        return 100;
    }

    fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
};

fn makeWriter(client: db.SqlClient, allocator: Allocator, io: Io) db.DurableWriter {
    return .{
        .client = client,
        .allocator = allocator,
        .io = io,
        .observer = .{ .context = null, .event = Fixture.observe },
        .retry = .{ .max_attempts = 8, .delay_ms = 1, .max_delay_ms = 10 },
    };
}

fn close(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("closing synthetic step-cache connection: {t}", .{err});
}

fn publications(allocator: Allocator, io: Io, left: model.CacheStore, right: model.CacheStore) !void {
    const own: model.RecordedBy = .{ .run_id = "fixture'\n🧪", .event_seq = 1 };
    var keep_key = "owned".*;
    var keep_run = "fixture'\n🧪".*;
    var keep_value = "warm".*;
    var entry: model.CacheEntry = .{
        .key_digest = &keep_key,
        .result = .{ .string = &keep_value },
        .meta = .{ .string = "recorded" },
        .created_at_ms = 50,
        .recorded_by = .{ .run_id = &keep_run, .event_seq = 1 },
    };
    try std.testing.expectEqual(model.PutResult.inserted, try left.put(allocator, io, entry));
    @memset(&keep_key, 'x');
    @memset(&keep_run, 'x');
    @memset(&keep_value, 'x');
    var detached = (try right.get(allocator, io, "owned", .{ .recorded_by = own })).?;
    defer detached.deinit();
    try std.testing.expectEqualStrings("warm", detached.value.result.string);
    try std.testing.expectEqualStrings(own.run_id, detached.value.recorded_by.run_id);

    entry.key_digest = "owned";
    entry.recorded_by = own;
    entry.result = .{ .string = "warm" };
    try std.testing.expectEqual(model.PutResult.existing_same, try right.put(allocator, io, entry));
    entry.meta = .{ .string = "contender metadata" };
    try std.testing.expectEqual(model.PutResult.conflict, try right.put(allocator, io, entry));
    entry.meta = .{ .string = "recorded" };
    entry.created_at_ms = 51;
    try std.testing.expectEqual(model.PutResult.conflict, try right.put(allocator, io, entry));
    try std.testing.expect(!try right.evict(allocator, io, "owned", .{ .if_recorded_by = .{ .run_id = own.run_id, .event_seq = 2 } }));
    try std.testing.expect(try right.evict(allocator, io, "owned", .{ .if_recorded_by = own }));
    try std.testing.expectEqual(model.PutResult.conflict, try left.put(allocator, io, entry));
    try std.testing.expect((try left.get(allocator, io, "owned", .{})) == null);
    entry.created_at_ms = 50;
    try std.testing.expectEqual(model.PutResult.inserted, try left.put(allocator, io, entry));

    // A distinct provenance records its own result even when the head has won.
    const challenger: model.RecordedBy = .{ .run_id = "challenger", .event_seq = 0 };
    entry.recorded_by = challenger;
    entry.created_at_ms = 75;
    entry.result = .{ .string = "different" };
    try std.testing.expectEqual(model.PutResult.conflict, try right.put(allocator, io, entry));
    var recorded = (try left.get(allocator, io, "owned", .{ .recorded_by = challenger })).?;
    defer recorded.deinit();
    try std.testing.expectEqualStrings("different", recorded.value.result.string);
    try std.testing.expect(try left.evict(allocator, io, "owned", .{ .if_recorded_by = own }));

    const imported: model.RecordedBy = .{ .run_id = "imported", .event_seq = 10 };
    entry.recorded_by = imported;
    entry.result = .{ .string = "head-only" };
    entry.created_at_ms = 80;
    try std.testing.expectEqual(@as(?model.PutResult, .inserted), try right.importHead(allocator, io, entry));
    try std.testing.expect((try right.get(allocator, io, "owned", .{ .recorded_by = own, .max_age_ms = 40 })) == null);
    var fallback = (try left.get(allocator, io, "owned", .{ .recorded_by = imported, .max_age_ms = 20 })).?;
    defer fallback.deinit();
    try std.testing.expectEqualStrings("head-only", fallback.value.result.string);
    try std.testing.expect(try left.evict(allocator, io, "owned", .{}));
    try std.testing.expect((try right.get(allocator, io, "owned", .{ .recorded_by = imported })) == null);
    try std.testing.expectEqualStrings("warm", detached.value.result.string);
    try std.testing.expectEqualStrings("recorded", detached.value.meta.string);
}

fn race(allocator: Allocator, io: Io, left: model.CacheStore, right: model.CacheStore) !void {
    const Contestant = struct {
        fn put(result: *model.CacheStoreError!model.PutResult, allocator_for_worker: Allocator, task_io: Io, store: model.CacheStore, label: []const u8) void {
            result.* = store.put(allocator_for_worker, task_io, .{
                .key_digest = "contended",
                .result = .{ .string = label },
                .meta = .{ .string = label },
                .created_at_ms = 80,
                .recorded_by = .{ .run_id = label, .event_seq = 0 },
            });
        }
    };
    var ours: model.CacheStoreError!model.PutResult = error.PersistenceFailed;
    var theirs: model.CacheStoreError!model.PutResult = error.PersistenceFailed;
    var workers: Io.Group = .init;
    defer workers.cancel(io);
    try workers.concurrent(io, Contestant.put, .{ &ours, allocator, io, left, "left" });
    try workers.concurrent(io, Contestant.put, .{ &theirs, allocator, io, right, "right" });
    try workers.await(io);
    const mine = try ours;
    const peer = try theirs;
    try std.testing.expect((mine == .inserted and peer == .conflict) or (mine == .conflict and peer == .inserted));
    const winner = if (mine == .inserted) "left" else "right";
    var head = (try right.get(allocator, io, "contended", .{})).?;
    defer head.deinit();
    try std.testing.expectEqualStrings(winner, head.value.result.string);
    try std.testing.expectEqualStrings(winner, head.value.recorded_by.run_id);
    try std.testing.expectEqualStrings(winner, head.value.meta.string);
    const runner_up = if (mine == .inserted) "right" else "left";
    var history = (try left.get(allocator, io, "contended", .{ .recorded_by = .{ .run_id = runner_up, .event_seq = 0 } })).?;
    defer history.deinit();
    try std.testing.expectEqualStrings(runner_up, history.value.result.string);
}

fn rebuildAndSweep(allocator: Allocator, io: Io, store: *const adapter.SqliteStore) !void {
    const legacy: model.RecordedRef = .{ .key_digest = "legacy", .recorded_by = .{ .run_id = "old", .event_seq = 0 } };
    const absent: model.RecordedRef = .{ .key_digest = "absent", .recorded_by = .{ .run_id = "old", .event_seq = 0 } };
    try std.testing.expectError(error.InvalidCache, store.rebuildHeads(allocator, io, &.{ legacy, legacy }));
    var survivor = (try store.service().get(allocator, io, "contended", .{})).?;
    defer survivor.deinit();
    try std.testing.expectEqual(@as(usize, 1), try store.rebuildHeads(allocator, io, &.{ legacy, absent }));
    var difference: Scalar = .{};
    try store.writer.query("SELECT result_json = '{ \"raw\": true }' FROM flows_step_cache WHERE key_digest='legacy'", &.{}, .{
        .context = &difference,
        .row = Scalar.read,
    });
    try std.testing.expectEqual(@as(?i64, 1), difference.value);

    const Seed = struct {
        fn run(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute(
                \\WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n < 105)
                \\INSERT INTO flows_step_cache_recorded
                \\SELECT printf('bulk-%03d',n), '1', 'null', 10,
                \\       CASE WHEN n <= 103 THEN 'keep' ELSE 'collect' END, 0 FROM ids
            , &.{}, null);
        }
    };
    try store.writer.write(.{ .context = null, .run = Seed.run });
    try std.testing.expectError(error.InvalidCache, store.service().sweepExpired(allocator, io, 50, .{
        .can_reclaim_recorded = .{ .context = null, .allowed_fn = Policy.fail },
    }));
    var before = (try store.service().get(allocator, io, "legacy", .{})).?;
    defer before.deinit();
    var policy: Policy = .{};
    try std.testing.expectEqual(@as(usize, 1), try store.service().sweepExpired(allocator, io, 50, .{
        .can_reclaim_recorded = .{ .context = &policy, .allowed_fn = Policy.collect },
    }));
    try std.testing.expectEqual(@as(usize, 2), policy.reclaimed);
    var untouched = (try store.service().get(allocator, io, "bulk-100", .{ .recorded_by = .{ .run_id = "keep", .event_seq = 0 } })).?;
    defer untouched.deinit();
    try std.testing.expect((try store.service().get(allocator, io, "bulk-105", .{
        .recorded_by = .{ .run_id = "collect", .event_seq = 0 },
    })) == null);
    var ledger = (try store.service().get(allocator, io, "legacy", .{ .recorded_by = legacy.recorded_by })).?;
    defer ledger.deinit();
    try std.testing.expect(ledger.value.result.object.get("raw").?.bool);
}

const Policy = struct {
    reclaimed: usize = 0,

    fn fail(_: ?*anyopaque, _: Io, _: model.RecordedRef) model.CacheStoreError!bool {
        return error.InvalidCache;
    }

    fn collect(context: ?*anyopaque, _: Io, entry: model.RecordedRef) model.CacheStoreError!bool {
        const policy: *Policy = @ptrCast(@alignCast(context orelse return error.Unknown));
        if (!std.mem.eql(u8, entry.recorded_by.run_id, "collect")) return false;
        policy.reclaimed += 1;
        return true;
    }
};

fn scopedRollback(allocator: Allocator, io: Io, store: *const adapter.SqliteStore, other: *const adapter.SqliteStore) !void {
    const Attempt = struct {
        store: *const adapter.SqliteStore,
        visible: bool = false,

        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const attempt: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidTransaction));
            const binding = attempt.store.inTransaction(tx) catch return error.InvalidTransaction;
            const svc = binding.service();
            const by: model.RecordedBy = .{ .run_id = "rolled", .event_seq = 0 };
            const result = svc.put(tx.writer.allocator, tx.writer.io, .{
                .key_digest = "rolled",
                .result = .{ .bool = true },
                .meta = .null,
                .created_at_ms = 100,
                .recorded_by = by,
            }) catch return error.InvalidStatement;
            if (result != .inserted) return error.InvalidStatement;
            var row = (svc.get(tx.writer.allocator, tx.writer.io, "rolled", .{ .recorded_by = by }) catch
                return error.InvalidStatement) orelse return error.InvalidStatement;
            defer row.deinit();
            attempt.visible = row.value.result.bool;
            return error.Constraint;
        }
    };
    var attempt: Attempt = .{ .store = store };
    try std.testing.expectError(error.Constraint, store.writer.write(.{ .context = &attempt, .run = Attempt.run }));
    try std.testing.expect(attempt.visible);
    try std.testing.expect((try other.service().get(allocator, io, "rolled", .{})) == null);
    try std.testing.expect((try other.service().get(allocator, io, "rolled", .{ .recorded_by = .{ .run_id = "rolled", .event_seq = 0 } })) == null);
}

fn persistenceBoundaries(allocator: Allocator, io: Io, store: *const adapter.SqliteStore, peer: model.CacheStore) !void {
    const Seed = struct {
        fn run(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            _ = try tx.execute(
                "CREATE TRIGGER reject_fixture_head BEFORE INSERT ON flows_step_cache " ++
                    "WHEN NEW.key_digest='failed-pub' BEGIN SELECT RAISE(ABORT, 'fixture rejection'); END",
                &.{},
                null,
            );
            const depth = model.maximum_json_depth + 1;
            var payload: [depth * 2 + 4]u8 = undefined;
            @memset(payload[0..depth], '[');
            @memcpy(payload[depth .. depth + 4], "null");
            @memset(payload[depth + 4 ..], ']');
            _ = try tx.execute(
                "INSERT INTO flows_step_cache_recorded VALUES ('valid-sql','true','null',0,'verified',0)",
                &.{},
                null,
            );
            _ = try tx.execute(
                "INSERT INTO flows_step_cache_recorded VALUES ('valid-sql',?1,'null',0,'too-deep',0)",
                &.{.{ .text = &payload }},
                null,
            );
        }
    };
    try store.writer.write(.{ .context = null, .run = Seed.run });
    const by: model.RecordedBy = .{ .run_id = "failed-writer", .event_seq = 0 };
    var entry: model.CacheEntry = .{
        .key_digest = "failed-pub",
        .result = .{ .integer = 7 },
        .meta = .null,
        .created_at_ms = 100,
        .recorded_by = by,
    };
    try std.testing.expectError(error.Constraint, store.service().put(allocator, io, entry));
    try std.testing.expect((try peer.get(allocator, io, entry.key_digest, .{ .recorded_by = by })) == null);

    var valid = (try peer.get(allocator, io, "valid-sql", .{ .recorded_by = .{ .run_id = "verified", .event_seq = 0 } })).?;
    defer valid.deinit();
    try std.testing.expect(valid.value.result.bool);
    try std.testing.expectError(error.DecodeFailed, peer.get(allocator, io, "valid-sql", .{
        .recorded_by = .{ .run_id = "too-deep", .event_seq = 0 },
    }));

    const reversed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"b\":2,\"a\":1}", .{});
    defer reversed.deinit();
    const ordered = try std.json.parseFromSlice(std.json.Value, allocator, "{\"a\":1,\"b\":2}", .{});
    defer ordered.deinit();
    entry.key_digest = "ordered";
    entry.result = reversed.value;
    try std.testing.expectEqual(model.PutResult.inserted, try peer.put(allocator, io, entry));
    entry.result = ordered.value;
    try std.testing.expectEqual(model.PutResult.existing_same, try store.service().put(allocator, io, entry));
}

/// Reads hand-written heads that the schema admits. The outcomes were produced
/// by the pinned SQL store at 22e35152356d4d1a9f46e8e93a26be620af7a1a6.
fn storedRows(allocator: Allocator, io: Io, base: adapter.SqliteStore) !void {
    var seen: Observed = .{};
    var store = base;
    store.failures = seen.reporter();
    const deepest = repeat("[", 128) ++ "0" ++ repeat("]", 128);
    const Row = struct { result: []const u8, meta: []const u8 = "null", run: []const u8 = "row" };
    const admitted = [_]struct { Row, []const u8 }{
        .{ .{ .result = "{\"a\":1,\"a\":2}" }, "{\"a\":2}" },
        .{ .{ .result = " { \"b\" : 1 , \"a\" : 2 } " }, "{\"a\":2,\"b\":1}" },
        .{ .{ .result = "-0" }, "0" },
        .{ .{ .result = deepest }, deepest },
    };
    for (admitted) |case| {
        try writeHead(store.writer, case[0].result, case[0].meta, case[0].run);
        var found = (try store.service().get(allocator, io, "row", .{})).?;
        defer found.deinit();
        const result = try model.encodeCanonical(allocator, found.value.result);
        defer allocator.free(result);
        try std.testing.expectEqualStrings(case[1], result);
    }
    try std.testing.expectEqual(@as(usize, 0), seen.count);

    const oversized = try allocator.alloc(u8, model.maximum_json_bytes + 1);
    defer allocator.free(oversized);
    @memset(oversized, ' ');
    oversized[oversized.len - 1] = '1';
    const refused = [_]struct { Row, []const u8 }{
        .{ .{ .result = "\"\\ud800\"", .meta = "1e400" }, "result_json contains unbounded or ill-formed text" },
        .{ .{ .result = "1", .meta = "{\"\\ud800\":1}" }, "meta_json contains an unbounded or ill-formed object key" },
        .{ .{ .result = "1e400" }, "result_json contains a non-finite number" },
        .{ .{ .result = "[" ++ deepest ++ "]" }, "result_json exceeds the maximum JSON depth of 128" },
        .{ .{ .result = "{\"" ++ repeat("a", 16 * 1024 - 1) ++ "\":1}" }, "result_json contains an unbounded or ill-formed object key" },
        .{ .{ .result = "1", .meta = oversized }, "meta_json exceeds the 4194304-byte limit" },
        .{ .{ .result = "1e400", .run = repeat("a", 1025) }, "could not decode flows_step_cache row" },
    };
    for (refused) |case| {
        try writeHead(store.writer, case[0].result, case[0].meta, case[0].run);
        try std.testing.expectError(error.DecodeFailed, store.service().get(allocator, io, "row", .{}));
        try seen.expect(.decode_failed, case[1]);
    }
}

fn writeHead(writer: *db.DurableWriter, result: []const u8, meta: []const u8, run: []const u8) !void {
    const Head = struct {
        values: [3]db.Value,

        fn replace(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const head: *const @This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            _ = try tx.execute("INSERT OR REPLACE INTO flows_step_cache VALUES ('row',?1,?2,5,?3,3)", &head.values, null);
        }
    };
    var head: Head = .{ .values = .{ .{ .text = result }, .{ .text = meta }, .{ .text = run } } };
    try writer.write(.{ .context = &head, .run = Head.replace });
}

/// A write reports one refusal, after it has rolled back.
fn refusedWrites(allocator: Allocator, io: Io, base: adapter.SqliteStore) !void {
    const Triggers = struct {
        fn run(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            // An insert that is ignored without a conflict leaves no row behind.
            inline for (.{ .{ "flows_step_cache", "lost-head" }, .{ "flows_step_cache_recorded", "lost-row" } }) |target| {
                _ = try tx.execute("CREATE TRIGGER lose_" ++ target[0] ++ " BEFORE INSERT ON " ++ target[0] ++
                    " WHEN NEW.key_digest='" ++ target[1] ++ "' BEGIN SELECT RAISE(IGNORE); END", &.{}, null);
            }
        }
    };
    try base.writer.write(.{ .context = null, .run = Triggers.run });
    var seen: Observed = .{};
    var store = base;
    store.failures = seen.reporter();
    const svc = store.service();
    var entry: model.CacheEntry = .{
        .key_digest = "failed-pub",
        .result = .null,
        .meta = .null,
        .created_at_ms = 0,
        .recorded_by = .{ .run_id = "refused", .event_seq = 0 },
    };
    try std.testing.expectError(error.Constraint, svc.put(allocator, io, entry));
    try seen.expect(.constraint, "cache persistence failed");
    entry.key_digest = "lost-head";
    try std.testing.expectError(error.Unknown, svc.put(allocator, io, entry));
    try seen.expect(.unknown, "cache entry disappeared during put");
    try std.testing.expectEqual(null, try svc.get(allocator, io, "lost-head", .{ .recorded_by = entry.recorded_by }));
    entry.key_digest = "lost-row";
    try std.testing.expectError(error.Unknown, svc.put(allocator, io, entry));
    try seen.expect(.unknown, "cache provenance disappeared during put");
    // A host policy's own refusal passes through without a report.
    try std.testing.expectError(error.InvalidCache, svc.sweepExpired(allocator, io, 0, .{
        .can_reclaim_recorded = .{ .context = null, .allowed_fn = Policy.fail },
    }));
    try std.testing.expectEqual(@as(usize, 0), seen.count);
}

const Scalar = struct {
    value: ?i64 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const scalar: *Scalar = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (scalar.value != null or fields.len != 1 or fields[0].value != .integer) return error.InvalidStatement;
        scalar.value = fields[0].value.integer;
    }
};
