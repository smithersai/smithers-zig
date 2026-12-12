//! Physical checks of the explicit retention pass in isolated ledgers.
const std = @import("std");
const db = @import("../database.zig");
const dialect = @import("../database_dialect.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const migrations = @import("migrations.zig");
const step_cache = @import("step_cache_fold.zig");
const native = @import("retention.zig");
const journal = @import("../journal.zig");
const entries = @import("../journal_upstream_store.zig");
const ownership = @import("../run_store_upstream.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const observer: db.WriteObserver = .{ .context = null, .event = observe };
const flow_state = "'{\"version\":1,\"flowName\":\"RetentionFixture\",\"payload\":null}'";

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("retention fixture SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    _ = try exec(&writer, "PRAGMA foreign_keys=ON");
    try verify(&writer);
}

pub fn runPostgres(allocator: Allocator, io: Io, path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA retention_fixture", &.{}, null);
    }
    options.schema = "retention_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    try verify(&writer);
}

fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var migrated = try migrations.run(allocator, writer, .{ .additional_sets = &.{step_cache.migrations} });
    defer migrated.deinit();
    for ([_][]const u8{
        "INSERT INTO flows_runs(run_id,status,created_at_ms,finished_at_ms,parent_run_id,state_json) VALUES " ++
            "('lineage-root','completed',1,2,NULL," ++ flow_state ++ ")," ++
            "('lineage-middle','completed',2,3,'lineage-root'," ++ flow_state ++ ")," ++
            "('lineage-leaf','completed',3,4,'lineage-middle'," ++ flow_state ++ ")," ++
            "('live-root','pending',1,NULL,NULL," ++ flow_state ++ ")," ++
            "('live-descendant-root','completed',1,2,NULL," ++ flow_state ++ ")," ++
            "('live-descendant','pending',1,NULL,'live-descendant-root'," ++ flow_state ++ ")," ++
            "('fork-held','completed',1,2,NULL," ++ flow_state ++ ")," ++
            "('cutoff','completed',1,20,NULL," ++ flow_state ++ ")",
        "INSERT INTO flows_run_parents(child_id,parent_id,seq) VALUES ('fork-held','live-root',1)",
        "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,meta_json) " ++
            "VALUES('lineage-leaf','retention-fixture-key',1,'succeeded',3,'{}')",
    }) |sql| _ = try exec(writer, sql);
    const journal_store: entries.Store = .{ .writer = writer, .consensus = .sql };
    const journal_services: entries.AppendServices = .{
        .clock = .{ .context = null, .now = journalNow },
        .redactor = .structural,
        .digest = .standard,
    };
    const companion = try journal.companionRunId(allocator, .standard, "run-store", "lineage-leaf");
    defer allocator.free(companion);
    for ([_][]const u8{ "lineage-leaf", companion }) |id| {
        _ = try journal_store.append(allocator, .{ .run_id = id, .source_id = "retention-fixture", .source_seq = 0, .event_type = "retention.test", .payload = .null }, .unfenced, journal_services);
    }
    var after: After = .{ .writer = writer, .companion = companion };
    const store: native.Store = .{ .writer = writer, .digest = .standard, .clock = .{ .context = null, .now_ms = now }, .retirement = .{ .context = &after, .forget = After.record } };
    var pins = try store.eligible(allocator, .{ .older_than_ms = 20, .pins = &.{"lineage-leaf"} });
    defer pins.deinit();
    try testing.expectEqual(@as(usize, 0), pins.value.len);
    var prefix = try store.collect(allocator, .{ .older_than_ms = 20, .limit = 1, .dry_run = true });
    defer prefix.deinit();
    try testing.expectEqualDeep(@as([]const []const u8, &.{"lineage-leaf"}), prefix.value.runs);
    try testing.expectEqual(@as(usize, 0), prefix.value.deleted.len);
    var preview = try store.retain(allocator, .{ .older_than_ms = 0, .limit = 4, .dry_run = true });
    defer preview.deinit();
    try testing.expectEqual(@as(u64, 1), preview.value.attempts);
    try testing.expectEqual(@as(u64, 2), preview.value.journal_entries);
    try testing.expectEqualDeep(@as([]const []const u8, &.{"live-descendant-root"}), preview.value.retained_for_live_descendants);
    try testing.expectEqualDeep(@as([]const []const u8, &.{"fork-held"}), preview.value.retained_for_live_ancestors);
    try testing.expectEqual(@as(usize, 0), after.calls);

    try writer.write(.{ .context = null, .run = denyDeletion });
    try testing.expectError(error.DeleteFailed, store.collect(allocator, .{ .older_than_ms = 20, .limit = 1 }));
    try testing.expectEqual(@as(usize, 0), after.calls);
    var saved = try journal_store.entries(allocator, .{ .run_id = companion, .limit = 8 }, null);
    defer saved.deinit();
    try testing.expectEqual(@as(usize, 1), saved.entries.len);
    try writer.write(.{ .context = null, .run = enableDeletion });
    var first = try store.collect(allocator, .{ .older_than_ms = 20, .limit = 1 });
    defer first.deinit();
    try testing.expectEqualDeep(prefix.value.runs, first.value.runs);
    try testing.expectEqual(@as(usize, 1), after.calls);

    var rest = try store.collect(allocator, .{ .older_than_ms = 20 });
    defer rest.deinit();
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "lineage-root", "lineage-middle" }), rest.value.runs);
    try testing.expectEqual(@as(usize, 2), after.calls);
    var empty = try store.collect(allocator, .{ .older_than_ms = 20, .limit = -1 });
    defer empty.deinit();
    try testing.expectEqual(@as(usize, 0), empty.value.runs.len);
    var inclusive = try store.retain(allocator, .{ .older_than_ms = 0 });
    defer inclusive.deinit();
    try testing.expectEqualDeep(@as([]const []const u8, &.{"cutoff"}), inclusive.value.run_ids);

    _ = try exec(writer, "INSERT INTO flows_runs(run_id,status,created_at_ms,finished_at_ms,parent_run_id,lineage_id,round_ordinal,state_json) VALUES " ++
        "('prune-anchor','completed',30,31,NULL,'prune-anchor',0," ++ flow_state ++ ")," ++
        "('prune-pinned','completed',31,32,'prune-anchor','prune-anchor',1," ++ flow_state ++ ")," ++
        "('prune-old','completed',32,33,'prune-pinned','prune-anchor',2," ++ flow_state ++ ")," ++
        "('prune-tip','pending',33,NULL,'prune-old','prune-anchor',3," ++ flow_state ++ ")");
    _ = try exec(writer, "INSERT INTO flows_run_parents(child_id,parent_id,seq) VALUES ('live-root','prune-pinned',2)");
    var pruned = try store.pruneSupersededRounds(allocator, "prune-anchor");
    defer pruned.deinit();
    try testing.expectEqualDeep(@as([]const []const u8, &.{"prune-old"}), pruned.value.run_ids);
    const run_store: ownership.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    var tip = try run_store.get(allocator, "prune-tip");
    defer tip.deinit();
    try testing.expectEqualStrings("prune-anchor", tip.row.parent_run_id.?);
    var pinned = try run_store.get(allocator, "prune-pinned");
    defer pinned.deinit();
    var repeated = try store.pruneSupersededRounds(allocator, "prune-anchor");
    defer repeated.deinit();
    try testing.expectEqual(@as(usize, 0), repeated.value.run_ids.len);
}

const After = struct {
    writer: *db.DurableWriter,
    companion: []const u8,
    calls: usize = 0,

    fn record(ctx: ?*anyopaque, _: Io, ids: []const []const u8) db.DatabaseError!void {
        const fixture: *After = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
        if (fixture.calls == 0) {
            if (ids.len != 2 or !std.mem.eql(u8, ids[0], "lineage-leaf") or !std.mem.eql(u8, ids[1], fixture.companion)) return error.Schema;
            try fixture.writer.query("SELECT run_id FROM flows_runs WHERE run_id='lineage-leaf'", &.{}, .{ .context = null, .row = unnecessary });
        }
        fixture.calls += 1;
    }

    fn unnecessary(_: ?*anyopaque, _: []const db.Field) db.DatabaseError!void {
        return error.Schema;
    }
};

fn denyDeletion(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try dialect.trigger(tx, .{
        .name = "fixture_deny_retention",
        .table = "flows_runs",
        .timing = .before,
        .event = .delete,
        .condition = .both("OLD.run_id='lineage-leaf'"),
        .action = .{ .reject = "fixture denies deletion" },
    });
}

fn enableDeletion(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    try dialect.dropTrigger(tx, "fixture_deny_retention", "flows_runs");
}

fn exec(writer: *db.DurableWriter, sql: []const u8) db.DatabaseError!u64 {
    return writer.client.execute(writer.allocator, writer.io, sql, &.{}, null);
}

fn now(_: ?*anyopaque, _: Io) ownership.RunStoreError!i64 {
    return 20;
}

fn journalNow(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 20;
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
fn ignore(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: @import("../run_store_upstream/model.zig").Fact, _: ownership.OwnerId, _: ?i64) db.DatabaseError!void {}
