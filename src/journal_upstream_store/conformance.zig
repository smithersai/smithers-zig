//! Actual SQLite and isolated PostgreSQL checks for append receipts and cursor projection.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const journal = @import("../journal_upstream_sql.zig");
const native = @import("../journal_upstream_store.zig");
const model = @import("../journal/model.zig");
const maintenance = @import("maintenance_conformance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = database.DatabaseError;
const testing = std.testing;
const owner: model.Fence = .{ .owned = .{ .host_id = "host", .pid = 42, .nonce = "owner-nonce" } };
const stale: model.Fence = .{ .owned = .{ .host_id = "host", .pid = 42, .nonce = "stale-nonce" } };
const fingerprint_fixture = "9517b8e419f363c3bad1424bbae6eb1c40887628fcc84cdf83c6849731b729be";

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    try runSqlite(allocator, io, sqlite_path);
    var pg_library = try postgres.Library.open(postgres_path);
    defer pg_library.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA journal_live_fixture", &.{}, null);
    }
    options.schema = "journal_live_fixture";
    var pg = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer pg.close();
    try contract(allocator, io, pg.service());
}

pub fn runSqlite(allocator: Allocator, io: Io, sqlite_path: []const u8) !void {
    var library = try sqlite.Library.open(sqlite_path);
    defer library.close();
    var memory = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("fixture SQLite close failed: {s}", .{@errorName(err)});
    try contract(allocator, io, memory.service());
}

fn contract(allocator: Allocator, io: Io, client: database.SqlClient) !void {
    var writer: database.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var applied = try journal.run(allocator, &writer);
    defer applied.deinit();
    try testing.expectEqual(@as(usize, 6), applied.entries.len);
    try writer.write(.{ .context = null, .run = seed });

    const store: native.Store = .{ .writer = &writer, .consensus = .sql };
    var timestamp: u64 = 1042;
    const deps: native.AppendServices = .{ .clock = .{ .context = &timestamp, .now = now }, .redactor = .structural, .digest = .standard };
    var prepared: model.PreparedAppend = .{
        .run_id = "fixture",
        .source_id = "retired",
        .event_type = "started",
        .source_seq = 42,
        .emitted_at_ms = 30,
        .payload_json = "{\"fixture\":true}",
        .meta_json = "{}",
        .dedupe = .content,
    };
    try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = 0, .source_seq = 42 } }, try store.appendPrepared(allocator, prepared, owner, .standard));
    var guard: RetryGuard = .{ .writer = &writer };
    var retrying = store;
    retrying.consensus = .{ .context = &guard, .guard = RetryGuard.check };
    try testing.expectEqualDeep(model.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 42 } }, try retrying.appendPrepared(allocator, prepared, owner, .standard));
    try testing.expectEqual(@as(usize, 2), guard.attempts);
    try testing.expectError(error.FenceLost, store.appendPrepared(allocator, prepared, stale, .standard));
    prepared.meta_json = "null";
    try testing.expectError(error.IdempotencyConflict, store.appendPrepared(allocator, prepared, owner, .standard));
    prepared.dedupe = .identity;
    try testing.expectEqualDeep(model.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 42 } }, try store.appendPrepared(allocator, prepared, owner, .standard));
    prepared.dedupe = .content;
    prepared.meta_json = "{}";

    const payload = try std.json.parseFromSlice(std.json.Value, allocator, "{\"fixture\":true,\"api_key\":\"synthetic-fixture\"}", .{});
    defer payload.deinit();
    var input: model.Input = .{ .run_id = "fixture", .source_id = "producer🧪", .event_type = "progress", .payload = payload.value };
    try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = 1, .source_seq = 0 } }, try store.append(allocator, input, owner, deps));
    input.event_type = "finished";
    try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = 2, .source_seq = 1 } }, try store.append(allocator, input, .unfenced, deps));
    input.event_type = "name') OR 1=1 --";
    try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = 3, .source_seq = 2 } }, try store.append(allocator, input, owner, deps));
    var result = try store.entries(allocator, .{ .run_id = "fixture", .limit = 2 }, null);
    defer result.deinit();
    try testing.expect(result.has_more);
    try testing.expectEqual(@as(usize, 2), result.entries.len);
    try testing.expectEqualStrings("flows:event:7:fixture7:retired42", result.entries[0].event_id);
    try testing.expectEqualStrings("flows:event:7:fixture10:producer🧪0", result.entries[1].event_id);
    try testing.expectEqual(@as(u64, 1042), result.entries[1].emitted_at_ms);
    try testing.expectEqualStrings("{\"api_key\":\"[REDACTED]\",\"fixture\":true}", result.entries[1].payload_json);

    var filtered = try store.entries(allocator, .{ .run_id = "fixture", .after = 1, .order = .desc, .event_types = &.{ "name') OR 1=1 --", "finished", "finished" }, .limit = 2 }, null);
    defer filtered.deinit();
    try testing.expect(!filtered.has_more);
    try testing.expectEqual(@as(usize, 2), filtered.entries.len);
    try testing.expectEqual(@as(u64, 3), filtered.entries[0].seq);
    try testing.expectEqual(@as(u64, 2), filtered.entries[1].seq);

    const copied: model.PreparedAppend = .{
        .run_id = "fork",
        .source_id = "producer🧪",
        .event_type = "progress",
        .source_seq = 12,
        .emitted_at_ms = 50,
        .payload_json = "{}",
        .meta_json = "{}",
        .dedupe = .content,
    };
    try testing.expectEqualDeep(model.DurableReceipt{ .duplicate = .{ .seq = 6, .source_seq = 12 } }, try store.appendPrepared(allocator, copied, .unfenced, .standard));
    var foreign = copied;
    foreign.run_id = "isolated";
    try testing.expectError(error.IdempotencyConflict, store.appendPrepared(allocator, foreign, .unfenced, .standard));

    var limited = store;
    limited.max_page_bytes = 1;
    try testing.expectError(error.ReadFailed, limited.entries(allocator, .{ .run_id = "fixture", .limit = 1 }, null));
    var isolated = try limited.entries(allocator, .{ .run_id = "isolated", .limit = 1 }, null);
    defer isolated.deinit();
    try testing.expectEqual(@as(usize, 0), isolated.entries.len);
    var tiny = store;
    tiny.max_entry_bytes = 1;
    try testing.expectError(error.InvalidEvent, tiny.append(allocator, input, owner, deps));
    try writer.write(.{ .context = null, .run = addOversized });
    var small_page = try store.entries(allocator, .{ .run_id = "oversized", .limit = 1 }, null);
    defer small_page.deinit();
    try testing.expect(small_page.has_more);
    try testing.expectEqual(@as(u64, 0), small_page.entries[0].seq);
    limited.max_page_bytes = 512;
    try testing.expectError(error.ReadFailed, limited.entries(allocator, .{ .run_id = "oversized", .limit = 2 }, null));
    try testing.expectError(error.DecodeFailed, store.entries(allocator, .{ .run_id = "invalid", .limit = 1 }, null));

    try writer.write(.{ .context = null, .run = compact });
    try testing.expectEqualDeep(model.DurableReceipt{ .duplicate = .{ .seq = 0, .source_seq = 42 } }, try store.appendPrepared(allocator, prepared, owner, .standard));
    try testing.expectError(error.FenceLost, store.appendPrepared(allocator, prepared, stale, .standard));
    prepared.payload_json = "{}";
    try testing.expectError(error.IdempotencyConflict, store.appendPrepared(allocator, prepared, owner, .standard));
    var detail: model.ErrorDetail = .{};
    try testing.expectError(error.Compacted, store.entries(allocator, .{ .run_id = "fixture", .limit = 1 }, &detail));
    try testing.expectEqual(@as(?u64, 2), detail.checkpoint_seq);
    try testing.expectError(error.Compacted, store.entries(allocator, .{ .run_id = "fixture", .limit = 2, .order = .desc }, &detail));
    try testing.expectError(error.Compacted, store.entries(allocator, .{ .run_id = "fixture", .limit = 1, .event_types = &.{"no matching event"} }, &detail));
    var latest = try store.entries(allocator, .{ .run_id = "fixture", .limit = 1, .order = .desc }, &detail);
    defer latest.deinit();
    try testing.expectEqual(@as(?u64, null), detail.checkpoint_seq);
    try testing.expect(latest.has_more);
    try testing.expectEqual(@as(u64, 3), latest.entries[0].seq);
    var resumed = try store.entries(allocator, .{ .run_id = "fixture", .limit = 3, .after = 1 }, null);
    defer resumed.deinit();
    try testing.expectEqual(@as(usize, 2), resumed.entries.len);
    try testing.expectEqual(@as(u64, 2), resumed.entries[0].seq);

    prepared.source_seq = null;
    try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = 4, .source_seq = 43 } }, try store.appendPrepared(allocator, prepared, owner, .standard));
    try maintenance.run(allocator, &writer);
}

fn seed(_: ?*anyopaque, tx: *database.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('fixture','host',42,'owner-nonce')");
    try execute(tx, "INSERT INTO flows_journal_events VALUES ('fork',6,'fork:copied','producer🧪',12,50,'progress','{}','{}')," ++
        "('neighbor',0,'flows:event:8:isolated10:producer🧪12','producer🧪',12,50,'progress','{}','{}')");
}

fn addOversized(_: ?*anyopaque, tx: *database.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_journal_events VALUES ('oversized',0,'tiny-id','producer',0,0,'started','{}','{}')");
    const value = if (tx.writer.client.dialect == .postgres) "'\"' || repeat('x',1024) || '\"'" else "'\"' || hex(zeroblob(512)) || '\"'";
    var buffer: [256]u8 = undefined;
    const query = std.fmt.bufPrint(&buffer, "INSERT INTO flows_journal_events VALUES ('oversized',1,'large-id','producer',1,0,'started',{s},'{{}}')", .{value}) catch return error.InvalidStatement;
    try execute(tx, query);
    const event_type = if (tx.writer.client.dialect == .postgres) "repeat('x',1025)" else "hex(zeroblob(513))";
    const invalid = std.fmt.bufPrint(&buffer, "INSERT INTO flows_journal_events VALUES ('invalid',0,'invalid-id','producer',0,0,{s},'{{}}','{{}}')", .{event_type}) catch return error.InvalidStatement;
    try execute(tx, invalid);
}

fn compact(_: ?*anyopaque, tx: *database.Transaction) Error!void {
    try execute(tx, "INSERT INTO flows_journal_checkpoints VALUES ('fixture',2,'{}',1042,1042)");
    try execute(tx, "INSERT INTO flows_journal_dedup SELECT run_id,source_id,source_seq,event_id,seq,'" ++ fingerprint_fixture ++ "' FROM flows_journal_events WHERE run_id='fixture' AND seq=0");
    try execute(tx, "DELETE FROM flows_journal_events WHERE run_id='fixture' AND seq<2");
}

fn execute(tx: *database.Transaction, sql: []const u8) Error!void {
    _ = try tx.execute(sql, &.{}, null);
}

fn observe(_: ?*anyopaque, _: database.WriteObserver.Event, _: Error) void {}

const RetryGuard = struct {
    writer: *const database.DurableWriter,
    attempts: usize = 0,

    fn check(context: ?*anyopaque, tx: *database.Transaction, id: model.RunId, lease: model.OwnerId) Error!bool {
        const state: *RetryGuard = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (tx.writer != state.writer) return error.InvalidTransaction;
        state.attempts += 1;
        if (state.attempts == 1) return error.Busy;
        return native.Consensus.sql.guard(null, tx, id, lease);
    }
};

fn now(context: ?*anyopaque, io: Io) model.JournalError!model.TimestampMs {
    try io.checkCancel();
    const millis: *const u64 = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
    return millis.*;
}
