//! Raw SQL backfill bytes produced by pinned TypeScript and both native dialects.
const std = @import("std");
const db = @import("../database.zig");
const migrations = @import("../migrations.zig");
const runs = @import("../run_store_upstream_sql.zig");
const journal = @import("../journal_upstream_sql.zig");
const native = @import("migrations.zig");
const backfill = @import("deferred_clock_backfill.zig");

const Error = db.DatabaseError;
const Tx = db.Transaction;
const testing = std.testing;

const Receipt = struct {
    run_id: []const u8,
    seq: i64,
    event_id: []const u8,
    source_id: []const u8,
    source_seq: i64,
    emitted_at_ms: i64,
    event_type: []const u8,
    payload_json: []const u8,
    meta_json: []const u8,
};

const deferred_run = runs.set.migrations[0..5].* ++ [_]migrations.Migration{runs.deferred_revisions};

pub fn run(writer: *db.DurableWriter) !void {
    var partial = native.set;
    partial.migrations = partial.migrations[0..8];
    var run_store = runs.set;
    run_store.migrations = &deferred_run;
    var prepared = try migrations.run(writer.allocator, writer, &.{ journal.set, run_store, partial });
    defer prepared.deinit();
    try testing.expectEqual(@as(i32, 3008), prepared.entries[prepared.entries.len - 1].id);
    try writer.write(.{ .context = null, .run = seed });
    try writer.write(.{ .context = null, .run = insertMalformedFact });
    const options: native.Options = .{ .run_store = run_store };
    try testing.expectError(error.Schema, native.run(writer.allocator, writer, options));
    try checkCount(writer, "SELECT count(*) FROM flows_migrations WHERE migration_id BETWEEN 3009 AND 3011", 0);
    try checkCount(writer, "SELECT count(*) FROM flows_journal_events WHERE source_id LIKE 'flows.engine.backfill:%'", 0);
    try writer.write(.{ .context = null, .run = removeMalformedFact });
    var upgraded = try native.run(writer.allocator, writer, options);
    defer upgraded.deinit();
    try testing.expectEqual(@as(usize, 3), upgraded.entries.len);
    try testing.expectEqual(@as(i32, 3009), upgraded.entries[0].id);
    try testing.expectEqual(@as(i32, 3011), upgraded.entries[2].id);
    try checkWire(writer);
    try checkCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='zz-page' AND source_id LIKE 'flows.engine.backfill:%'", 70);
    try checkCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='zz-page' AND seq=69 AND event_type='flows.engine.deferred-completed'", 1);
    try checkCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='retired' AND seq=7 AND emitted_at_ms=15 AND event_type='flows.engine.clock-completed'", 1);
    try checkCount(writer, "SELECT count(*) FROM flows_journal_events WHERE run_id='retired' AND seq=6", 0);
    try checkCount(writer, "SELECT count(*) FROM flows_deferred_completions WHERE execution_id='zz-page' AND consumed_at_ms IS NULL", 35);
    try checkCount(writer, "SELECT count(*) FROM flows_deferred_completions WHERE execution_id='r🧪' AND consumed_at_ms=21", 1);
    try writer.write(.{ .context = null, .run = rerunBody });
    try checkWire(writer);
    try checkCount(writer, "SELECT count(*) FROM flows_journal_events WHERE source_id LIKE 'flows.engine.backfill:%'", 76);
    try checkCount(writer, if (writer.client.dialect == .postgres)
        "SELECT count(*) FROM pg_catalog.pg_class WHERE relnamespace=pg_catalog.pg_my_temp_schema() AND relname LIKE 'smithers_engine_3009_%'"
    else
        "SELECT count(*) FROM sqlite_temp_master WHERE name LIKE 'smithers_engine_3009_%'", 0);
    var repeated = try native.run(writer.allocator, writer, options);
    defer repeated.deinit();
    try testing.expectEqual(@as(usize, 0), repeated.entries.len);
}

fn seed(_: ?*anyopaque, tx: *Tx) Error!void {
    const retired = "flows.engine.backfill:25d2f075ac5a6b3e9d854abfd45c3d790aeed704f7271327501480b5686c8999";
    for ([_][]const u8{
        "INSERT INTO flows_runs(run_id,status,created_at_ms,state_json) VALUES ('r🧪','pending',1,'{}'),('z','pending',2,'{}'),('zz-page','pending',3,'{}'),('retired','pending',4,'{}')",
        "INSERT INTO flows_clock_deadlines VALUES ('Flow α','r🧪','clock:0-é','defer:one',13,17),('Flow α','r🧪','pending 🕑','defer:one',22,NULL)",
        "INSERT INTO flows_clock_deadlines VALUES ('Retired','retired','clock','deferred',11,15)",
        "INSERT INTO flows_deferred_completions VALUES ('Flow α','r🧪','defer:one','{ \"result\": \"abc\" }','{ \"mark\": 1 }',17,21)," ++
            "('Flow β','z','defer\x01two','[true, null]',NULL,16,NULL)",
        "INSERT INTO flows_journal_events VALUES ('r🧪',7,'fixture-unrelated','fixture-s',0,1,'fixture.event','{}','{}')",
        "INSERT INTO flows_journal_events VALUES ('retired',5,'fixture-retired-tail','fixture-s',0,1,'fixture.event','{}','{}')",
        "INSERT INTO flows_journal_dedup VALUES ('retired','" ++ retired ++ "',0,'flows:event:7:retired86:" ++ retired ++ "0',4,'" ++ "0" ++
            "000000000000000000000000000000000000000000000000000000000000000')",
        "INSERT INTO flows_journal_events VALUES ('observations',0,'fixture-old-scheduled','fixture-s',0,1,'flows.engine.clock-scheduled'," ++
            "'{\"flowName\":\"Never\",\"flowName\":\"Flow α\",\"executionId\":\"r🧪\",\"clockName\":\"clock:0-é\"}','{}')",
    }) |sql| _ = try tx.execute(sql, &.{}, null);
    const p = if (tx.writer.client.dialect == .postgres) "$" else "?";
    const clock_sql = if (p[0] == '$')
        "INSERT INTO flows_clock_deadlines VALUES ('Paged','zz-page',$1,'deferred',10,NULL)"
    else
        "INSERT INTO flows_clock_deadlines VALUES ('Paged','zz-page',?1,'deferred',10,NULL)";
    const deferred_sql = if (p[0] == '$')
        "INSERT INTO flows_deferred_completions VALUES ('Paged','zz-page',$1,'null',NULL,16,NULL)"
    else
        "INSERT INTO flows_deferred_completions VALUES ('Paged','zz-page',?1,'null',NULL,16,NULL)";
    const event_sql = if (p[0] == '$')
        "INSERT INTO flows_journal_events VALUES ('zz-existing',$1,$2,'other', $1,1,'flows.engine.clock-completed','[]','{}')"
    else
        "INSERT INTO flows_journal_events VALUES ('zz-existing',?1,?2,'other',?1,1,'flows.engine.clock-completed','[]','{}')";
    for (0..35) |index| {
        var buffer: [32]u8 = undefined;
        const name = std.fmt.bufPrint(&buffer, "fixture-page-{d:0>2}", .{index}) catch return error.InvalidStatement;
        const args = [_]db.Value{.{ .text = name }};
        _ = try tx.execute(clock_sql, &args, null);
        _ = try tx.execute(deferred_sql, &args, null);
        _ = try tx.execute(event_sql, &.{ .{ .integer = @intCast(index) }, .{ .text = name } }, null);
    }
}

fn insertMalformedFact(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("INSERT INTO flows_journal_events VALUES ('zz-malformed',0,'fixture-bad','bad',0,1,'flows.engine.clock-scheduled','null','{}')", &.{}, null);
}

fn removeMalformedFact(_: ?*anyopaque, tx: *Tx) Error!void {
    _ = try tx.execute("DELETE FROM flows_journal_events WHERE event_id='fixture-bad'", &.{}, null);
}

fn rerunBody(_: ?*anyopaque, tx: *Tx) Error!void {
    try backfill.run(tx);
}

fn checkWire(writer: *db.DurableWriter) !void {
    // Captured by the exact pinned 3009 body under Effect SQL 4.1.1. Keep raw
    // strings in the comparison since digests and replay use those bytes.
    const oracle = try std.json.parseFromSlice([]Receipt, writer.allocator, @embedFile("deferred_clock_golden.json"), .{});
    defer oracle.deinit();
    var capture: AcceptedRows = .{ .expected = oracle.value };
    const select = "SELECT run_id,seq,event_id,source_id,source_seq,emitted_at_ms,event_type,payload_json,meta_json FROM flows_journal_events" ++
        " WHERE run_id IN ('r🧪','z') AND source_id LIKE 'flows.engine.backfill:%' ORDER BY run_id,seq";
    try writer.query(select, &.{}, .{ .context = &capture, .row = AcceptedRows.check });
    try testing.expectEqual(oracle.value.len, capture.position);
}

const AcceptedRows = struct {
    expected: []const Receipt,
    position: usize = 0,

    fn check(context: ?*anyopaque, fields: []const db.Field) Error!void {
        const capture: *AcceptedRows = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 9 or capture.position >= capture.expected.len) return error.Schema;
        const row = capture.expected[capture.position];
        inline for (@typeInfo(Receipt).@"struct".field_names, 0..) |field, index| {
            const actual = fields[index].value;
            const expected = @field(row, field);
            if (@TypeOf(expected) == i64) {
                if (actual != .integer or actual.integer != expected) return error.Schema;
            } else {
                if (actual != .text or !std.mem.eql(u8, expected, actual.text)) return error.Schema;
            }
        }
        capture.position += 1;
    }
};

fn checkCount(writer: *db.DurableWriter, sql: []const u8, count: i64) !void {
    var actual: ?i64 = null;
    try writer.query(sql, &.{}, .{ .context = &actual, .row = integer });
    try testing.expectEqual(@as(?i64, count), actual);
}

fn integer(context: ?*anyopaque, fields: []const db.Field) Error!void {
    const value: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (fields.len != 1 or fields[0].value != .integer or value.* != null) return error.Schema;
    value.* = fields[0].value.integer;
}
