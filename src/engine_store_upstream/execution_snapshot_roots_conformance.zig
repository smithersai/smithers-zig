const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const native = @import("execution_snapshot_roots.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const observer: db.WriteObserver = .{ .context = null, .event = observe };

pub fn runSqlite(allocator: Allocator, io: Io, path: []const u8) !void {
    var library = try sqlite.Library.open(path);
    defer library.close();
    var control = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer control.close() catch |err| std.log.err("snapshot root fixture SQLite close: {t}", .{err});
    var engine = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer engine.close() catch |err| std.log.err("snapshot root fixture SQLite close: {t}", .{err});
    var first: db.DurableWriter = .{ .client = control.service(), .io = io, .allocator = allocator, .observer = observer };
    var second: db.DurableWriter = .{ .client = engine.service(), .io = io, .allocator = allocator, .observer = observer };
    try verify(&first, &second);
}

pub fn runPostgres(allocator: Allocator, io: Io, path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer setup.close();
        const client = setup.service();
        _ = try client.execute(allocator, io, "CREATE SCHEMA snapshot_root_control_fixture", &.{}, null);
        _ = try client.execute(allocator, io, "CREATE SCHEMA snapshot_root_engine_fixture", &.{}, null);
    }
    options.schema = "snapshot_root_control_fixture";
    var control = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer control.close();
    options.schema = "snapshot_root_engine_fixture";
    var engine = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer engine.close();
    var first: db.DurableWriter = .{ .client = control.service(), .io = io, .allocator = allocator, .observer = observer };
    var second: db.DurableWriter = .{ .client = engine.service(), .io = io, .allocator = allocator, .observer = observer };
    try verify(&first, &second);
}

fn verify(control: *db.DurableWriter, engine: *db.DurableWriter) !void {
    const roots = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const additional = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const schema = "CREATE TABLE flows_runs(run_id TEXT PRIMARY KEY,status TEXT NOT NULL,parent_run_id TEXT";
    try execute(control, schema ++ ")");
    try execute(engine, schema ++ ",state_json TEXT)");
    try execute(control, "CREATE TABLE flows_run_parents(child_id TEXT NOT NULL,parent_id TEXT NOT NULL)");
    try execute(engine, "CREATE TABLE flows_run_parents(child_id TEXT NOT NULL,parent_id TEXT NOT NULL)");
    try execute(control, "INSERT INTO flows_runs VALUES ('root','completed',NULL),('cycle','completed','root'),('detached','completed',NULL)");
    try execute(control, "INSERT INTO flows_run_parents VALUES ('bridge','root'),('root','cycle')");
    try execute(engine, "INSERT INTO flows_runs VALUES ('root','completed',NULL,'{\"executionDigest\":\"" ++ roots ++ "\"}')," ++
        "('bridge','completed',NULL,'{\"executionDigest\":\"" ++ additional ++ "\"}')," ++
        "('live','suspended','bridge','{}'),('discarded','failed',NULL,'malformed history')");
    try execute(engine, "INSERT INTO flows_run_parents VALUES ('live','bridge')");
    var result = try native.live(control.allocator, &.{ control, engine });
    defer result.deinit();
    try testing.expectEqual(@as(usize, 4), result.run_ids.len);
    try testing.expectEqual(@as(usize, 2), result.digests.len);
    for ([_][]const u8{ roots, additional }) |expected| {
        for (result.digests) |digest| {
            if (std.mem.eql(u8, expected, digest)) break;
        } else return error.TestExpectedEqual;
    }
    try execute(engine, "UPDATE flows_runs SET state_json='{\"executionDigest\":false}' WHERE run_id='bridge'");
    try testing.expectError(error.InvalidLiveExecutionSnapshotIdentity, native.live(control.allocator, &.{ control, engine }));
    try execute(engine, "UPDATE flows_runs SET state_json='[]' WHERE run_id='bridge'");
    try testing.expectError(error.InvalidLiveExecutionSnapshotState, native.live(control.allocator, &.{ control, engine }));
}

fn execute(writer: *db.DurableWriter, statement: []const u8) db.DatabaseError!void {
    _ = try writer.client.execute(writer.allocator, writer.io, statement, &.{}, null);
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
