//! SQL snapshot, revision, ancestry and privacy fixtures for Control execution reads.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const crypto = @import("../crypto.zig");
const execution = @import("execution_list.zig");
const sql = @import("execution_sql.zig");

pub fn sqliteConformance(allocator: std.mem.Allocator, io: std.Io, library_path: []const u8) !void {
    const Fixture = struct {
        const source = "0baddeed012345670baddeed01234567";
        const token = "wake-fixture-opaque";

        fn seed(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
            const statements = [_][]const u8{
                "CREATE TABLE flows_run_source(singleton INTEGER PRIMARY KEY, source TEXT, revision INTEGER)",
                "INSERT INTO flows_run_source VALUES (1, '" ++ source ++ "', 42)",
                "CREATE TABLE flows_run_changes(run_id TEXT PRIMARY KEY, revision INTEGER, deleted INTEGER)",
                "CREATE TABLE flows_run_parents(child_id TEXT, parent_id TEXT, seq INTEGER)",
                "CREATE TABLE flows_runs(run_id TEXT PRIMARY KEY,status TEXT,created_at_ms INTEGER," ++
                    "started_at_ms INTEGER,finished_at_ms INTEGER,state_json TEXT,parent_run_id TEXT,execution_parent_id TEXT," ++
                    "lineage_id TEXT,round_ordinal INTEGER,cancel_requested_at_ms INTEGER,owner_host_id TEXT," ++
                    "owner_pid INTEGER,owner_nonce TEXT,heartbeat_at_ms INTEGER,cancel_acknowledgement_json TEXT," ++
                    "waiting_reason TEXT,waiting_wake_at_ms INTEGER,waiting_token TEXT,waiting_request TEXT)",
                "INSERT INTO flows_run_changes VALUES ('disappeared', 19, 1)",
                "INSERT INTO flows_run_parents VALUES ('child','root',1)",
            };
            for (statements) |statement| _ = try tx.execute(statement, &.{}, null);
            const rows: []const struct { id: []const u8, parent: ?[]const u8 = null, lineage: ?[]const u8 = null, round: ?i64 = null } = &.{
                .{ .id = "root", .lineage = "root", .round = 0 },
                .{ .id = "child", .parent = "root" },
                .{ .id = "foreign" },
                .{ .id = "round", .lineage = "root", .round = 2 },
                .{ .id = "uncertain", .parent = "disappeared" },
                .{ .id = "cycle-a", .parent = "cycle-b" },
                .{ .id = "cycle-b", .parent = "cycle-a" },
            };
            for (rows, 2..) |row, revision| {
                const parent: database.Value = if (row.parent) |value| .{ .text = value } else .null;
                _ = try tx.execute(
                    "INSERT INTO flows_runs " ++
                        "(run_id,status,created_at_ms,state_json,parent_run_id,execution_parent_id,lineage_id,round_ordinal) " ++
                        "VALUES (?1,'suspended',1,'{\"flowName\":\"fixture\",\"version\":1}',?2,?3,?4,?5)",
                    &.{
                        .{ .text = row.id },
                        if (std.mem.eql(u8, row.id, "child")) .null else parent,
                        parent,
                        if (row.lineage) |value| .{ .text = value } else .null,
                        if (row.round) |value| .{ .integer = value } else .null,
                    },
                    null,
                );
                _ = try tx.execute("INSERT INTO flows_run_changes VALUES (?1,?2,0)", &.{ .{ .text = row.id }, .{ .integer = @intCast(revision) } }, null);
            }
            _ = try tx.execute(
                "UPDATE flows_runs SET waiting_reason='human', waiting_token=?1, waiting_request=?2 WHERE run_id='child'",
                &.{
                    .{ .text = token },
                    .{ .text = "{\"question\":\"Continue?\",\"authorization\":\"fixture secret\"}" },
                },
                null,
            );
        }

        fn observe(_: ?*anyopaque, _: database.WriteObserver.Event, _: database.DatabaseError) void {}
    };
    var directory = std.testing.tmpDir(.{});
    defer directory.cleanup();
    var absolute: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const length = try directory.dir.realPath(io, &absolute);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/engine.sqlite", .{absolute[0..length]}, 0);
    defer allocator.free(path);
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var output = try sqlite.Connection.open(&library, io, path, .{});
    defer output.close() catch |err| std.log.err("execution fixture writer close failed: {t}", .{err});
    var writer: database.DurableWriter = .{
        .client = output.service(),
        .io = io,
        .allocator = allocator,
        .observer = .{ .context = null, .event = Fixture.observe },
    };
    try writer.write(.{ .context = null, .run = Fixture.seed });
    var input = try sqlite.Connection.open(&library, io, path, .{ .read_only = true });
    defer input.close() catch |err| std.log.err("execution fixture reader close failed: {t}", .{err});
    var reader: database.DurableWriter = .{
        .client = input.service(),
        .io = io,
        .allocator = allocator,
        .observer = writer.observer,
    };
    const backend: sql.SqliteSource = .{ .writer = &reader, .digest = .standard, .redactor = .structural };
    const port = backend.service();
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const ids = [_][]const u8{ "child", "foreign", "disappeared", "round", "uncertain", "cycle-a", "child" };
    const data = (try port.read(port.context, scratch, io, .{ .root = "root", .ids = &ids })).object;
    try std.testing.expectEqualStrings(Fixture.source, data.get("source").?.string);
    try std.testing.expectEqual(@as(i64, 42), data.get("revision").?.integer);
    const items = data.get("items").?.array.items;
    try std.testing.expectEqual(ids.len, items.len);
    for (items, ids) |item, id| try std.testing.expectEqualStrings(id, item.object.get("executionId").?.string);
    try std.testing.expectEqualStrings("outside-run", items[1].object.get("reason").?.string);
    for ([_]usize{ 2, 4, 5 }) |index| {
        try std.testing.expectEqualStrings("ancestry-unavailable", items[index].object.get("reason").?.string);
        try std.testing.expect(items[index].object.get("observation") == null);
    }
    const child = items[0].object.get("observation").?.object;
    try std.testing.expectEqualStrings("root", child.get("parentRunId").?.string);
    try std.testing.expect(child.get("startedAtMs").? == .null);
    const wait = child.get("waiting").?.object;
    const digest = try crypto.Digest.standard.digest(Fixture.token);
    try std.testing.expectEqualStrings(&digest, wait.get("tokenDigest").?.string);
    const payload = wait.get("request").?.object;
    try std.testing.expectEqualStrings("[REDACTED]", payload.get("authorization").?.string);
    try std.testing.expectEqualStrings("Continue?", payload.get("question").?.string);
    const carried = items[3].object.get("observation").?.object;
    try std.testing.expectEqual(@as(i64, 2), carried.get("roundOrdinal").?.integer);
    try std.testing.expect(carried.get("parentRunId").? == .null);
    const tomb = (try port.read(port.context, scratch, io, .{ .root = "disappeared", .ids = &.{"disappeared"} })).object.get("items").?.array.items[0].object;
    try std.testing.expectEqualStrings("Missing", tomb.get("_tag").?.string);
    try std.testing.expect(tomb.get("deleted").?.bool);
    try std.testing.expectEqual(@as(i64, 19), tomb.get("revision").?.integer);
    const unknown = (try port.read(port.context, scratch, io, .{ .root = "unknown", .ids = &.{"unknown"} })).object.get("items").?.array.items[0].object;
    try std.testing.expect(!unknown.get("deleted").?.bool);
    try std.testing.expectEqual(@as(i64, 42), unknown.get("revision").?.integer);

    const small: sql.SqliteSource = .{ .writer = &reader, .digest = .standard, .redactor = .structural, .max_snapshot_bytes = 16 };
    const bounded = small.service();
    try std.testing.expectError(error.ExecutionSnapshotFailed, bounded.read(bounded.context, scratch, io, .{ .root = "root", .ids = &.{"child"} }));
    try std.testing.expectEqual(@as(i64, 42), (try port.read(port.context, scratch, io, .{ .root = "root", .ids = &.{} })).object.get("revision").?.integer);
}
