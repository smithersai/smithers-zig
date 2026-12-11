//! Synthetic conformance against the pinned SQLite routing columns.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const native = @import("routing_sql.zig");

const Allocator = std.mem.Allocator;

pub fn sqliteConformance(allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temporary.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/cloudflare-routing.sqlite", .{path[0..length]}, 0);
    defer allocator.free(filename);
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var writer = try sqlite.Connection.open(&library, io, filename, .{});
    defer writer.close() catch |err| std.log.err("closing routing fixture writer: {t}", .{err});
    const sql = writer.service();
    try seed(sql, allocator, io);
    var reader = try sqlite.Connection.open(&library, io, filename, .{ .read_only = true });
    defer reader.close() catch |err| std.log.err("closing routing fixture reader: {t}", .{err});
    var time: i64 = 35_000;
    var store: native.SqliteStore = .{ .client = reader.service(), .clock = .{ .context = &time, .now_ms = Tick.now } };
    const service = store.service();
    {
        var routes = try service.routes(allocator, io, "root");
        defer routes.deinit();
        try std.testing.expectEqual(@as(usize, 1), routes.starts.len);
        try std.testing.expectEqualStrings("child-latest", routes.starts[0].executionId);
        try std.testing.expectEqual(@as(usize, 0), routes.wakes.len);
    }
    {
        var routes = try service.routes(allocator, io, "last");
        defer routes.deinit();
        try std.testing.expectEqual(@as(usize, 2), routes.starts.len);
        try std.testing.expectEqualStrings("child-latest", routes.starts[0].executionId);
        try std.testing.expectEqualStrings("fixture", routes.starts[0].flow);
        try std.testing.expectEqual(@as(i64, 9), routes.starts[0].payload.integer);
        try std.testing.expectEqualStrings("cancel-cleanup", routes.starts[1].executionId);
        try std.testing.expectEqual(@as(usize, 4), routes.wakes.len);
        try std.testing.expectEqualStrings("child-released", routes.wakes[0]);
        try std.testing.expectEqualStrings("child-running", routes.wakes[1]);
        try std.testing.expectEqualStrings("direct-parent", routes.wakes[2]);
        try std.testing.expectEqualStrings("edge-parent", routes.wakes[3]);
    }

    // Change all four evidence sources after opening and before the first
    // consumer read. A WAL writer can commit while the older snapshot is held.
    {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const alloc = scratch.allocator();
        const backend = store.backend();
        const snapshot = try backend.open(backend.context, alloc, io);
        defer snapshot.close(snapshot.context, io);
        try sql.control(io, .begin);
        errdefer sql.control(io, .rollback) catch |err| std.log.err("rolling back routing fixture writer: {t}", .{err});
        _ = try sql.execute(alloc, io, "UPDATE flows_runs SET state_json='{\"flowName\":\"fixture\",\"payload\":10}' WHERE run_id='child-latest'", &.{}, null);
        _ = try sql.execute(alloc, io, "INSERT INTO flows_runs (run_id,status,state_json) VALUES ('child-new','pending','{\"flowName\":\"fixture\",\"payload\":null}')", &.{}, null);
        _ = try sql.execute(alloc, io, "INSERT INTO flows_run_parents VALUES ('child-new','last',11)", &.{}, null);
        _ = try sql.execute(alloc, io, "DELETE FROM flows_run_parents WHERE child_id='last' AND parent_id='edge-parent'", &.{}, null);
        _ = try sql.execute(alloc, io, "UPDATE flows_deferred_completions SET consumed_at_ms=35000 WHERE execution_id='direct-parent'", &.{}, null);
        _ = try sql.execute(alloc, io, "UPDATE flows_clock_deadlines SET completed_at_ms=35000 WHERE execution_id='edge-parent'", &.{}, null);
        try sql.control(io, .commit);

        const lineage = try snapshot.lineage(snapshot.context, alloc, io, "last");
        try std.testing.expectEqual(@as(usize, 2), lineage.len);
        try std.testing.expectEqualStrings("root", lineage[0].id);
        try std.testing.expectEqualStrings("last", lineage[1].id);
        const children = try snapshot.links(snapshot.context, alloc, io, "last", .children);
        try std.testing.expectEqual(@as(usize, 4), children.len);
        const parents = try snapshot.links(snapshot.context, alloc, io, "last", .parents);
        try std.testing.expectEqual(@as(usize, 5), parents.len);
        try std.testing.expectEqualStrings("edge-parent", parents[0]);
        const child = (try snapshot.latest(snapshot.context, alloc, io, "child-root")).?;
        try std.testing.expectEqualStrings("{\"flowName\":\"fixture\",\"payload\":9}", child.state_json);
        try std.testing.expectEqual(@as(?i64, 35_000), try snapshot.next_wake(snapshot.context, io, "direct-parent"));
        try std.testing.expectEqual(@as(?i64, 35_000), try snapshot.next_wake(snapshot.context, io, "edge-parent"));
        try std.testing.expectEqual(@as(?i64, 35_001), try snapshot.next_wake(snapshot.context, io, "child-claimed"));
        try std.testing.expectEqual(@as(?i64, 40_000), try snapshot.next_wake(snapshot.context, io, "future-parent"));
        try std.testing.expectEqual(@as(?i64, null), try snapshot.next_wake(snapshot.context, io, "unknown"));
        try std.testing.expectEqual(@as(?i64, null), try snapshot.next_wake(snapshot.context, io, "wait-without-evidence"));
        try std.testing.expectEqual(@as(?i64, null), try snapshot.next_wake(snapshot.context, io, "last"));
    }
    {
        var changed = try service.routes(allocator, io, "last");
        defer changed.deinit();
        try std.testing.expectEqual(@as(usize, 3), changed.starts.len);
        try std.testing.expectEqual(@as(i64, 10), changed.starts[0].payload.integer);
        try std.testing.expectEqualStrings("child-new", changed.starts[1].executionId);
        try std.testing.expectEqualStrings("cancel-cleanup", changed.starts[2].executionId);
        try std.testing.expectEqual(@as(usize, 2), changed.wakes.len);
        try std.testing.expectEqualStrings("child-released", changed.wakes[0]);
        try std.testing.expectEqualStrings("child-running", changed.wakes[1]);
    }
    time = 35_001;
    {
        var expired = try service.routes(allocator, io, "last");
        defer expired.deinit();
        try std.testing.expectEqual(@as(usize, 4), expired.starts.len);
        try std.testing.expectEqualStrings("child-claimed", expired.starts[1].executionId);
    }
    try std.testing.expectError(error.ExecutionNotFound, service.routes(allocator, io, "missing"));
    _ = try sql.execute(allocator, io, "DELETE FROM flows_run_source WHERE singleton=1", &.{}, null);
    try std.testing.expectError(error.InvalidRouteState, service.routes(allocator, io, "last"));
    _ = try sql.execute(allocator, io, "INSERT INTO flows_run_source VALUES (1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 40)", &.{}, null);
    store.max_snapshot_state_bytes = 1;
    try std.testing.expectError(error.RouteLimit, service.routes(allocator, io, "last"));
    store.max_snapshot_state_bytes = 64 * 1024 * 1024;
    var recovered = try service.routes(allocator, io, "last");
    defer recovered.deinit();
    try std.testing.expectEqual(@as(usize, 4), recovered.starts.len);
    var writable: native.SqliteStore = .{ .client = sql, .clock = store.clock };
    try std.testing.expectError(error.RouteFailed, writable.service().routes(allocator, io, "last"));
}

const Tick = struct {
    fn now(context: ?*anyopaque, _: std.Io) i64 {
        const value: *const i64 = @ptrCast(@alignCast(context orelse return 0));
        return value.*;
    }
};

fn seed(sql: db.SqlClient, allocator: Allocator, io: std.Io) !void {
    const statements = [_][]const u8{
        "PRAGMA journal_mode=WAL",
        "CREATE TABLE flows_run_source(singleton INTEGER PRIMARY KEY CHECK(singleton=1), source TEXT NOT NULL, revision INTEGER NOT NULL)",
        "INSERT INTO flows_run_source VALUES (1, '0123456789abcdef0123456789abcdef', 0)",
        \\CREATE TABLE flows_runs (
        \\    run_id TEXT PRIMARY KEY, status TEXT NOT NULL, state_json TEXT NOT NULL CHECK(json_valid(state_json)),
        \\    lineage_id TEXT, round_ordinal INTEGER, claimed_at_ms INTEGER, heartbeat_at_ms INTEGER,
        \\    cancel_requested_at_ms INTEGER, waiting_reason TEXT, waiting_wake_at_ms INTEGER, waiting_token TEXT
        \\)
        ,
        "CREATE UNIQUE INDEX flows_runs_lineage_idx ON flows_runs(lineage_id,round_ordinal)",
        \\CREATE TRIGGER flows_runs_insert_revision AFTER INSERT ON flows_runs
        \\BEGIN UPDATE flows_run_source SET revision=revision+1 WHERE singleton=1; END
        ,
        \\CREATE TRIGGER flows_runs_update_revision AFTER UPDATE ON flows_runs
        \\BEGIN UPDATE flows_run_source SET revision=revision+1 WHERE singleton=1; END
        ,
        "CREATE TABLE flows_run_parents(child_id TEXT NOT NULL, parent_id TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(child_id,parent_id))",
        "CREATE INDEX flows_run_parents_first_idx ON flows_run_parents(child_id,seq,parent_id)",
        "CREATE INDEX flows_run_parents_children_idx ON flows_run_parents(parent_id,seq,child_id)",
        \\CREATE TABLE flows_deferred_completions(
        \\    flow_name TEXT NOT NULL, execution_id TEXT NOT NULL, deferred_name TEXT NOT NULL,
        \\    exit_json TEXT NOT NULL, completed_at_ms INTEGER NOT NULL, consumed_at_ms INTEGER,
        \\    PRIMARY KEY(flow_name,execution_id,deferred_name)
        \\)
        ,
        \\CREATE TABLE flows_clock_deadlines(
        \\    flow_name TEXT NOT NULL, execution_id TEXT NOT NULL, clock_name TEXT NOT NULL,
        \\    deferred_name TEXT NOT NULL, due_at_ms INTEGER NOT NULL, completed_at_ms INTEGER,
        \\    PRIMARY KEY(flow_name,execution_id,clock_name)
        \\)
        ,
        \\INSERT INTO flows_runs (run_id,status,state_json,lineage_id,round_ordinal,claimed_at_ms,heartbeat_at_ms,waiting_reason,waiting_wake_at_ms)
        \\VALUES ('root','completed','{}',NULL,NULL,NULL,NULL,NULL,NULL),
        \\       ('last','cancelled','{"flowName":"fixture","payload":null,"parentExecutionId":"direct-parent","cancellation":{"run":"cancel-cleanup"}}','root',1,NULL,NULL,NULL,NULL),
        \\       ('child-root','completed','{}',NULL,NULL,NULL,NULL,NULL,NULL),
        \\       ('child-latest','pending','{"flowName":"fixture","payload":9}','child-root',1,NULL,NULL,NULL,NULL),
        \\       ('child-released','suspended','{}',NULL,NULL,NULL,NULL,'released',NULL),
        \\       ('child-running','running','{}',NULL,NULL,NULL,5000,NULL,NULL),
        \\       ('child-claimed','pending','{"flowName":"fixture","payload":null}',NULL,NULL,5001,NULL,NULL,NULL),
        \\       ('cancel-cleanup','pending','{"flowName":"fixture","payload":null}',NULL,NULL,NULL,NULL,NULL,NULL),
        \\       ('direct-parent','suspended','{}',NULL,NULL,NULL,NULL,'deferred',NULL),
        \\       ('edge-parent','suspended','{}',NULL,NULL,NULL,NULL,'clock',35000),
        \\       ('future-parent','suspended','{}',NULL,NULL,NULL,NULL,'clock',40000),
        \\       ('quarantine-parent','suspended','{}',NULL,NULL,NULL,NULL,'quarantine',NULL),
        \\       ('consumed-parent','suspended','{}',NULL,NULL,NULL,NULL,'deferred',NULL),
        \\       ('wait-without-evidence','suspended','{}',NULL,NULL,NULL,NULL,'quota',200)
        ,
        \\INSERT INTO flows_run_parents VALUES
        \\('child-root','root',1),('child-root','last',2),('child-released','last',3),('child-running','last',4),('child-claimed','last',5),
        \\('last','edge-parent',6),('last','future-parent',7),('last','quarantine-parent',8),('last','consumed-parent',9),('last','direct-parent',10)
        ,
        \\INSERT INTO flows_deferred_completions VALUES
        \\('fixture','direct-parent','done','null',100,NULL),
        \\('fixture','quarantine-parent','done','null',100,NULL),
        \\('fixture','consumed-parent','done','null',100,101)
        ,
        \\INSERT INTO flows_clock_deadlines VALUES
        \\('fixture','edge-parent','wake','done',35000,NULL),
        \\('fixture','future-parent','already-stamped','done',30000,30010),
        \\('fixture','future-parent','later','done',41000,NULL),
        \\('fixture','future-parent','wake','done',40000,NULL)
        ,
    };
    for (statements) |statement| _ = try sql.execute(allocator, io, statement, &.{}, null);
}
