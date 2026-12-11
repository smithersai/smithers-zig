//! Disposable SQLite conformance for persisted routing observation batches.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const runs = @import("../run_store.zig");
const routing = @import("routing.zig");
const reader = @import("routing_sql.zig");
const native = @import("routing_sql_writer.zig");
const transport = @import("execution_transport.zig");
const wire = @import("execution_wire.zig");

const Allocator = std.mem.Allocator;
const source: [32]u8 = "0123456789abcdef0123456789abcdef".*;
const owner: runs.OwnerId = .{ .host_id = "fixture-host", .pid = 42, .nonce = "original" };
const payload = "{\"flowName\":\"fixture\",\"payload\":9}";
const main_state = "{\"flowName\":\"fixture\",\"payload\":null,\"parentExecutionId\":\"parent\"}";
const observer: db.WriteObserver = .{ .context = null, .event = observe };

pub fn sqliteConformance(allocator: Allocator, io: std.Io, library_path: []const u8) !void {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    var base: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temporary.dir.realPath(io, &base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/routing-writes.sqlite", .{base[0..length]}, 0);
    defer allocator.free(path);
    var library = try sqlite.Library.open(library_path);
    defer library.close();

    var a = try sqlite.Connection.open(&library, io, path, .{});
    defer a.close() catch |err| std.log.err("closing routing writer fixture: {t}", .{err});
    try seed(a.service(), allocator, io);
    var read_connection = try sqlite.Connection.open(&library, io, path, .{ .read_only = true });
    defer read_connection.close() catch |err| std.log.err("closing routing reader fixture: {t}", .{err});
    var writer_a: db.DurableWriter = .{ .client = a.service(), .allocator = allocator, .io = io, .observer = observer };
    var read_store: reader.SqliteStore = .{ .client = read_connection.service(), .clock = .{ .context = null, .now_ms = now } };
    const scope: native.Scope = .{ .source = source, .execution_id = "root", .owner = owner, .related = &.{ "next", "child", "parent" } };
    const store: native.SqliteWriter = .{ .writer = &writer_a, .digest = .standard, .scope = scope };
    try store.initialize();
    const mutations: []const native.Mutation = &.{
        .{ .admit = .{ .id = "next", .created_at_ms = 11, .state_json = main_state, .parent_run_id = "root", .lineage = .{ .id = "root", .ordinal = 1 } } },
        .{ .admit = .{ .id = "child", .created_at_ms = 12, .state_json = payload } },
        .{ .link = .{ .child = "child", .parent = "root" } },
        .{ .schedule_clock = .{ .address = .{ .execution_id = "root", .flow = "fixture", .name = "clock" }, .deferred_name = "wake", .due_at_ms = 10_000 } },
        .{ .complete_deferred = .{ .address = .{ .execution_id = "parent", .flow = "fixture", .name = "childDone" }, .exit_json = "null", .completed_at_ms = 20 } },
        .{ .transition = .{ .id = "root", .status = .completed, .state_json = main_state, .finished_at_ms = 20 } },
    };
    var initial: native.Batch = undefined;
    const applied = blockedReader: {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const snapshot = try open(&read_store, arena.allocator(), io);
        defer snapshot.close(snapshot.context, io);
        initial = .{ .operation_id = "root-drive", .expected = snapshot.position.?, .mutations = mutations };
        const committed = (try store.publish(allocator, io, initial)).committed;
        try std.testing.expect(committed.revision > initial.expected.revision);
        try std.testing.expectEqual(initial.expected.source, committed.source);
        const old = try snapshot.latest(snapshot.context, arena.allocator(), io, "root");
        try std.testing.expectEqual(.running, old.?.status);
        try std.testing.expectEqual(@as(?routing.Round, null), try snapshot.latest(snapshot.context, arena.allocator(), io, "child"));
        try std.testing.expectEqual(@as(?i64, null), try snapshot.next_wake(snapshot.context, io, "parent"));
        break :blockedReader committed;
    };
    {
        var routes = try read_store.service().routes(allocator, io, "root");
        defer routes.deinit();
        try std.testing.expectEqual(@as(usize, 2), routes.starts.len);
        try std.testing.expectEqualStrings("next", routes.starts[0].executionId);
        try std.testing.expectEqualStrings("child", routes.starts[1].executionId);
        try std.testing.expectEqual(@as(usize, 0), routes.wakes.len);
    }

    // Reopen the writer with a different incarnation. Its confirmed receipt
    // can be read, but past ownership cannot authorize another transition.
    var b = try sqlite.Connection.open(&library, io, path, .{});
    defer b.close() catch |err| std.log.err("closing reopened routing writer fixture: {t}", .{err});
    var writer_b: db.DurableWriter = .{ .client = b.service(), .allocator = allocator, .io = io, .observer = observer };
    var restarted = store;
    restarted.writer = &writer_b;
    restarted.scope.owner = .{ .host_id = "fixture-host", .pid = 43, .nonce = "restart" };
    try restarted.initialize();
    const duplicate = (try restarted.publish(allocator, io, initial)).duplicate;
    try std.testing.expectEqualDeep(applied, duplicate);
    // The reverse edge would close the committed child -> root ancestry.
    var edges = store;
    edges.scope.owner = null;
    try std.testing.expectError(error.RunParentCycleError, edges.publish(allocator, io, .{
        .expected = applied,
        .operation_id = "cycle",
        .mutations = &.{.{ .link = .{ .child = "root", .parent = "child" } }},
    }));
    try std.testing.expectEqualDeep(applied, try position(&read_store, allocator, io));

    var edited = initial;
    edited.mutations = &.{.{ .link = .{ .child = "child", .parent = "root" } }};
    try std.testing.expectError(error.IntentConflict, restarted.publish(allocator, io, edited));
    edited.operation_id = "late";
    try std.testing.expectError(error.SnapshotChanged, restarted.publish(allocator, io, edited));
    edited.expected = applied;
    try std.testing.expectError(error.FenceLost, restarted.publish(allocator, io, edited));

    try activateNext(&writer_a);
    const next_scope: native.Scope = .{
        .source = source,
        .execution_id = "next",
        .owner = owner,
        .related = &.{ "root", "cleanup", "parent", "child" },
    };
    const follow: native.SqliteWriter = .{ .writer = &writer_b, .digest = .standard, .scope = next_scope };
    const next_batch: native.Batch = .{
        .expected = try position(&read_store, allocator, io),
        .operation_id = "next-drive",
        .mutations = &.{
            .{ .admit = .{ .id = "cleanup", .created_at_ms = 21, .state_json = payload } },
            .{ .transition = .{ .id = "next", .status = .cancelled, .state_json = "{\"parentExecutionId\":\"parent\",\"cancellation\":{\"run\":\"cleanup\"}}", .finished_at_ms = 22, .cancel_guard = .cancel_present } },
        },
    };
    var forbidden = next_batch;
    forbidden.mutations = &.{.{ .link = .{ .child = "unrelated", .parent = "next" } }};
    try std.testing.expectError(error.ScopeMismatch, follow.publish(allocator, io, forbidden));
    forbidden.mutations = &.{.{ .transition = .{ .id = "next", .status = .completed, .state_json = "{\"parentExecutionId\":\"unrelated\"}", .finished_at_ms = 22 } }};
    try std.testing.expectError(error.ScopeMismatch, follow.publish(allocator, io, forbidden));
    try std.testing.expectEqualDeep(next_batch.expected, try position(&read_store, allocator, io));
    var cancel_guard = next_batch;
    cancel_guard.mutations = &.{.{ .transition = .{ .id = "next", .status = .completed, .state_json = "{}", .finished_at_ms = 22 } }};
    try std.testing.expectError(error.GuardFailed, follow.publish(allocator, io, cancel_guard));

    try fixtureSql(&writer_a, "CREATE TRIGGER fail_route BEFORE INSERT ON flows_routing_receipts WHEN NEW.operation_id = 'next-drive' BEGIN SELECT RAISE(ABORT,'synthetic receipt failure'); END");
    try std.testing.expectError(error.RouteFailed, follow.publish(allocator, io, next_batch));
    try std.testing.expectEqualDeep(next_batch.expected, try position(&read_store, allocator, io));
    try absent(&read_store, allocator, io, "cleanup");
    try fixtureSql(&writer_a, "DROP TRIGGER fail_route");

    var fault: CommitFault = .{ .client = writer_b.client, .armed = true };
    writer_b.client = fault.service();
    try std.testing.expectError(error.CommitUncertain, follow.publish(allocator, io, next_batch));
    try std.testing.expect(!fault.armed);
    writer_b.client = fault.client;
    const second = (try follow.publish(allocator, io, next_batch)).duplicate;
    try std.testing.expectEqualDeep(second, try position(&read_store, allocator, io));
    {
        var routes = try read_store.service().routes(allocator, io, "next");
        defer routes.deinit();
        try std.testing.expectEqual(@as(usize, 2), routes.starts.len);
        try std.testing.expectEqualStrings("child", routes.starts[0].executionId);
        try std.testing.expectEqualStrings("cleanup", routes.starts[1].executionId);
        try std.testing.expectEqual(@as(usize, 1), routes.wakes.len);
        try std.testing.expectEqualStrings("parent", routes.wakes[0]);
        try sendProjectedRoutes(allocator, io, routes);
    }

    const parent: native.SqliteWriter = .{ .writer = &writer_a, .digest = .standard, .scope = .{ .source = source, .execution_id = "parent" } };
    const consumed: native.Batch = .{ .expected = second, .operation_id = "consume", .mutations = &.{
        .{ .consume_deferred = .{ .address = .{ .execution_id = "parent", .flow = "fixture", .name = "childDone" }, .consumed_at_ms = 32 } },
    } };
    const consumed_position = (try parent.publish(allocator, io, consumed)).committed;
    try std.testing.expectEqual(second.revision + 1, consumed_position.revision);
    {
        var routes = try read_store.service().routes(allocator, io, "next");
        defer routes.deinit();
        try std.testing.expectEqual(@as(usize, 0), routes.wakes.len);
    }
    try racingReceipts(allocator, io, &writer_a, &writer_b, consumed_position);
    try fixtureSql(&writer_a, "UPDATE flows_run_source SET source = 'fedcba9876543210fedcba9876543210' WHERE singleton=1");
    try std.testing.expectError(error.SourceChanged, restarted.publish(allocator, io, initial));
    try std.testing.expectError(error.SourceChanged, restarted.initialize());
}

fn sendProjectedRoutes(allocator: Allocator, io: std.Io, routes: routing.Routes) !void {
    const Endpoint = struct {
        starts: usize = 0,
        wakes: usize = 0,

        fn auth(_: ?*anyopaque, _: std.Io, target: transport.Target, action: transport.Action, proof: transport.Proof) (Allocator.Error || std.Io.Cancelable || error{AuthorizationUnavailable})!transport.Decision {
            if (proof == null or !std.mem.eql(u8, target.namespace, "EXECUTION")) return .denied;
            return switch (action) {
                .start => if (std.mem.eql(u8, target.execution_id, "child") or std.mem.eql(u8, target.execution_id, "cleanup"))
                    .authorized
                else
                    .denied,
                .wake => if (std.mem.eql(u8, target.execution_id, "parent")) .authorized else .denied,
                else => .denied,
            };
        }

        fn send(context: ?*anyopaque, alloc: Allocator, _: std.Io, message: transport.Outbound) (Allocator.Error || std.Io.Cancelable || error{RouteFailed})!u16 {
            const endpoint: *@This() = @ptrCast(@alignCast(context orelse return error.RouteFailed));
            if (std.mem.eql(u8, message.url, "https://object/start")) {
                var intent = wire.decode(alloc, message.body orelse return error.RouteFailed, .{}) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.RouteFailed,
                };
                defer intent.deinit();
                if (!std.mem.eql(u8, intent.value.flow, "fixture") or
                    !std.mem.eql(u8, intent.value.executionId, message.target.execution_id) or
                    intent.value.payload != .integer or intent.value.payload.integer != 9) return error.RouteFailed;
                endpoint.starts += 1;
            } else if (std.mem.eql(u8, message.url, "https://object/wake") and message.body == null) {
                endpoint.wakes += 1;
            } else return error.RouteFailed;
            return 200;
        }
    };
    var endpoint: Endpoint = .{};
    const router: transport.Router = .{
        .allocator = allocator,
        .namespace = "EXECUTION",
        .transport = .{ .context = &endpoint, .send = Endpoint.send },
        .authorization = .{ .context = null, .check = Endpoint.auth },
        .proof = &endpoint,
    };
    const service = router.service();
    for (routes.starts) |intent| try service.start(service.context, io, intent);
    for (routes.wakes) |id| try service.wake(service.context, io, id);
    try std.testing.expectEqual(@as(usize, 2), endpoint.starts);
    try std.testing.expectEqual(@as(usize, 1), endpoint.wakes);
}

fn racingReceipts(allocator: Allocator, io: std.Io, a: *db.DurableWriter, b: *db.DurableWriter, expected: routing.Position) !void {
    const one: native.SqliteWriter = .{ .writer = a, .digest = .standard, .scope = .{ .source = source, .execution_id = "joining" } };
    const two: native.SqliteWriter = .{ .writer = b, .digest = .standard, .scope = one.scope };
    const batch: native.Batch = .{ .expected = expected, .operation_id = "elected", .mutations = &.{
        .{ .admit = .{ .id = "joining", .created_at_ms = 30, .state_json = payload } },
    } };
    var racing = try io.concurrent(native.SqliteWriter.publish, .{ one, allocator, io, batch });
    defer if (racing.any_future != null) {
        if (racing.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.err("closing concurrent routing publication: {t}", .{err});
        }
    };
    const right = try two.publish(allocator, io, batch);
    const left = try racing.await(io);
    try std.testing.expect(std.meta.activeTag(left) != std.meta.activeTag(right));
    const saved = if (left == .committed) left.committed else right.committed;
    const prior = if (left == .duplicate) left.duplicate else right.duplicate;
    try std.testing.expectEqualDeep(saved, prior);
    try std.testing.expectEqual(expected.revision + 1, saved.revision);
}

fn open(store: *reader.SqliteStore, allocator: Allocator, io: std.Io) routing.Error!routing.Snapshot {
    const backend = store.backend();
    return backend.open(backend.context, allocator, io);
}

fn position(store: *reader.SqliteStore, allocator: Allocator, io: std.Io) !routing.Position {
    const snapshot = try open(store, allocator, io);
    defer snapshot.close(snapshot.context, io);
    return snapshot.position orelse error.InvalidRouteState;
}

fn absent(store: *reader.SqliteStore, allocator: Allocator, io: std.Io, id: []const u8) !void {
    const snapshot = try open(store, allocator, io);
    defer snapshot.close(snapshot.context, io);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    try std.testing.expect((try snapshot.latest(snapshot.context, scratch.allocator(), io, id)) == null);
}

fn activateNext(writer: *db.DurableWriter) !void {
    try fixtureSql(writer,
        \\UPDATE flows_runs SET status='running', owner_host_id='fixture-host',
        \\ owner_pid=42, owner_nonce='original', heartbeat_at_ms=120, cancel_requested_at_ms=121
        \\ WHERE run_id='next'
    );
}

fn fixtureSql(writer: *db.DurableWriter, sql: []const u8) !void {
    const Statement = struct {
        sql: []const u8,

        fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
            const statement: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            _ = try tx.execute(statement.sql, &.{}, null);
        }
    };
    var statement: Statement = .{ .sql = sql };
    try writer.write(.{ .context = &statement, .run = Statement.run });
}

fn seed(client: db.SqlClient, allocator: Allocator, io: std.Io) !void {
    const statements: []const []const u8 = &.{
        "PRAGMA journal_mode=WAL",
        "CREATE TABLE flows_run_source(singleton INTEGER PRIMARY KEY CHECK(singleton=1),source TEXT NOT NULL,revision INTEGER NOT NULL)",
        "INSERT INTO flows_run_source VALUES (1,'0123456789abcdef0123456789abcdef',0)",
        \\CREATE TABLE flows_runs (
        \\run_id TEXT PRIMARY KEY,status TEXT NOT NULL,created_at_ms INTEGER NOT NULL,started_at_ms INTEGER,finished_at_ms INTEGER,
        \\owner_host_id TEXT,owner_pid INTEGER,owner_nonce TEXT,heartbeat_at_ms INTEGER,
        \\claim_host_id TEXT,claim_pid INTEGER,claim_nonce TEXT,claimed_at_ms INTEGER,
        \\parent_run_id TEXT REFERENCES flows_runs(run_id),lineage_id TEXT,round_ordinal INTEGER,
        \\cancel_requested_at_ms INTEGER,waiting_reason TEXT,waiting_wake_at_ms INTEGER,waiting_token TEXT,waiting_request TEXT,
        \\state_json TEXT NOT NULL CHECK(json_valid(state_json)),
        \\CHECK((status='running' AND owner_host_id IS NOT NULL AND owner_pid IS NOT NULL AND owner_nonce IS NOT NULL AND heartbeat_at_ms IS NOT NULL)
        \\ OR (status<>'running' AND owner_host_id IS NULL AND owner_pid IS NULL AND owner_nonce IS NULL AND heartbeat_at_ms IS NULL))
        \\)
        ,
        "CREATE UNIQUE INDEX flows_runs_lineage_idx ON flows_runs(lineage_id,round_ordinal)",
        "CREATE TABLE flows_run_changes(run_id TEXT PRIMARY KEY,revision INTEGER NOT NULL UNIQUE,deleted INTEGER NOT NULL)",
        \\CREATE TRIGGER flows_runs_revision_insert AFTER INSERT ON flows_runs BEGIN
        \\ UPDATE flows_run_source SET revision=revision+1 WHERE singleton=1;
        \\ INSERT INTO flows_run_changes SELECT NEW.run_id,revision,0 FROM flows_run_source WHERE singleton=1
        \\ ON CONFLICT(run_id) DO UPDATE SET revision=excluded.revision,deleted=excluded.deleted;
        \\END
        ,
        \\CREATE TRIGGER flows_runs_revision_update AFTER UPDATE ON flows_runs BEGIN
        \\ UPDATE flows_run_source SET revision=revision+1 WHERE singleton=1;
        \\ INSERT INTO flows_run_changes SELECT NEW.run_id,revision,0 FROM flows_run_source WHERE singleton=1
        \\ ON CONFLICT(run_id) DO UPDATE SET revision=excluded.revision,deleted=excluded.deleted;
        \\END
        ,
        \\CREATE TABLE flows_run_parents(
        \\ child_id TEXT NOT NULL REFERENCES flows_runs(run_id),parent_id TEXT NOT NULL REFERENCES flows_runs(run_id),
        \\ seq INTEGER NOT NULL,PRIMARY KEY(child_id,parent_id))
        ,
        \\CREATE TABLE flows_deferred_completions(
        \\ flow_name TEXT NOT NULL,execution_id TEXT NOT NULL REFERENCES flows_runs(run_id),deferred_name TEXT NOT NULL,
        \\ exit_json TEXT NOT NULL CHECK(json_valid(exit_json)),metadata_json TEXT,completed_at_ms INTEGER NOT NULL,consumed_at_ms INTEGER,
        \\ PRIMARY KEY(flow_name,execution_id,deferred_name))
        ,
        \\CREATE TABLE flows_clock_deadlines(
        \\ flow_name TEXT NOT NULL,execution_id TEXT NOT NULL REFERENCES flows_runs(run_id),clock_name TEXT NOT NULL,
        \\ deferred_name TEXT NOT NULL,due_at_ms INTEGER NOT NULL,completed_at_ms INTEGER,PRIMARY KEY(flow_name,execution_id,clock_name))
        ,
        \\INSERT INTO flows_runs (run_id,status,created_at_ms,owner_host_id,owner_pid,owner_nonce,heartbeat_at_ms,waiting_reason,state_json)
        \\ VALUES ('root','running',1,'fixture-host',42,'original',2,NULL,'{}'),
        \\ ('parent','suspended',1,NULL,NULL,NULL,NULL,'deferred','{}'),
        \\ ('unrelated','pending',1,NULL,NULL,NULL,NULL,NULL,'{}')
        ,
    };
    for (statements) |sql| _ = try client.execute(allocator, io, sql, &.{}, null);
}

const CommitFault = struct {
    client: db.SqlClient,
    armed: bool,

    fn service(fault: *CommitFault) db.SqlClient {
        return .{ .context = fault, .dialect = .sqlite, .vtable = &.{ .control = control, .execute = execute } };
    }

    fn control(context: *anyopaque, io: std.Io, command: db.Command) db.DatabaseError!void {
        const fault: *CommitFault = @ptrCast(@alignCast(context));
        try fault.client.control(io, command);
        if (command == .commit and fault.armed) {
            fault.armed = false;
            return error.DatabaseIo;
        }
    }

    fn execute(context: *anyopaque, allocator: Allocator, io: std.Io, sql: []const u8, args: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        const fault: *CommitFault = @ptrCast(@alignCast(context));
        return fault.client.execute(allocator, io, sql, args, sink);
    }
};

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn now(_: ?*anyopaque, _: std.Io) i64 {
    return 35_000;
}
