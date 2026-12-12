//! Synthetic topology and disposable SQLite graph evidence fixtures.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const upstream = @import("../journal_upstream_store.zig");
const migrations = @import("../journal_upstream_sql.zig");
const engine_sql = @import("../engine_store_upstream/migrations.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const bridge = @import("engine_projection.zig");
const graph = @import("engine_projection_graph.zig");
const topology = @import("engine_projection_graph_topology.zig");
const journal = @import("../journal.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const root = "native-root";
const target = "control-root";

test "engine projection graph preserves queued siblings and lineage order and rejects corrupt topology" {
    const allocator = testing.allocator;
    const io = testing.io;
    var fake: TopologyFixture = .{};
    var snapshot = try topology.capture(allocator, io, fake.view(), root, .{});
    defer snapshot.deinit();
    const ordered = [_][]const u8{ root, "a", "b", "a-round", "a-child", "b-round", "b-child" };
    try testing.expectEqual(ordered.len, snapshot.members.len);
    for (snapshot.members, ordered) |member, id| try testing.expectEqualStrings(id, member.id);
    try testing.expectEqual(@as(usize, 5), snapshot.edges.len);

    const faults = [_]TopologyFixture.Fault{ .foreign_parent, .orphan, .foreign_lineage, .missing_round, .duplicate_edge, .cycle, .lineage_cycle };
    for (faults) |fault| {
        fake.fault = fault;
        try testing.expectError(error.DecodeFailed, topology.capture(allocator, io, fake.view(), root, .{}));
    }
    fake.fault = .none;
    try testing.expectError(error.ProjectionFailed, topology.capture(allocator, io, fake.view(), root, .{ .members = 3 }));
    try testing.expectError(error.ProjectionFailed, topology.capture(allocator, io, fake.view(), root, .{ .edges = 2 }));
}

const TopologyFixture = struct {
    const Fault = enum { none, foreign_parent, orphan, foreign_lineage, missing_round, duplicate_edge, cycle, lineage_cycle };
    fault: Fault = .none,
    const members = [_]graph.Member{
        .{ .id = root, .generation = .{}, .status = .completed, .tail = 0 },
        .{ .id = "a", .generation = .{}, .status = .running, .tail = 0 },
        .{ .id = "b", .generation = .{}, .status = .completed, .tail = 0 },
        .{ .id = "a-round", .generation = .{}, .status = .completed, .tail = 0, .lineage_id = "a", .ordinal = 1, .lineage_parent = "a" },
        .{ .id = "b-round", .generation = .{}, .status = .completed, .tail = 0, .lineage_id = "b", .ordinal = 1, .lineage_parent = "b" },
        .{ .id = "a-child", .generation = .{}, .status = .completed, .tail = 0 },
        .{ .id = "b-child", .generation = .{}, .status = .completed, .tail = 0 },
    };

    fn view(fixture: *TopologyFixture) topology.View {
        return .{ .context = fixture, .member = member, .lineage = lineage, .children = children };
    }

    fn member(_: ?*anyopaque, _: Allocator, id: []const u8) graph.Error!?graph.Member {
        for (members) |item| if (eql(item.id, id)) return item;
        return null;
    }

    fn lineage(context: ?*anyopaque, allocator: Allocator, id: []const u8, _: usize) graph.Error![]const graph.Member {
        const fixture: *TopologyFixture = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        const entry = (try member(null, allocator, id)) orelse return error.DecodeFailed;
        if (eql(id, "b") and fixture.fault == .foreign_lineage) return &.{ members[2], members[3] };
        if (eql(id, "a") and fixture.fault == .missing_round) return &.{members[1]};
        var rows: std.ArrayList(graph.Member) = .empty;
        for (members) |item| {
            if (eql(item.rootId(), entry.rootId())) try rows.append(allocator, item);
        }
        return rows.items;
    }

    fn children(context: ?*anyopaque, _: Allocator, id: []const u8, _: usize) graph.Error![]const graph.Edge {
        const fixture: *TopologyFixture = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        if (eql(id, root)) {
            if (fixture.fault == .foreign_parent) return &.{.{ .parent_id = "other-root", .child_id = "a", .sequence = 1 }};
            if (fixture.fault == .orphan) return &.{.{ .parent_id = root, .child_id = "missing", .sequence = 1 }};
            if (fixture.fault == .duplicate_edge) return &.{
                .{ .parent_id = root, .child_id = "a", .sequence = 1 },
                .{ .parent_id = root, .child_id = "a", .sequence = 2 },
            };
            return &.{
                .{ .parent_id = root, .child_id = "a", .sequence = 1 },
                .{ .parent_id = root, .child_id = "b", .sequence = 2 },
            };
        }
        if (eql(id, "a")) {
            if (fixture.fault == .missing_round) return &.{.{ .parent_id = "a", .child_id = "a-round", .sequence = 3 }};
            return &.{.{ .parent_id = "a", .child_id = "a-child", .sequence = 3 }};
        }
        if (eql(id, "b")) return &.{
            .{ .parent_id = "b", .child_id = "a-child", .sequence = 4 },
            .{ .parent_id = "b", .child_id = "b-child", .sequence = 5 },
        };
        if (eql(id, "a-child") and fixture.fault == .cycle)
            return &.{.{ .parent_id = "a-child", .child_id = root, .sequence = 6 }};
        if (eql(id, "a-round") and fixture.fault == .lineage_cycle)
            return &.{.{ .parent_id = "a-round", .child_id = "a", .sequence = 6 }};
        return &.{};
    }
};

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    try orderedAndReady(allocator, io, &library);
    try membershipRace(allocator, io, &library, .detach);
    try membershipRace(allocator, io, &library, .rewind);
    try graphCap(allocator, io, &library);
    try liveChildKeepsPublishing(allocator, io, &library);
    try persistedCycle(allocator, io, &library);
}

fn persistedCycle(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    try fixture.engine_writer.write(.{ .context = null, .run = smallGraph });
    try fixture.engine_writer.write(.{ .context = null, .run = cycleToRoot });
    try fixture.event(root, "untouched");
    var project = try graph.Projector.init(allocator, fixture.options());
    defer project.deinit();
    try testing.expectError(error.DecodeFailed, project.catchUp(io, 4));
    var rows = try fixture.destination.control.entries(allocator, .{ .run_id = target, .limit = 8 }, null);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 0), rows.entries.len);
}

fn liveChildKeepsPublishing(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    try fixture.engine_writer.write(.{ .context = null, .run = smallGraph });
    try fixture.engine_writer.write(.{ .context = null, .run = pendingA });
    try fixture.event(root, "root result");
    try fixture.event("a", "live child");
    fixture.append_child_tail = true;
    var project = try graph.Projector.init(allocator, fixture.options());
    defer project.deinit();
    const result = try project.catchUp(io, 4);
    try testing.expectEqual(.changed, result.status);
    try testing.expectEqual(@as(?u64, 0), result.root_ready.?.through);
    try testing.expect(!result.all_terminal);
    try testing.expect(!fixture.race_failed);
}

fn orderedAndReady(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    try fixture.engine_writer.write(.{ .context = null, .run = largeGraph });
    for ([_][]const u8{ root, "a", "b", "a-round", "a-child", "b-round", "b-child", "native-root-lookalike" }) |id| {
        try fixture.event(id, "synthetic evidence");
    }
    try fixture.event(root, "root tail");

    var project = try graph.Projector.init(allocator, fixture.options());
    defer project.deinit();
    fixture.allowed = false;
    try testing.expectError(error.FenceLost, project.catchUp(io, 1));
    var unauthorized = try fixture.destination.control.entries(allocator, .{ .run_id = target, .limit = 1 }, null);
    defer unauthorized.deinit();
    try testing.expectEqual(@as(usize, 0), unauthorized.entries.len);
    fixture.allowed = true;
    fixture.lose_child_ack = true;
    try testing.expectEqual(.pending, (try project.catchUp(io, 1)).status);
    try testing.expectError(error.SinkFailed, project.catchUp(io, 1));
    const root_ready = try project.catchUp(io, 1);
    try testing.expectEqual(.drained, root_ready.status);
    try testing.expectEqual(@as(?u64, 1), root_ready.root_ready.?.through);
    try testing.expect(!root_ready.all_terminal);

    var entries = try fixture.destination.control.entries(allocator, .{ .run_id = target, .limit = 32 }, null);
    defer entries.deinit();
    const copied = [_][]const u8{ root, root, "a", "b", "a-round", "a-child", "b-round", "b-child" };
    try testing.expectEqual(copied.len + 1, entries.entries.len);
    try testing.expectEqualStrings(bridge.bound_event, entries.entries[0].event_type);
    for (entries.entries[1..], copied) |entry, id| {
        try testing.expectEqualStrings(bridge.copied_event, entry.event_type);
        const value = try parse(allocator, entry.payload_json);
        defer value.deinit();
        try testing.expectEqualStrings(id, value.value.object.get("executionId").?.string);
    }

    try fixture.event("a", "terminal result");
    try fixture.engine_writer.write(.{ .context = null, .run = finishA });
    const complete = try project.catchUp(io, 1);
    try testing.expect(complete.all_terminal);
    try testing.expectEqual(@as(?u64, 1), complete.root_ready.?.through);

    var restarted = try graph.Projector.init(allocator, fixture.options());
    defer restarted.deinit();
    try testing.expect((try restarted.catchUp(io, 3)).all_terminal);
    var recovered = try fixture.destination.control.entries(allocator, .{ .run_id = target, .limit = 32 }, null);
    defer recovered.deinit();
    try testing.expectEqual(copied.len + 2, recovered.entries.len);
}

const Race = enum { detach, rewind };

fn membershipRace(allocator: Allocator, io: Io, library: *const sqlite.Library, race: Race) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    try fixture.engine_writer.write(.{ .context = null, .run = smallGraph });
    try fixture.event(root, "root proof");
    try fixture.event("a", "old child body");
    fixture.race = race;
    var project = try graph.Projector.init(allocator, fixture.options());
    defer project.deinit();
    try testing.expectEqual(.changed, (try project.catchUp(io, 4)).status);
    try testing.expect(!fixture.race_failed);

    var early = try fixture.destination.control.entries(allocator, .{ .run_id = target, .limit = 16 }, null);
    defer early.deinit();
    try testing.expectEqual(@as(usize, 2), early.entries.len);
    try testing.expectEqualStrings(bridge.copied_event, early.entries[1].event_type);

    const settled = try project.catchUp(io, 4);
    try testing.expectEqual(.drained, settled.status);
    try testing.expect(settled.all_terminal);
    var final = try fixture.destination.control.entries(allocator, .{ .run_id = target, .limit = 16 }, null);
    defer final.deinit();
    switch (race) {
        .detach => try testing.expectEqual(@as(usize, 2), final.entries.len),
        .rewind => {
            try testing.expectEqual(@as(usize, 4), final.entries.len);
            try testing.expectEqualStrings(bridge.gap_event, final.entries[2].event_type);
            try testing.expect(std.mem.indexOf(u8, final.entries[3].payload_json, "\"body\":\"rewound child\"") != null);
            try testing.expect(std.mem.indexOf(u8, final.entries[3].payload_json, "\"generation\":1") != null);
        },
    }
}

fn graphCap(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    try fixture.engine_writer.write(.{ .context = null, .run = smallGraph });
    try fixture.event(root, "captured");
    const catalog = fixture.reader.catalog();
    var snapshot = try catalog.snapshot(catalog.context, allocator, io, root, .{});
    defer snapshot.deinit();
    try fixture.event(root, "after snapshot");
    var bounded = try bridge.Projector.init(allocator, .{
        .scope = .{ .control_run_id = target, .execution_id = root },
        .authority = .{ .context = &fixture, .verify = Fixture.authorize },
        .source = fixture.reader.source(),
        .destination = fixture.destination.service(),
        .digest = .standard,
    });
    defer bounded.deinit();
    const expected = snapshot.members[0];
    const pass = try bounded.catchUpThrough(io, 2, .{ .generation = expected.generation, .through = expected.tail });
    try testing.expectEqual(.drained, pass.status);
    try testing.expectEqual(@as(?u64, 0), pass.position.?.sequence);
    const pending = try bounded.catchUpThrough(io, 2, .{ .generation = .{ .value = 1 }, .through = 1 });
    try testing.expectEqual(.pending, pending.status);
    try testing.expectEqual(@as(u53, 0), pending.position.?.generation.value);
    var rows = try fixture.destination.control.entries(allocator, .{ .run_id = target, .limit = 8 }, null);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 2), rows.entries.len);
    try testing.expect(std.mem.indexOf(u8, rows.entries[1].payload_json, "after snapshot") == null);
}

const Fixture = struct {
    allocator: Allocator,
    tmp: testing.TmpDir,
    engine: sqlite.Connection,
    read: sqlite.Connection,
    control: sqlite.Connection,
    engine_writer: database.DurableWriter,
    read_writer: database.DurableWriter,
    control_writer: database.DurableWriter,
    reader: graph.sql.Reader,
    destination: bridge.sql.Destination,
    allowed: bool = true,
    lose_child_ack: bool = false,
    race: ?Race = null,
    race_failed: bool = false,
    append_child_tail: bool = false,

    fn init(fixture: *Fixture, allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
        fixture.* = .{
            .allocator = allocator,
            .tmp = testing.tmpDir(.{}),
            .engine = undefined,
            .read = undefined,
            .control = undefined,
            .engine_writer = undefined,
            .read_writer = undefined,
            .control_writer = undefined,
            .reader = undefined,
            .destination = undefined,
        };
        errdefer fixture.tmp.cleanup();
        var root_path: [Io.Dir.max_path_bytes]u8 = undefined;
        const size = try fixture.tmp.dir.realPath(io, &root_path);
        const path = try std.fmt.allocPrintSentinel(allocator, "{s}/native.sqlite", .{root_path[0..size]}, 0);
        defer allocator.free(path);
        fixture.engine = try sqlite.Connection.open(library, io, path, .{});
        errdefer close(&fixture.engine);
        fixture.control = try sqlite.Connection.open(library, io, ":memory:", .{});
        errdefer close(&fixture.control);
        const observer: database.WriteObserver = .{ .context = null, .event = reportDatabase };
        fixture.engine_writer = .{ .client = fixture.engine.service(), .io = io, .allocator = allocator, .observer = observer };
        fixture.control_writer = .{ .client = fixture.control.service(), .io = io, .allocator = allocator, .observer = observer };
        var source_migrations = try engine_sql.run(allocator, &fixture.engine_writer, .{});
        defer source_migrations.deinit();
        try fixture.engine_writer.write(.{ .context = null, .run = archive.initialize });
        var control_migrations = try migrations.run(allocator, &fixture.control_writer);
        defer control_migrations.deinit();
        fixture.read = try sqlite.Connection.open(library, io, path, .{ .read_only = true });
        fixture.read_writer = .{ .client = fixture.read.service(), .io = io, .allocator = allocator, .observer = observer };
        fixture.reader = .{ .archive = .{ .engine = .{ .writer = &fixture.read_writer, .consensus = .sql } } };
        fixture.destination = .{
            .control = .{ .writer = &fixture.control_writer, .consensus = .sql },
            .services = .{ .clock = .{ .context = null, .now = now }, .redactor = .structural, .digest = .standard },
        };
    }

    fn deinit(fixture: *Fixture) void {
        close(&fixture.read);
        close(&fixture.control);
        close(&fixture.engine);
        fixture.tmp.cleanup();
    }

    fn options(fixture: *Fixture) graph.Options {
        return .{
            .scope = .{ .control_run_id = target, .execution_id = root },
            .authority = .{ .context = fixture, .verify = authorize },
            .catalog = fixture.reader.catalog(),
            .source = fixture.reader.source(),
            .destination = .{ .context = fixture, .append = write },
            .digest = .standard,
            .on_record = .{ .context = fixture, .observe = observe },
            .page_size = 1,
        };
    }

    fn event(fixture: *Fixture, id: []const u8, body: []const u8) !void {
        const store: upstream.Store = .{ .writer = &fixture.engine_writer, .consensus = .sql };
        var arena: std.heap.ArenaAllocator = .init(fixture.allocator);
        defer arena.deinit();
        const fields = @import("action_fact_wire.zig");
        _ = try store.append(fixture.allocator, .{
            .run_id = id,
            .source_id = "native-fixture",
            .event_type = "flows.engine.fixture",
            .payload = try fields.record(arena.allocator(), &.{.{ "body", fields.text(body) }}),
        }, .unfenced, fixture.destination.services);
    }

    fn authorize(context: ?*const anyopaque, _: Allocator, io: Io, pair: bridge.Binding) graph.Error!bool {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return false));
        try io.checkCancel();
        return fixture.allowed and eql(pair.control_run_id, target) and eql(pair.execution_id, root);
    }

    fn write(context: ?*const anyopaque, allocator: Allocator, io: Io, input: journal.Input) graph.Error!journal.DurableReceipt {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.SinkFailed)));
        const sink = fixture.destination.service();
        const receipt = try sink.append(sink.context, allocator, io, input);
        if (fixture.lose_child_ack and eql(input.event_type, bridge.copied_event) and eql(input.payload.object.get("executionId").?.string, "a")) {
            fixture.lose_child_ack = false;
            return error.SinkFailed;
        }
        return receipt;
    }

    fn observe(context: ?*const anyopaque, _: Io, entry: journal.Entry, _: bridge.Generation) Io.Cancelable!void {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return)));
        if (!eql(entry.run_id, "a")) return;
        if (fixture.append_child_tail) fixture.event("a", "new detached evidence") catch {
            fixture.race_failed = true;
        };
        const race = fixture.race orelse return;
        fixture.race = null;
        const update: @FieldType(database.Body, "run") = switch (race) {
            .detach => detachA,
            .rewind => rewindA,
        };
        fixture.engine_writer.write(.{ .context = null, .run = update }) catch {
            fixture.race_failed = true;
        };
    }
};

fn largeGraph(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json,parent_run_id,lineage_id,round_ordinal) VALUES " ++
        "('native-root','completed',1,'{}',NULL,NULL,NULL),('a','pending',1,'{}',NULL,NULL,NULL),('b','completed',1,'{}',NULL,NULL,NULL)," ++
        "('a-round','completed',1,'{}','a','a',1),('b-round','completed',1,'{}','b','b',1)," ++
        "('a-child','completed',1,'{}',NULL,NULL,NULL),('b-child','completed',1,'{}',NULL,NULL,NULL)," ++
        "('native-root-lookalike','completed',1,'{}',NULL,NULL,NULL)", &.{}, null);
    _ = try tx.execute("INSERT INTO flows_run_parents (parent_id,child_id,seq) VALUES " ++
        "('native-root','a',1),('native-root','b',2),('a','a-child',3),('b','a-child',4),('b','b-child',5)", &.{}, null);
}

fn smallGraph(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('native-root','completed',1,'{}'),('a','completed',1,'{}')", &.{}, null);
    _ = try tx.execute("INSERT INTO flows_run_parents (parent_id,child_id,seq) VALUES ('native-root','a',1)", &.{}, null);
}

fn finishA(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_runs SET status='completed',finished_at_ms=7 WHERE run_id='a'", &.{}, null);
}

fn pendingA(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_runs SET status='pending',finished_at_ms=NULL WHERE run_id='a'", &.{}, null);
}

fn cycleToRoot(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_run_parents (parent_id,child_id,seq) VALUES ('a','native-root',2)", &.{}, null);
}

fn detachA(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("DELETE FROM flows_run_parents WHERE parent_id='native-root' AND child_id='a'", &.{}, null);
}

fn rewindA(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_journal_generations (run_id,generation,after_seq) VALUES ('a',1,-1)", &.{}, null);
    _ = try tx.execute("UPDATE flows_journal_events SET payload_json=?1 WHERE run_id='a' AND seq=0", &.{.{ .text = "{\"body\":\"rewound child\"}" }}, null);
}

fn parse(allocator: Allocator, text: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, allocator, text, .{});
}

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn now(_: ?*anyopaque, _: Io) graph.Error!u64 {
    return 42;
}

fn reportDatabase(_: ?*anyopaque, event: database.WriteObserver.Event, err: database.DatabaseError) void {
    std.log.warn("fixture database {t}: {t}", .{ event, err });
}

fn close(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("fixture SQLite close failed: {t}", .{err});
}
