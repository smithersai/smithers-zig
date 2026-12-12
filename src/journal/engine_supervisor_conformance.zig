//! Durable supervisor fixtures using independently opened SQLite catalogs.
const std = @import("std");
const database = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const upstream = @import("../journal_upstream_store.zig");
const journal = @import("../journal.zig");
const migrations = @import("../journal_upstream_sql.zig");
const engine_sql = @import("../engine_store_upstream/migrations.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const bridge = @import("engine_projection.zig");
const supervisor = @import("engine_supervisor.zig");
const control = @import("../control/read.zig");
const engine_store = @import("../engine_store.zig");
const local_runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const root_id = "root";
const plan_id = "approved-plan";
const awaiting = "{\"version\":1,\"flowName\":\"agent/run\",\"payload\":{\"planId\":\"approved-plan\",\"runId\":\"copy of an old fork input\"}}";
const observed_start = "engine-observation:895daa0643023f8e450d81ec42333277b21837d70f75afb99ce0c6c0842aec7a";
const observed_settlement = "engine-observation:a42a136582775cfe3226d4c30c2d8f71164cc0f40a982183e27cd6330d544935";

test "engine supervisor Control catalog preserves the injected run authority" {
    const Catalog = struct {
        fn find(_: *const anyopaque, _: Allocator, _: Io, id: []const u8, _: ?@import("../control/protocol.zig").Launcher) control.CatalogError!?control.Entry {
            if (!eql(id, root_id)) return null;
            return .{ .key = .{ .runId = root_id, .source = 0, .sequence = 1, .createdAt = 42 }, .launched_by = .{ .id = "owner", .kind = "user" } };
        }
        fn scan(_: *const anyopaque, _: Allocator, _: Io, _: control.Query) control.CatalogError!control.Page {
            return error.PersistenceFailed;
        }
        fn now(_: ?*anyopaque, _: Io) i64 {
            return 42;
        }
    };
    const allocator = testing.allocator;
    const io = testing.io;
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const backend: engine_store.FileStore = .{ .directory = directory.dir, .digest = .standard };
    const store: local_runs.RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = backend.service(),
        .digest = .standard,
        .clock = .{ .context = null, .now_ms = Catalog.now },
    };
    try store.create(root_id, "{\"flowName\":\"fixture\",\"planId\":\"approved-plan\"}");
    var reader: supervisor.sql.ControlReader = .{
        .service = .{ .store = store, .catalog = .{ .context = &store, .find = Catalog.find, .scan = Catalog.scan } },
        .access = .{ .principal = .{ .actor = .{ .id = "owner", .kind = "user" }, .stamped_at = 42 } },
    };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const authorized = reader.catalog();
    const view = (try authorized.find(authorized.context, arena.allocator(), io, root_id)).?;
    try testing.expectEqualStrings(plan_id, view.plan_id.?);
    reader.access.principal.actor.kind = "service";
    try testing.expect((try authorized.find(authorized.context, arena.allocator(), io, root_id)) == null);
}

pub fn runSqlite(allocator: Allocator, io: Io, path: []const u8) !void {
    var library = try sqlite.Library.open(path);
    defer library.close();
    try recoveryAndTerminal(allocator, io, &library);
    try wrongWrapperAndMembership(allocator, io, &library);
    try boundedMarkerRecovery(allocator, io, &library);
    try changedWhileConfirming(allocator, io, &library, .descendant);
    try changedWhileConfirming(allocator, io, &library, .continuation);
    try changedWhileConfirming(allocator, io, &library, .rewind);
}

fn boundedMarkerRecovery(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    try insertRoot(&fixture.engine_writer, root_id, awaiting);
    try fixture.engine_writer.write(.{ .context = &fixture, .run = Fixture.finish });

    const payload = try std.json.parseFromSlice(std.json.Value, allocator, "{\"version\":1,\"executionId\":\"root\",\"generation\":0}", .{});
    defer payload.deinit();
    for (0..257) |sequence| {
        _ = try fixture.destination.control.append(allocator, .{
            .run_id = root_id,
            .source_id = "foreign-marker-producer",
            .source_seq = sequence,
            .event_type = supervisor.settled_event,
            .payload = payload.value,
        }, .unfenced, fixture.destination.services);
    }

    var observer: supervisor.Observer = undefined;
    try observer.init(allocator, fixture.options());
    defer observer.deinit();
    try testing.expectEqual(.marker_budget, (try observer.tick(io, .{ .marker_pages = 1 })).pending);
    try testing.expectEqual(@as(usize, 0), fixture.reads);
    const ready = (try observer.tick(io, .{ .marker_pages = 1 })).settled;
    try testing.expectEqual(@as(u64, 260), ready.marker_sequence);
    try testing.expect(fixture.reads > 0);
}

fn recoveryAndTerminal(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    var observer: supervisor.Observer = undefined;
    try observer.init(allocator, fixture.options());
    defer observer.deinit();

    try testing.expectEqual(.native_missing, std.meta.activeTag(try observer.tick(io, .{})));
    try testing.expectEqual(@as(usize, 0), fixture.reads);
    try insertRoot(&fixture.engine_writer, root_id, awaiting);
    fixture.drop_start = true;
    try testing.expectError(error.SinkFailed, observer.tick(io, .{}));
    try testing.expectEqual(@as(usize, 0), fixture.reads);
    try testing.expectEqual(.native_active, (try observer.tick(io, .{})).pending);
    var in_progress = try fixture.destination.control.entries(allocator, .{ .run_id = root_id, .limit = 16 }, null);
    defer in_progress.deinit();
    try testing.expectEqual(@as(usize, 2), in_progress.entries.len);
    try testing.expectEqualStrings(observed_start, in_progress.entries[0].source_id);
    try testing.expectEqualStrings(bridge.bound_event, in_progress.entries[1].event_type);

    try fixture.engine_writer.write(.{ .context = &fixture, .run = Fixture.finish });
    fixture.drop_settlement = true;
    try testing.expectError(error.SinkFailed, observer.tick(io, .{}));
    const reads_before_restart = fixture.reads;

    var restarted: supervisor.Observer = undefined;
    try restarted.init(allocator, fixture.options());
    defer restarted.deinit();
    const outcome = (try restarted.tick(io, .{})).settled;
    try testing.expectEqual(@as(u53, 0), outcome.generation.value);
    try testing.expectEqual(reads_before_restart, fixture.reads);
    var rows = try fixture.destination.control.entries(allocator, .{ .run_id = root_id, .limit = 16 }, null);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 4), rows.entries.len);
    try testing.expectEqualStrings(bridge.copied_event, rows.entries[2].event_type);
    try testing.expect(std.mem.indexOf(u8, rows.entries[2].payload_json, "\"actualResult\":\"committed\"") != null);
    try testing.expectEqualStrings(observed_settlement, rows.entries[3].source_id);
    try testing.expectEqualStrings(supervisor.settled_event, rows.entries[3].event_type);
    try testing.expectEqual(rows.entries[3].seq, outcome.marker_sequence);
}

fn wrongWrapperAndMembership(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    var observer: supervisor.Observer = undefined;
    try observer.init(allocator, fixture.options());
    defer observer.deinit();

    try insertRoot(&fixture.engine_writer, root_id, "{\"version\":1,\"flowName\":\"agent/run\",\"parentExecutionId\":null,\"payload\":{\"planId\":\"approved-plan\"}}");
    try testing.expectError(error.DecodeFailed, observer.tick(io, .{}));
    try fixture.engine_writer.write(.{ .context = null, .run = wrongPlan });
    try testing.expectError(error.DecodeFailed, observer.tick(io, .{}));
    try fixture.engine_writer.write(.{ .context = null, .run = incomingParent });
    try testing.expectError(error.DecodeFailed, observer.tick(io, .{}));
    try fixture.engine_writer.write(.{ .context = null, .run = parentToChild });
    try testing.expectEqual(.requires_graph, std.meta.activeTag(try observer.tick(io, .{})));
    try testing.expectEqual(@as(usize, 0), fixture.reads);
    var untouched = try fixture.destination.control.entries(allocator, .{ .run_id = root_id, .limit = 16 }, null);
    defer untouched.deinit();
    try testing.expectEqual(@as(usize, 0), untouched.entries.len);

    fixture.visible = false;
    try testing.expectEqual(.control_missing, std.meta.activeTag(try observer.tick(io, .{})));
}

const Change = enum { descendant, continuation, rewind };

fn changedWhileConfirming(allocator: Allocator, io: Io, library: *const sqlite.Library, change: Change) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library);
    defer fixture.deinit();
    try insertRoot(&fixture.engine_writer, root_id, awaiting);
    try fixture.engine_writer.write(.{ .context = &fixture, .run = Fixture.finish });
    fixture.change_on_settle = change;

    var observer: supervisor.Observer = undefined;
    try observer.init(allocator, fixture.options());
    defer observer.deinit();
    const outcome = try observer.tick(io, .{});
    switch (change) {
        .descendant, .continuation => {
            try testing.expectEqual(.requires_graph, std.meta.activeTag(outcome));
            try testing.expectEqual(.requires_graph, std.meta.activeTag(try observer.tick(io, .{})));
        },
        .rewind => {
            try testing.expectEqual(.changed, outcome.pending);
            try testing.expectEqual(@as(u53, 1), (try observer.tick(io, .{})).settled.generation.value);
        },
    }
    var rows = try fixture.destination.control.entries(allocator, .{ .run_id = root_id, .limit = 16 }, null);
    defer rows.deinit();
    const expected: usize = if (change == .rewind) 8 else 4;
    try testing.expectEqual(expected, rows.entries.len);
    try testing.expectEqualStrings(observed_settlement, rows.entries[3].source_id);
    if (change == .rewind) {
        try testing.expectEqualStrings(supervisor.started_event, rows.entries[4].event_type);
        try testing.expectEqualStrings(bridge.gap_event, rows.entries[5].event_type);
        try testing.expect(std.mem.indexOf(u8, rows.entries[6].payload_json, "\"actualResult\":\"new generation\"") != null);
        try testing.expect(std.mem.indexOf(u8, rows.entries[7].payload_json, "\"generation\":1") != null);
    }
}

const Fixture = struct {
    allocator: Allocator,
    engine: sqlite.Connection,
    control: sqlite.Connection,
    engine_writer: database.DurableWriter,
    control_writer: database.DurableWriter,
    source: supervisor.sql.Engine,
    destination: bridge.sql.Destination,
    history: bridge.sql.Reader,
    visible: bool = true,
    drop_start: bool = false,
    drop_settlement: bool = false,
    change_on_settle: ?Change = null,
    reads: usize = 0,

    fn init(fixture: *Fixture, allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
        fixture.* = .{
            .allocator = allocator,
            .engine = undefined,
            .control = undefined,
            .engine_writer = undefined,
            .control_writer = undefined,
            .source = undefined,
            .destination = undefined,
            .history = undefined,
        };
        fixture.engine = try sqlite.Connection.open(library, io, ":memory:", .{});
        errdefer close(&fixture.engine);
        fixture.control = try sqlite.Connection.open(library, io, ":memory:", .{});
        errdefer close(&fixture.control);
        const observer: database.WriteObserver = .{ .context = null, .event = reportDatabase };
        fixture.engine_writer = .{ .client = fixture.engine.service(), .io = io, .allocator = allocator, .observer = observer };
        fixture.control_writer = .{ .client = fixture.control.service(), .io = io, .allocator = allocator, .observer = observer };
        var native_migrations = try engine_sql.run(allocator, &fixture.engine_writer, .{});
        defer native_migrations.deinit();
        try fixture.engine_writer.write(.{ .context = null, .run = archive.initialize });
        var control_migrations = try migrations.run(allocator, &fixture.control_writer);
        defer control_migrations.deinit();
        fixture.source = .{ .reader = .{ .engine = .{ .writer = &fixture.engine_writer, .consensus = .sql } } };
        fixture.destination = .{
            .control = .{ .writer = &fixture.control_writer, .consensus = .sql },
            .services = .{ .digest = .standard, .redactor = .structural, .clock = .{ .context = null, .now = timestamp } },
        };
        fixture.history = .{ .engine = fixture.destination.control, .generation_mode = .legacy_unrewindable };
    }

    fn deinit(fixture: *Fixture) void {
        close(&fixture.control);
        close(&fixture.engine);
    }

    fn options(fixture: *Fixture) supervisor.Options {
        return .{
            .run_id = root_id,
            .custody = .{ .context = fixture, .verify = grant },
            .control = .{ .context = fixture, .find = controlRoot },
            .native = fixture.source.catalog(),
            .source = .{ .context = fixture, .generations = .{ .versioned = generation }, .entries = entries },
            .destination = .{ .context = fixture, .append = append },
            .control_history = fixture.history.service(),
            .digest = .standard,
        };
    }

    fn grant(context: ?*const anyopaque, _: Allocator, io: Io, pair: bridge.Binding) supervisor.Error!bool {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.FenceLost));
        try io.checkCancel();
        return fixture.engine_writer.client.context != fixture.control_writer.client.context and
            eql(pair.control_run_id, root_id) and eql(pair.execution_id, root_id);
    }

    fn controlRoot(context: ?*const anyopaque, _: Allocator, io: Io, id: []const u8) supervisor.Error!?supervisor.ControlRoot {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        return if (fixture.visible and eql(id, root_id)) .{ .run_id = root_id, .plan_id = plan_id } else null;
    }

    fn generation(context: ?*const anyopaque, io: Io, id: []const u8) supervisor.Error!bridge.Generation {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        const adapter = fixture.source.source();
        return adapter.generations.versioned(adapter.context, io, id);
    }

    fn entries(context: ?*const anyopaque, allocator: Allocator, io: Io, request: journal.EntriesOptions, detail: *journal.ErrorDetail) supervisor.Error!journal.EntriesPage {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        fixture.reads += 1;
        const adapter = fixture.source.source();
        return adapter.entries(adapter.context, allocator, io, request, detail);
    }

    fn append(context: ?*const anyopaque, allocator: Allocator, io: Io, input: journal.Input) supervisor.Error!journal.DurableReceipt {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.SinkFailed)));
        const adapter = fixture.destination.service();
        const receipt = try adapter.append(adapter.context, allocator, io, input);
        if (eql(input.event_type, supervisor.started_event) and fixture.drop_start) {
            fixture.drop_start = false;
            return error.SinkFailed;
        }
        if (eql(input.event_type, supervisor.settled_event)) {
            if (fixture.drop_settlement) {
                fixture.drop_settlement = false;
                return error.SinkFailed;
            }
            if (fixture.change_on_settle) |change| {
                fixture.change_on_settle = null;
                const edit: @FieldType(database.Body, "run") = switch (change) {
                    .descendant => addChild,
                    .continuation => addRound,
                    .rewind => rewindRoot,
                };
                fixture.engine_writer.write(.{ .context = null, .run = edit }) catch return error.SinkFailed;
            }
        }
        return receipt;
    }

    fn finish(context: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const arena = fixture.allocator;
        const payload = std.json.parseFromSlice(std.json.Value, arena, "{\"actualResult\":\"committed\"}", .{}) catch return error.InvalidStatement;
        defer payload.deinit();
        _ = fixture.source.reader.engine.appendInTransaction(tx, arena, .{
            .run_id = root_id,
            .source_id = "native-result",
            .source_seq = 0,
            .event_type = "flows.engine.run-decision",
            .payload = payload.value,
        }, .unfenced, fixture.destination.services) catch return error.InvalidStatement;
        _ = try tx.execute("UPDATE flows_runs SET status='completed',finished_at_ms=7 WHERE run_id='root'", &.{}, null);
    }
};

fn insertRoot(writer: *database.DurableWriter, id: []const u8, state: []const u8) !void {
    _ = try writer.client.execute(writer.allocator, writer.io, "INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES (?1,'pending',1,?2)", &.{ .{ .text = id }, .{ .text = state } }, null);
}

fn wrongPlan(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_runs SET state_json=?1 WHERE run_id='root'", &.{.{ .text = "{\"version\":1,\"flowName\":\"agent/run\",\"payload\":{\"planId\":\"different-plan\"}}" }}, null);
}

fn incomingParent(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_runs SET state_json=?1 WHERE run_id='root'", &.{.{ .text = awaiting }}, null);
    _ = try tx.execute("INSERT INTO flows_run_parents (child_id,parent_id,seq) VALUES ('root','some-parent',1)", &.{}, null);
}

fn parentToChild(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("DELETE FROM flows_run_parents WHERE child_id='root' AND parent_id='some-parent'", &.{}, null);
    try addChild(null, tx);
}

fn addChild(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_run_parents (child_id,parent_id,seq) VALUES ('detached-fixture','root',2)", &.{}, null);
}

fn addRound(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json,lineage_id,round_ordinal) VALUES ('round-two','pending',10,?1,'root',1)", &.{.{ .text = awaiting }}, null);
}

fn rewindRoot(_: ?*anyopaque, tx: *database.Transaction) database.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_journal_generations (run_id,generation,after_seq) VALUES ('root',1,-1)", &.{}, null);
    _ = try tx.execute("UPDATE flows_journal_events SET payload_json=?1 WHERE run_id='root' AND event_type='flows.engine.run-decision'", &.{.{ .text = "{\"actualResult\":\"new generation\"}" }}, null);
}

fn timestamp(_: ?*anyopaque, _: Io) supervisor.Error!u64 {
    return 42;
}

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn close(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("fixture SQLite close failed: {t}", .{err});
}

fn reportDatabase(_: ?*anyopaque, event: database.WriteObserver.Event, err: database.DatabaseError) void {
    std.log.warn("fixture database {t}: {t}", .{ event, err });
}
