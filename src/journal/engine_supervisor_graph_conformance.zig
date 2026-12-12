//! Real SQLite checks for the opt-in graph host and terminal ordering hold.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const upstream = @import("../journal_upstream_store.zig");
const journal_sql = @import("../journal_upstream_sql.zig");
const engine_sql = @import("../engine_store_upstream/migrations.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const bridge = @import("engine_projection.zig");
const projection = @import("engine_projection_graph.zig");
const supervisor = @import("engine_supervisor.zig");
const evidence = @import("engine_supervisor_evidence.zig");
const module = @import("engine_supervisor_graph.zig");
const runs = @import("../run_store.zig");
const journal = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const root = "root";
const child = "detached";
const plan = "fixture-approved-plan";
const quick: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) } };
const grace: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(8) } };
const pinned_start_producer = "engine-observation:895daa0643023f8e450d81ec42333277b21837d70f75afb99ce0c6c0842aec7a";

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    try terminalOrdering(allocator, io, &library);
    try epochChange(allocator, io, &library);
    try ackRecovery(allocator, io, &library);
    try lateDescendant(allocator, io, &library);
    try releaseScope(allocator, io, &library);
}

fn terminalOrdering(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library, true);
    defer fixture.deinit();
    var host: module.Host = undefined;
    try host.init(allocator, fixture.options());
    defer host.deinit();

    try testing.expectEqual(.pending, std.meta.activeTag(try host.tick(io)));
    var read: ReadProbe = .{ .host = &host };
    const mutation = try host.readExecution(io, .control_transaction, .none, read.reader());
    try testing.expectEqual(@as(?runs.RunStatus, .completed), mutation.status);
    try testing.expectEqual(.bypassed, std.meta.activeTag(mutation.ordering.?));
    read.entered = .unset;

    var following = try io.concurrent(module.Host.run, .{ &host, io });
    defer {
        host.close(io);
        if (following.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.err("fixture host session failed: {t}", .{err});
        }
    }
    var waiting = try io.concurrent(ReadProbe.observe, .{ &read, io });
    defer {
        if (waiting.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.err("fixture terminal read failed: {t}", .{err});
        }
    }
    try read.entered.wait(io);
    try testing.expect(!read.completed.isSet());

    try fixture.finish(root, "durable root outcome");
    host.notify(io);
    const delivered = try waiting.await(io);
    try testing.expectEqual(@as(?runs.RunStatus, .completed), delivered.status);
    try testing.expectEqual(@as(u53, 0), delivered.ordering.?.ready.generation.value);
    try testing.expectEqual(@as(?u64, 0), delivered.ordering.?.ready.through);
    var before_child = try fixture.history(allocator);
    defer before_child.deinit();
    try testing.expectEqual(@as(usize, 0), settledCount(before_child));
    try testing.expect(contains(before_child, "durable root outcome"));
    try testing.expectEqualStrings(pinned_start_producer, before_child.entries[0].source_id);

    try fixture.finish(child, "durable detached outcome");
    host.notify(io);
    const resolved = (try following.await(io)).settled;
    var after_child = try fixture.history(allocator);
    defer after_child.deinit();
    try testing.expect(contains(after_child, "durable detached outcome"));
    try testing.expectEqual(@as(usize, 1), settledCount(after_child));
    try testing.expectEqual(after_child.entries[after_child.entries.len - 1].seq, resolved.marker_sequence);
    try testing.expect(std.mem.indexOf(u8, after_child.entries[after_child.entries.len - 1].payload_json, &resolved.proof.digest) != null);
}

fn epochChange(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library, true);
    defer fixture.deinit();
    var host: module.Host = undefined;
    try host.init(allocator, fixture.options());
    defer host.deinit();
    defer host.close(io);

    try fixture.finish(root, "first generation");
    try testing.expectEqual(@as(u53, 0), (try host.tick(io)).root_ready.generation.value);
    try fixture.engine_writer.write(.{ .context = null, .run = rewind });
    try testing.expectEqual(.timed_out, std.meta.activeTag(try host.awaitRoot(io, .outside, quick)));
    try fixture.finish(root, "next generation");
    try testing.expectEqual(@as(u53, 1), (try host.tick(io)).root_ready.generation.value);
    try testing.expectEqual(@as(u53, 1), (try host.awaitRoot(io, .outside, grace)).ready.generation.value);
    var actual = try fixture.history(allocator);
    defer actual.deinit();
    try testing.expectEqual(@as(usize, 0), settledCount(actual));
    try testing.expect(contains(actual, "first generation"));
    try testing.expect(contains(actual, "next generation"));
}

fn ackRecovery(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library, false);
    defer fixture.deinit();
    try fixture.finish(root, "root already terminal");
    var host: module.Host = undefined;
    try host.init(allocator, fixture.options());
    defer host.deinit();
    defer host.close(io);

    fixture.drop_start = true;
    try testing.expectError(error.SinkFailed, host.tick(io));
    fixture.drop_settlement = true;
    try testing.expectError(error.SinkFailed, host.tick(io));
    try testing.expectEqual(.timed_out, std.meta.activeTag(try host.awaitRoot(io, .outside, quick)));
    const copied_count = fixture.source_reads;

    var restarted: module.Host = undefined;
    try restarted.init(allocator, fixture.options());
    defer restarted.deinit();
    defer restarted.close(io);
    fixture.hide_exact_settlement = true;
    try testing.expectError(error.ProjectionFailed, restarted.tick(io));
    try testing.expectEqual(.timed_out, std.meta.activeTag(try restarted.awaitRoot(io, .outside, quick)));
    fixture.hide_exact_settlement = false;
    const ready = (try restarted.tick(io)).settled;
    try testing.expectEqual(@as(u53, 0), ready.proof.root.generation.value);
    try testing.expectEqual(copied_count, fixture.source_reads);
    try testing.expectEqual(.ready, std.meta.activeTag(try restarted.awaitRoot(io, .outside, grace)));
    fixture.hide_exact_settlement = true;
    try testing.expectEqual(.timed_out, std.meta.activeTag(try restarted.awaitRoot(io, .outside, quick)));
    fixture.hide_exact_settlement = false;
    try fixture.engine_writer.write(.{ .context = null, .run = seedChild });
    try testing.expectEqual(.timed_out, std.meta.activeTag(try restarted.awaitRoot(io, .outside, quick)));
    var actual = try fixture.history(allocator);
    defer actual.deinit();
    try testing.expectEqual(@as(usize, 4), actual.entries.len);
    try testing.expectEqualStrings(pinned_start_producer, actual.entries[0].source_id);
    try testing.expectEqual(@as(usize, 1), settledCount(actual));
}

fn lateDescendant(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library, false);
    defer fixture.deinit();
    try fixture.finish(root, "root outcome");
    fixture.link_on_settlement = true;
    var host: module.Host = undefined;
    try host.init(allocator, fixture.options());
    defer host.deinit();
    defer host.close(io);
    try testing.expectEqual(.pending, std.meta.activeTag(try host.tick(io)));
    try testing.expectEqual(.timed_out, std.meta.activeTag(try host.awaitRoot(io, .outside, quick)));
    var outdated = try fixture.history(allocator);
    defer outdated.deinit();
    try testing.expectEqual(@as(usize, 1), settledCount(outdated));
    const previous = outdated.entries[outdated.entries.len - 1];
    try testing.expectEqualStrings(supervisor.settled_event, previous.event_type);

    try testing.expectEqual(.root_ready, std.meta.activeTag(try host.tick(io)));
    try fixture.finish(child, "late child result");
    const new = (try host.tick(io)).settled;
    try testing.expectEqual(@as(u53, 0), new.proof.root.generation.value);
    try testing.expect(new.marker_sequence > previous.seq);
    var observed = try fixture.history(allocator);
    defer observed.deinit();
    try testing.expectEqual(@as(usize, 2), settledCount(observed));
    try testing.expect(!same(previous.source_id, observed.entries[observed.entries.len - 1].source_id));
    try testing.expect(contains(observed, "late child result"));
}

fn releaseScope(allocator: Allocator, io: Io, library: *const sqlite.Library) !void {
    var fixture: Fixture = undefined;
    try fixture.init(allocator, io, library, false);
    defer fixture.deinit();
    var host: module.Host = undefined;
    try host.init(allocator, fixture.options());
    defer host.deinit();
    var read: ReadProbe = .{ .host = &host };
    var waiting = try io.concurrent(ReadProbe.observe, .{ &read, io });
    defer {
        if (waiting.cancel(io)) |_| {} else |err| {
            if (err != error.Canceled) std.log.err("fixture terminal read failed: {t}", .{err});
        }
    }

    try read.entered.wait(io);
    host.close(io);
    try testing.expectEqual(.closed, std.meta.activeTag((try waiting.await(io)).ordering.?));
    try testing.expectEqual(.closed, std.meta.activeTag(try host.tick(io)));
    var rows = try fixture.history(allocator);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, 0), rows.entries.len);
}

const ReadProbe = struct {
    host: *module.Host,
    entered: Io.Event = .unset,
    completed: Io.Event = .unset,

    fn reader(probe: *ReadProbe) module.ExecutionRead {
        return .{ .context = probe, .read = read };
    }

    fn read(context: ?*const anyopaque, io: Io, _: []const u8) module.Error!?runs.RunStatus {
        const probe: *ReadProbe = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        probe.entered.set(io);
        return .completed;
    }

    fn observe(probe: *ReadProbe, io: Io) module.Error!module.Observation {
        defer probe.completed.set(io);
        return probe.host.readExecution(io, .outside, grace, probe.reader());
    }
};

const Fixture = struct {
    allocator: Allocator,
    tmp: testing.TmpDir,
    engine: sqlite.Connection,
    snapshot_connection: sqlite.Connection,
    control: sqlite.Connection,
    engine_writer: db.DurableWriter,
    read_writer: db.DurableWriter,
    control_writer: db.DurableWriter,
    reader: projection.sql.Reader,
    native: supervisor.sql.Engine,
    destination: bridge.sql.Destination,
    control_history: bridge.sql.Reader,
    source_reads: usize = 0,
    drop_start: bool = false,
    drop_settlement: bool = false,
    hide_exact_settlement: bool = false,
    link_on_settlement: bool = false,

    fn init(fixture: *Fixture, allocator: Allocator, io: Io, library: *const sqlite.Library, with_child: bool) !void {
        fixture.* = .{
            .allocator = allocator,
            .tmp = testing.tmpDir(.{}),
            .engine = undefined,
            .snapshot_connection = undefined,
            .control = undefined,
            .engine_writer = undefined,
            .read_writer = undefined,
            .control_writer = undefined,
            .reader = undefined,
            .native = undefined,
            .destination = undefined,
            .control_history = undefined,
        };
        errdefer fixture.tmp.cleanup();
        var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const length = try fixture.tmp.dir.realPath(io, &buffer);
        const path = try std.fmt.allocPrintSentinel(allocator, "{s}/native.sqlite", .{buffer[0..length]}, 0);
        defer allocator.free(path);
        fixture.engine = try sqlite.Connection.open(library, io, path, .{ .busy_timeout_ms = 1000 });
        errdefer close(&fixture.engine);
        fixture.control = try sqlite.Connection.open(library, io, ":memory:", .{});
        errdefer close(&fixture.control);
        const observer: db.WriteObserver = .{ .context = null, .event = report };
        fixture.engine_writer = .{ .client = fixture.engine.service(), .io = io, .allocator = allocator, .observer = observer };
        fixture.control_writer = .{ .client = fixture.control.service(), .io = io, .allocator = allocator, .observer = observer };
        var wal_enabled = false;
        try fixture.engine_writer.query("PRAGMA journal_mode=WAL", &.{}, .{ .context = &wal_enabled, .row = journalMode });
        if (!wal_enabled) return error.UnsupportedBackend;
        var engine_migrations = try engine_sql.run(allocator, &fixture.engine_writer, .{});
        defer engine_migrations.deinit();
        try fixture.engine_writer.write(.{ .context = null, .run = archive.initialize });
        try fixture.engine_writer.write(.{ .context = null, .run = seedRoot });
        if (with_child) try fixture.engine_writer.write(.{ .context = null, .run = seedChild });
        var control_migrations = try journal_sql.run(allocator, &fixture.control_writer);
        defer control_migrations.deinit();

        fixture.snapshot_connection = try sqlite.Connection.open(library, io, path, .{ .read_only = true, .busy_timeout_ms = 1000 });
        fixture.read_writer = .{ .client = fixture.snapshot_connection.service(), .io = io, .allocator = allocator, .observer = observer };
        fixture.reader = .{ .archive = .{ .engine = .{ .writer = &fixture.read_writer, .consensus = .sql } } };
        fixture.native = .{ .reader = fixture.reader.archive };
        fixture.destination = .{
            .control = .{ .writer = &fixture.control_writer, .consensus = .sql },
            .services = .{ .clock = .{ .context = null, .now = now }, .redactor = .structural, .digest = .standard },
        };
        fixture.control_history = .{ .engine = fixture.destination.control, .generation_mode = .legacy_unrewindable };
    }

    fn deinit(fixture: *Fixture) void {
        close(&fixture.snapshot_connection);
        close(&fixture.control);
        close(&fixture.engine);
        fixture.tmp.cleanup();
    }

    fn options(fixture: *Fixture) module.Options {
        return .{
            .root = .{
                .run_id = root,
                .custody = .{ .context = fixture, .verify = authorize },
                .control = .{ .context = null, .find = controlRoot },
                .native = fixture.native.catalog(),
            },
            .catalog = fixture.reader.catalog(),
            .source = .{ .context = fixture, .generations = .{ .versioned = generation }, .entries = entries },
            .markers = .{
                .destination = .{ .context = fixture, .append = append },
                .history = .{ .context = fixture, .generations = .unrewindable, .entries = controlEntries },
                .digest = .standard,
            },
            .recheck_ms = 10,
        };
    }

    fn history(fixture: *Fixture, allocator: Allocator) !journal.EntriesPage {
        return fixture.destination.control.entries(allocator, .{ .run_id = root, .limit = 32 }, null);
    }

    fn finish(fixture: *Fixture, run_id: []const u8, result: []const u8) !void {
        var completion: Completion = .{ .fixture = fixture, .id = run_id, .result = result };
        fixture.engine_writer.write(.{ .context = &completion, .run = Completion.run }) catch |err| {
            std.log.err("graph SQLite fixture completion failed run={s} phase={t} database={t} cause={?}", .{
                run_id, completion.phase, err, completion.journal_error,
            });
            return err;
        };
    }

    fn authorize(context: ?*const anyopaque, _: Allocator, io: Io, pair: bridge.Binding) bridge.Error!bool {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.FenceLost));
        try io.checkCancel();
        return same(pair.execution_id, root) and same(pair.control_run_id, root) and
            fixture.read_writer.client.context != fixture.control_writer.client.context;
    }

    fn controlRoot(_: ?*const anyopaque, _: Allocator, io: Io, id: []const u8) bridge.Error!?evidence.ControlRoot {
        try io.checkCancel();
        return if (same(id, root)) .{ .run_id = root, .plan_id = plan } else null;
    }

    fn generation(context: ?*const anyopaque, io: Io, id: []const u8) bridge.Error!bridge.Generation {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        const source = fixture.reader.source();
        return source.generations.versioned(source.context, io, id);
    }

    fn entries(context: ?*const anyopaque, allocator: Allocator, io: Io, request: journal.EntriesOptions, detail: *journal.ErrorDetail) bridge.Error!journal.EntriesPage {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        fixture.source_reads += 1;
        const source = fixture.reader.source();
        return source.entries(source.context, allocator, io, request, detail);
    }

    fn controlEntries(context: ?*const anyopaque, allocator: Allocator, io: Io, request: journal.EntriesOptions, detail: *journal.ErrorDetail) bridge.Error!journal.EntriesPage {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        if (fixture.hide_exact_settlement and request.limit == 1) return .{
            .arena = .init(allocator),
            .entries = &.{},
            .has_more = false,
        };
        const history_service = fixture.control_history.service();
        return history_service.entries(history_service.context, allocator, io, request, detail);
    }

    fn append(context: ?*const anyopaque, allocator: Allocator, io: Io, input: journal.Input) bridge.Error!journal.DurableReceipt {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.SinkFailed)));
        const sink = fixture.destination.service();
        const receipt = try sink.append(sink.context, allocator, io, input);
        if (same(input.event_type, supervisor.started_event) and fixture.drop_start) {
            fixture.drop_start = false;
            return error.SinkFailed;
        }
        if (same(input.event_type, supervisor.settled_event)) {
            if (fixture.drop_settlement) {
                fixture.drop_settlement = false;
                return error.SinkFailed;
            }
            if (fixture.link_on_settlement) {
                fixture.link_on_settlement = false;
                fixture.engine_writer.write(.{ .context = null, .run = seedChild }) catch return error.SinkFailed;
            }
        }
        return receipt;
    }
};

const Completion = struct {
    fixture: *Fixture,
    id: []const u8,
    result: []const u8,
    phase: enum { begin, append, update, commit } = .begin,
    journal_error: ?upstream.TransactionError = null,
    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const task: *Completion = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        task.phase = .append;
        task.journal_error = null;
        const engine: upstream.Store = .{ .writer = &task.fixture.engine_writer, .consensus = .sql };
        var arena: std.heap.ArenaAllocator = .init(task.fixture.allocator);
        defer arena.deinit();
        const fields = @import("action_fact_wire.zig");
        const payload = try fields.record(arena.allocator(), &.{.{ "result", fields.text(task.result) }});
        _ = engine.appendInTransaction(tx, task.fixture.allocator, .{
            .run_id = task.id,
            .source_id = "native-completion",
            .event_type = "flows.engine.run-decision",
            .payload = payload,
        }, .unfenced, task.fixture.destination.services) catch |err| {
            task.journal_error = err;
            return switch (err) {
                error.Busy, error.Canceled, error.OutOfMemory => |native| native,
                else => error.InvalidStatement,
            };
        };
        task.phase = .update;
        _ = try tx.execute("UPDATE flows_runs SET status='completed',finished_at_ms=42 WHERE run_id=?1", &.{.{ .text = task.id }}, null);
        task.phase = .commit;
    }
};

fn journalMode(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
    const enabled: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (enabled.* or columns.len != 1 or columns[0].value != .text or !same(columns[0].value.text, "wal"))
        return error.UnsupportedBackend;
    enabled.* = true;
}

fn seedRoot(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES ('root','pending',1,?1)", &.{.{ .text = "{\"version\":1,\"flowName\":\"agent/run\",\"payload\":{\"planId\":\"fixture-approved-plan\"}}" }}, null);
}

fn seedChild(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json,parent_run_id) VALUES ('detached','pending',2,?1,'root')", &.{.{ .text = "{\"version\":1,\"flowName\":\"Fixture\",\"payload\":null,\"parentExecutionId\":\"root\",\"onParentExit\":\"detach\"}" }}, null);
    _ = try tx.execute("INSERT INTO flows_run_parents (parent_id,child_id,seq) VALUES ('root','detached',1)", &.{}, null);
}

fn rewind(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_journal_generations (run_id,generation,after_seq) VALUES ('root',1,-1)", &.{}, null);
    _ = try tx.execute("DELETE FROM flows_journal_events WHERE run_id='root' AND seq=0", &.{}, null);
    _ = try tx.execute("UPDATE flows_runs SET status='pending',finished_at_ms=NULL WHERE run_id='root'", &.{}, null);
}

fn now(_: ?*anyopaque, _: Io) journal.JournalError!u64 {
    return 42;
}

fn report(_: ?*anyopaque, event: db.WriteObserver.Event, err: db.DatabaseError) void {
    std.log.warn("fixture SQLite {t}: {t}", .{ event, err });
}

fn close(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("fixture SQLite close failed: {t}", .{err});
}

fn contains(page: journal.EntriesPage, marker: []const u8) bool {
    for (page.entries) |entry| if (std.mem.indexOf(u8, entry.payload_json, marker) != null) return true;
    return false;
}

fn settledCount(page: journal.EntriesPage) usize {
    var count: usize = 0;
    for (page.entries) |entry| {
        if (same(entry.event_type, supervisor.settled_event)) count += 1;
    }
    return count;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
