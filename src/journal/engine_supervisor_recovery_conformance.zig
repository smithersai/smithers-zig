//! Disposable SQLite checks for private recovery and exact scope admission.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const engine_sql = @import("../engine_store_upstream/migrations.zig");
const journal_sql = @import("../journal_upstream_sql.zig");
const archive = @import("../time_travel/archive_migrations.zig");
const upstream = @import("../journal_upstream_store.zig");
const model = @import("model.zig");
const recovery = @import("engine_supervisor_recovery.zig");
const graph = @import("engine_supervisor_graph.zig");
const ordering = @import("engine_supervisor_ordering.zig");
const evidence = @import("engine_supervisor_evidence.zig");
const bridge = @import("engine_projection.zig");
const runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const root = "root";
const plan = "approved-fixture-plan";
const accepted_event = "control.run.accepted";
const flow = "{\"version\":1,\"flowName\":\"agent/run\",\"payload\":{\"planId\":\"approved-fixture-plan\"}}";

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var address: [Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &address);
    const control_path = try std.fmt.allocPrintSentinel(allocator, "{s}/control.sqlite", .{address[0..len]}, 0);
    defer allocator.free(control_path);
    const engine_path = try std.fmt.allocPrintSentinel(allocator, "{s}/engine.sqlite", .{address[0..len]}, 0);
    defer allocator.free(engine_path);

    var control = try sqlite.Connection.open(&library, io, control_path, .{});
    defer close(&control);
    var engine = try sqlite.Connection.open(&library, io, engine_path, .{});
    defer close(&engine);
    var control_writer: db.DurableWriter = .{ .client = control.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = report } };
    var engine_writer: db.DurableWriter = .{ .client = engine.service(), .allocator = allocator, .io = io, .observer = control_writer.observer };
    try migrate(allocator, &control_writer);
    try migrate(allocator, &engine_writer);

    const control_store: upstream.Store = .{ .writer = &control_writer, .consensus = .sql };
    const append_services: upstream.AppendServices = .{
        .clock = .{ .context = null, .now = now },
        .redactor = .structural,
        .digest = .standard,
    };
    try insert(&control_writer, root);
    try insert(&control_writer, "foreign");
    try insert(&control_writer, "vanished");
    try insert(&engine_writer, root);
    try insert(&engine_writer, "foreign");
    _ = try control_store.append(allocator, .{
        .run_id = root,
        .source_id = "fixture-control-launch",
        .source_seq = 0,
        .event_type = accepted_event,
        .payload = .null,
    }, .unfenced, append_services);

    var engine_read = try sqlite.Connection.open(&library, io, engine_path, .{ .read_only = true });
    defer close(&engine_read);
    var engine_reader: db.DurableWriter = .{ .client = engine_read.service(), .allocator = allocator, .io = io, .observer = control_writer.observer };
    const engine_archive: upstream.Store = .{ .writer = &engine_reader, .consensus = .sql };
    const control_pin = try tmp.dir.openFile(io, "control.sqlite", .{ .follow_symlinks = false });
    defer control_pin.close(io);
    const engine_pin = try tmp.dir.openFile(io, "engine.sqlite", .{ .follow_symlinks = false });
    defer engine_pin.close(io);
    const identities: recovery.CatalogPair = .{
        .control = .{ .device = 1, .inode = (try control_pin.stat(io)).inode },
        .engine = .{ .device = 1, .inode = (try engine_pin.stat(io)).inode },
    };
    var fixture: Fixture = .{ .control = control_store, .control_pin = control_pin, .engine_pin = engine_pin };

    const control_reader: evidence.ControlCatalog = .{ .context = &fixture, .find = Fixture.findRoot };
    const admission: recovery.Admission = .{ .context = &fixture, .verify = Fixture.admission };
    try testing.expectError(error.CatalogAlias, recovery.sql.Catalogs.init(
        .{ .control = identities.control, .engine = identities.control },
        admission,
        control_reader,
        control_store,
        engine_archive,
        append_services,
    ));
    var catalogs = try recovery.sql.Catalogs.init(identities, admission, control_reader, control_store, engine_archive, append_services);
    var options = catalogs.options();
    options.grace = .fromMilliseconds(20);
    options.timer = .{ .context = &fixture, .sleep = Fixture.terminalTimer };
    var registry = try recovery.Registry.init(allocator, options);
    defer registry.deinit();
    defer registry.close(io);

    const first = try registry.recoverPage(io, .first, 1);
    try testing.expectEqual(@as(usize, 1), first.registered);
    try testing.expectEqual(recovery.Cursor{ .next = .{ .after = 1, .through = 3 } }, first.next);
    try insert(&control_writer, "new-launch");
    try control_writer.write(.{ .context = null, .run = deleteVanished });
    const next = try registry.recoverPage(io, first.next, 1);
    try testing.expectEqual(recovery.Cursor.done, next.next);
    try testing.expectEqual(@as(usize, 1), next.skipped);
    try testing.expectEqual(@as(usize, 0), next.registered);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const ids = try registry.activeIds(scratch.allocator(), io);
    try testing.expectEqual(@as(usize, 1), ids.len);
    try testing.expectEqualStrings(root, ids[0]);
    try testing.expectEqual(.denied, try registry.registerAccepted(io, "foreign"));

    const reader: graph.ExecutionRead = .{ .context = null, .read = presentTerminal };
    const unknown = try registry.readExecution(io, "foreign", .outside, reader);
    try testing.expect(unknown.ordering == null);
    try testing.expectEqual(@as(?runs.RunStatus, .completed), unknown.status);
    try testing.expectEqual(.pending, std.meta.activeTag((try registry.tick(io, root)).?));
    const bypassed = try registry.readExecution(io, root, .control_transaction, reader);
    try testing.expect(bypassed.ordering == null);
    fixture.expire_observation = true;
    const timeout = try registry.readExecution(io, root, .outside, reader);
    fixture.expire_observation = false;
    try testing.expectEqual(.recorded, std.meta.activeTag(timeout.ordering.?.timeout));
    var gap_page = try control_store.entries(allocator, .{ .run_id = root, .event_types = &.{bridge.gap_event}, .limit = 2 }, null);
    defer gap_page.deinit();
    try testing.expectEqual(@as(usize, 1), gap_page.entries.len);
    try testing.expect(std.mem.indexOf(u8, gap_page.entries[0].payload_json, "terminal-ordering") != null);

    try engine_writer.write(.{ .context = null, .run = complete });
    const terminal = (try registry.tick(io, root)).?.settled;
    const observation = try registry.readExecution(io, root, .outside, reader);
    try testing.expectEqual(.ready, std.meta.activeTag(observation.ordering.?.observed));
    registry.retire(io, root);
    try testing.expect((try registry.tick(io, root)) == null);

    var restarted = try recovery.Registry.init(allocator, options);
    defer restarted.deinit();
    defer restarted.close(io);
    const recovered = try restarted.recoverPage(io, .first, 3);
    try testing.expectEqual(@as(usize, 1), recovered.registered);
    try testing.expectEqual(@as(usize, 2), recovered.skipped);
    try testing.expectEqual(terminal.marker_sequence, (try restarted.tick(io, root)).?.settled.marker_sequence);
    fixture.deny = true;
    try testing.expectError(error.FenceLost, restarted.tick(io, root));
}

fn migrate(allocator: Allocator, writer: *db.DurableWriter) !void {
    var engine = try engine_sql.run(allocator, writer, .{});
    defer engine.deinit();
    try writer.write(.{ .context = null, .run = archive.initialize });
    var journal = try journal_sql.run(allocator, writer);
    defer journal.deinit();
}

const Fixture = struct {
    control: upstream.Store,
    control_pin: Io.File,
    engine_pin: Io.File,
    deny: bool = false,
    expire_observation: bool = false,

    fn terminalTimer(context: ?*anyopaque, io: Io, phase: ordering.Timer.Phase, _: Io.Timeout) Io.Cancelable!void {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return));
        if (phase == .observation and fixture.expire_observation) return io.checkCancel();
        // This fixture checks real durable publication. Its scheduler may be
        // delayed independently of the grace encoded in the timeout event.
        try io.sleep(.fromSeconds(10), .awake);
    }

    fn findRoot(context: ?*const anyopaque, allocator: Allocator, io: Io, id: []const u8) bridge.Error!?evidence.ControlRoot {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        var found = false;
        fixture.control.writer.query("SELECT 1 FROM flows_runs WHERE run_id=?1", &.{.{ .text = id }}, .{ .context = &found, .row = markFound }) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |native| return native,
            else => return error.ReadFailed,
        };
        return if (found) .{ .run_id = try allocator.dupe(u8, id), .plan_id = plan } else null;
    }

    fn admission(context: ?*const anyopaque, allocator: Allocator, io: Io, pair: recovery.CatalogPair, id: []const u8) bridge.Error!bool {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.FenceLost));
        try io.checkCancel();
        const control_stat = fixture.control_pin.stat(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.ReadFailed,
        };
        const engine_stat = fixture.engine_pin.stat(io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.ReadFailed,
        };
        if (fixture.deny or pair.control.inode != control_stat.inode or pair.engine.inode != engine_stat.inode or
            pair.control.device != 1 or pair.engine.device != 1) return false;
        var accepted = try fixture.control.entries(allocator, .{ .run_id = id, .event_types = &.{accepted_event}, .limit = 1 }, null);
        defer accepted.deinit();
        return accepted.entries.len == 1 and std.mem.eql(u8, accepted.entries[0].source_id, "fixture-control-launch");
    }
};

fn markFound(context: ?*anyopaque, columns: []const db.Field) db.DatabaseError!void {
    const found: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (found.* or columns.len != 1 or columns[0].value != .integer or columns[0].value.integer != 1) return error.InvalidStatement;
    found.* = true;
}

fn presentTerminal(_: ?*const anyopaque, io: Io, _: []const u8) graph.Error!?runs.RunStatus {
    try io.checkCancel();
    return .completed;
}

fn insert(writer: *db.DurableWriter, id: []const u8) !void {
    var request: Insert = .{ .id = id };
    try writer.write(.{ .context = &request, .run = Insert.write });
}

const Insert = struct {
    id: []const u8,
    fn write(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const request: *const Insert = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = try tx.execute("INSERT INTO flows_runs (run_id,status,created_at_ms,state_json) VALUES (?1,'pending',1,?2)", &.{
            .{ .text = request.id }, .{ .text = flow },
        }, null);
    }
};

fn deleteVanished(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("DELETE FROM flows_runs WHERE run_id='vanished'", &.{}, null);
}

fn complete(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("UPDATE flows_runs SET status='completed',finished_at_ms=42 WHERE run_id='root'", &.{}, null);
}

fn now(_: ?*anyopaque, io: Io) model.JournalError!u64 {
    try io.checkCancel();
    return 42;
}

fn report(_: ?*anyopaque, phase: db.WriteObserver.Event, err: db.DatabaseError) void {
    std.log.warn("recovery fixture SQLite {t}: {t}", .{ phase, err });
}

fn close(connection: *sqlite.Connection) void {
    connection.close() catch |err| std.log.err("recovery fixture SQLite close failed: {t}", .{err});
}
