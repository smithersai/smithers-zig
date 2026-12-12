//! Native replay and journal-projection receipts for the packed Chain profile.
const std = @import("std");
const chain = @import("chain.zig");
const author = @import("author.zig");
const outbox = @import("chain_outbox.zig");
const lineage = @import("chain_lineage.zig");
const projection = @import("chain_journal_projection.zig");
const events = @import("chain_events.zig");
const runner = @import("runner.zig");
const storage = @import("../engine_store.zig");
const sql_storage = @import("../engine_store_sql.zig");
const journal = @import("../journal/model.zig");
const journal_sql = @import("../journal_upstream_sql.zig");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const testing = std.testing;
const root = "fixture-root";
const native = projection.Scope{ .run_id = "outbox-run", .lineage_id = "outbox-lineage", .chain = root };

test "chain outbox FileStore retains same-CAS evidence and exact replay" {
    const allocator = testing.allocator;
    const io = testing.io;
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const files: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var ready = try sameCommit(allocator, io, files.service());
    defer ready.deinit();
    try checkEvidence(ready.outbox, allocator, io, 4);
}

test "chain outbox protects executable evidence and reserves capacity before calling tools" {
    const allocator = testing.allocator;
    const io = testing.io;
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const files: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var catalog = try fixture.catalog(allocator);
    defer catalog.deinit();
    var profile: outbox.Profile = undefined;
    try profile.init(allocator, fixture.driver(&catalog, files.service()), .{
        .backing = files.service(),
        .scope = native,
        .digest = .standard,
        .redactor = .structural,
        .limits = .{ .event_count = 2 },
    });
    defer profile.deinit();
    const runtime = profile.runtime(null);
    try testing.expectError(error.IntegrityMismatch, runtime.start(allocator, io, .{
        .id = root,
        .goal = "fixture",
        .seed = "// Bearer fixture-marker",
    }));
    try testing.expectError(error.LineageNotFound, runtime.poll(allocator, io, root));
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 0));
    _ = try runtime.start(allocator, io, .{ .id = root, .goal = "fixture", .seed = "tool" });
    try testing.expectError(error.InvalidJournal, runtime.advance(allocator, io, root));
    try testing.expectEqual(@as(usize, 0), fixture.tool_calls);
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 2));
}

test "chain outbox author observations and approvals expose only committed boundaries" {
    const allocator = testing.allocator;
    const io = testing.io;
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const files: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var fixture: Fixture = .{ .hold = true };
    var catalog = try fixture.catalog(allocator);
    defer catalog.deinit();
    var profile: outbox.Profile = undefined;
    try profile.init(allocator, fixture.driver(&catalog, files.service()), .{
        .backing = files.service(),
        .scope = native,
        .digest = .standard,
        .redactor = .structural,
    });
    defer profile.deinit();
    var mock = try author.Mock.init(allocator, &.{ "raw rejected fixture marker", "```zig\nplain\n```" });
    defer mock.deinit();
    var seat = try author.link.Entry.init(allocator, "fixture", .standard, mock.service());
    defer seat.deinit();
    const runtime = profile.runtime(&seat);
    _ = try runtime.start(allocator, io, .{ .id = root, .goal = "fixture" });
    try testing.expectEqual(.approval_wait, (try runtime.advance(allocator, io, root)).status);
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 1));
    fixture.hold = false;

    _ = try runtime.advance(allocator, io, root);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const record = try readAt(scratch.allocator(), io, &profile.outbox, 1);
    try testing.expect(std.mem.indexOf(u8, record.event_json, "raw rejected fixture marker") == null);
    var gate = try events.decode(allocator, record.event_json);
    defer gate.deinit();
    try testing.expectEqual(.shape, gate.event.data.GateRejected.observation.kind);
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 2));

    _ = try runtime.advance(allocator, io, root);
    const receipt = try readAt(scratch.allocator(), io, &profile.outbox, 2);
    var settled = try events.decode(allocator, receipt.event_json);
    defer settled.deinit();
    try testing.expectEqualStrings("", settled.event.data.CallSettled.key.scriptDigest);
    try testing.expectEqual(@as(u53, 1), settled.event.data.CallSettled.key.ordinal);
    const authored = try readAt(scratch.allocator(), io, &profile.outbox, 3);
    const previous = try readAt(scratch.allocator(), io, &profile.outbox, 4);
    try testing.expectEqual(authored.revision, previous.revision);
    try testing.expect(receipt.revision < authored.revision);
    try testing.expectEqual(.done, (try runtime.advance(allocator, io, root)).status);
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 6));
}

test "chain outbox separates lost reservation acknowledgement from committed evidence" {
    const allocator = testing.allocator;
    const io = testing.io;
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const files: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var catalog = try fixture.catalog(allocator);
    defer catalog.deinit();
    var faults: Faults = .{ .backing = files.service() };
    var profile: outbox.Profile = undefined;
    try profile.init(allocator, fixture.driver(&catalog, files.service()), .{
        .backing = faults.store(),
        .scope = native,
        .digest = .standard,
        .redactor = .structural,
    });
    defer profile.deinit();
    const runtime = profile.runtime(null);
    _ = try runtime.start(allocator, io, .{ .id = root, .goal = "fixture", .seed = "tool" });
    faults.after = 2;
    try testing.expectError(error.CallUncertain, runtime.advance(allocator, io, root));
    try testing.expectEqual(.pending, try lookup(allocator, io, &profile.outbox, 2));
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 3));
    try testing.expectError(error.CallUncertain, runtime.advance(allocator, io, root));
    try testing.expectEqual(@as(usize, 0), fixture.tool_calls);
}

test "chain outbox refuses to infer evidence from an existing plain Chain head" {
    const allocator = testing.allocator;
    const io = testing.io;
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const files: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var fixture: Fixture = .{};
    var catalog = try fixture.catalog(allocator);
    defer catalog.deinit();
    const driver = fixture.driver(&catalog, files.service());
    const plain: lineage.Runtime = .{ .driver = &driver };
    const options: lineage.Options = .{ .id = root, .goal = "fixture", .seed = "plain" };
    _ = try plain.start(allocator, io, options);
    var profile: outbox.Profile = undefined;
    try profile.init(allocator, driver, .{
        .backing = files.service(),
        .scope = native,
        .digest = .standard,
        .redactor = .structural,
    });
    defer profile.deinit();
    try testing.expectError(error.IntegrityMismatch, profile.runtime(null).start(allocator, io, options));
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 0));
    try testing.expectEqual(.done, (try plain.advance(allocator, io, root)).status);
}

const Ready = struct {
    fixture: *Fixture,
    catalog: *chain.catalog.Catalog,
    profile: *outbox.Profile,
    outbox: *outbox.Outbox,
    faults: *Faults,
    allocator: Allocator,

    fn deinit(ready: *Ready) void {
        ready.profile.deinit();
        ready.allocator.destroy(ready.profile);
        ready.catalog.deinit();
        ready.allocator.destroy(ready.catalog);
        ready.allocator.destroy(ready.faults);
        ready.allocator.destroy(ready.fixture);
    }
};

fn sameCommit(allocator: Allocator, io: Io, backing: storage.Store) !Ready {
    const fixture = try allocator.create(Fixture);
    errdefer allocator.destroy(fixture);
    fixture.* = .{};
    const catalog = try allocator.create(chain.catalog.Catalog);
    errdefer allocator.destroy(catalog);
    catalog.* = try fixture.catalog(allocator);
    errdefer catalog.deinit();
    const faults = try allocator.create(Faults);
    errdefer allocator.destroy(faults);
    faults.* = .{ .backing = backing };
    const profile = try allocator.create(outbox.Profile);
    errdefer allocator.destroy(profile);
    try profile.init(allocator, fixture.driver(catalog, backing), .{
        .backing = faults.store(),
        .scope = native,
        .redactor = .structural,
        .digest = .standard,
    });
    errdefer profile.deinit();
    const runtime = profile.runtime(null);
    var ledger: std.heap.ArenaAllocator = .init(allocator);
    defer ledger.deinit();
    const scratch = ledger.allocator();
    const envelope = try std.json.parseFromSliceLeaky(Json, scratch, "{\"key\":\"fictional-profile-value\"}", .{});
    const options: lineage.Options = .{ .id = root, .goal = "fixture", .seed = "tool", .envelope = envelope };

    faults.after = 1;
    try testing.expectError(error.CommitUncertain, runtime.start(allocator, io, options));
    const started = try readAt(scratch, io, &profile.outbox, 0);
    const seeded = try readAt(scratch, io, &profile.outbox, 1);
    try testing.expectEqual(started.revision, seeded.revision);
    try testing.expectEqual(@as(u53, 1), started.revision);
    try testing.expect(std.mem.indexOf(u8, started.event_json, "fictional-profile-value") == null);
    try testing.expectEqual(.active, (try runtime.start(allocator, io, options)).status);
    var wrong = options;
    wrong.id = "foreign";
    try testing.expectError(error.IntegrityMismatch, runtime.start(allocator, io, wrong));

    faults.after = 3;
    try testing.expectError(error.CallUncertain, runtime.advance(allocator, io, root));
    try testing.expectEqual(@as(usize, 1), fixture.tool_calls);
    try testing.expectEqual(@as(u64, 0), (try runtime.drive(allocator, io, root, 0)).counts.settled_calls);
    const settled = try readAt(scratch, io, &profile.outbox, 2);
    try testing.expectEqual(@as(u53, 3), settled.revision);
    var call = try events.decode(allocator, settled.event_json);
    defer call.deinit();
    try testing.expectEqualStrings("[REDACTED]", call.event.data.CallSettled.payload.object.get("key").?.string);
    try testing.expectEqualStrings("echo", call.event.data.CallSettled.name);
    try testing.expectEqual(@as(i64, 17), call.event.data.CallSettled.result.integer);

    faults.before = 4;
    try testing.expectError(error.CommitUncertain, runtime.advance(allocator, io, root));
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 3));
    try testing.expectEqual(.active, (try runtime.drive(allocator, io, root, 0)).status);
    try testing.expectEqual(@as(usize, 1), fixture.tool_calls);
    const completed = try runtime.advance(allocator, io, root);
    try testing.expectEqual(@as(u64, 1), completed.counts.settled_calls);
    try testing.expectEqual(.done, completed.status);
    try testing.expectEqual(@as(usize, 1), fixture.tool_calls);
    try testing.expectEqual(@as(u53, 4), (try readAt(scratch, io, &profile.outbox, 3)).revision);
    try testing.expectEqual(.missing, try lookup(allocator, io, &profile.outbox, 4));
    return .{ .allocator = allocator, .fixture = fixture, .catalog = catalog, .profile = profile, .outbox = &profile.outbox, .faults = faults };
}

fn checkEvidence(source: *const outbox.Outbox, allocator: Allocator, io: Io, count: u53) !void {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const expected = [_]std.meta.Tag(events.Data){ .ChainStarted, .LinkAuthored, .CallSettled, .LinkEnded };
    for (0..count) |i| {
        const record = try readAt(arena.allocator(), io, source, @intCast(i));
        var decoded = try events.decode(allocator, record.event_json);
        defer decoded.deinit();
        try testing.expectEqual(expected[i], std.meta.activeTag(decoded.event.data));
        try testing.expect(decoded.event.inScope(root));
    }
    const port = source.source();
    var other = native;
    other.chain = "foreign";
    const denied = try port.exact(port.context, arena.allocator(), io, other, 0);
    try testing.expectEqual(.stale, std.meta.activeTag(denied));
}

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Chain outbox SQLite close: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = .{ .context = null, .event = report } };
    try verifySql(allocator, io, &writer);
}

pub fn runPostgres(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    var admin = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer admin.close();
    _ = try admin.service().execute(allocator, io, "CREATE SCHEMA chain_outbox_fixture", &.{}, null);
    defer _ = admin.service().execute(allocator, io, "DROP SCHEMA chain_outbox_fixture CASCADE", &.{}, null) catch |err| blk: {
        std.log.err("Chain outbox PostgreSQL fixture cleanup: {t}", .{err});
        break :blk 0;
    };
    options.schema = "chain_outbox_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = .{ .context = null, .event = report } };
    try verifySql(allocator, io, &writer);
}

fn verifySql(allocator: Allocator, io: Io, writer: *db.DurableWriter) !void {
    const backend: sql_storage.SqlStore = .{ .writer = writer };
    try backend.initialize();
    var applied = try journal_sql.run(allocator, writer);
    defer applied.deinit();
    var ready = try sameCommit(allocator, io, backend.service());
    defer ready.deinit();
    const destination: projection.sql.Store = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = now }, .redactor = .structural, .digest = .standard },
    };
    var granted = true;
    var projector = try projection.Projector.init(allocator, .{
        .scope = native,
        .authority = .{ .context = &granted, .verify = authorizeProjection },
        .source = ready.outbox.source(),
        .destination = destination.destination(),
        .digest = .standard,
    });
    defer projector.deinit();
    const ack: outbox.sql_ack.Reader = .{ .writer = writer, .projector = &projector };
    try testing.expectError(error.ProjectionUnconfirmed, ready.outbox.reclaim(allocator, io, 1, ack.service()));
    var cursor = projector.cursor();
    const first = try projector.catchUp(allocator, io, &cursor, 2);
    try testing.expectEqual(@as(usize, 2), first.copied);
    try testing.expectError(error.ProjectionUnconfirmed, ready.outbox.reclaim(allocator, io, 3, ack.service()));
    try testing.expectEqual(.committed, try lookup(allocator, io, ready.outbox, 0));
    const rest = try projector.catchUp(allocator, io, &cursor, 8);
    try testing.expectEqual(@as(usize, 2), rest.copied);
    try testing.expectEqual(@as(u64, 4), cursor.next);
    granted = false;
    try testing.expectError(error.FenceLost, ready.outbox.reclaim(allocator, io, cursor.next, ack.service()));
    try testing.expectError(error.FenceLost, ready.outbox.projectionCursor(allocator, io, &projector));
    try testing.expectEqual(.committed, try lookup(allocator, io, ready.outbox, 0));
    granted = true;
    ready.faults.after = 5;
    try testing.expectError(error.CommitUncertain, ready.outbox.reclaim(allocator, io, cursor.next, ack.service()));
    try testing.expectEqual(@as(u64, 4), try ready.outbox.reclaim(allocator, io, cursor.next, ack.service()));
    try testing.expectEqual(.stale, try lookup(allocator, io, ready.outbox, 0));
    var expired = projector.cursor();
    try testing.expectEqual(.stale, (try projector.catchUp(allocator, io, &expired, 1)).status);
    try testing.expectEqual(@as(u64, 0), expired.next);
    var recovered = try ready.outbox.projectionCursor(allocator, io, &projector);
    try testing.expectEqual(cursor, recovered);
    try testing.expectEqual(.missing, (try projector.catchUp(allocator, io, &recovered, 1)).status);
    const runtime = ready.profile.runtime(null);
    try testing.expectEqual(.done, (try runtime.advance(allocator, io, root)).status);
    try testing.expectEqual(@as(usize, 1), ready.fixture.tool_calls);
}

fn readAt(allocator: Allocator, io: Io, source: *const outbox.Outbox, position: u53) !projection.Record {
    const port = source.source();
    const found = try port.exact(port.context, allocator, io, native, position);
    return if (found == .committed) found.committed else error.TestUnexpectedResult;
}

fn lookup(allocator: Allocator, io: Io, source: *const outbox.Outbox, position: u53) !std.meta.Tag(projection.Lookup) {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const port = source.source();
    const status = try port.exact(port.context, arena.allocator(), io, native, position);
    return std.meta.activeTag(status);
}

const Fixture = struct {
    tool_calls: usize = 0,
    hold: bool = false,

    fn catalog(fixture: *Fixture, allocator: Allocator) !chain.catalog.Catalog {
        return chain.catalog.Catalog.make(allocator, .standard, &.{.{
            .name = "echo",
            .description = "fixture echo",
            .capabilities = &.{},
            .context = fixture,
            .invoke = tool,
        }});
    }

    fn driver(fixture: *Fixture, mounted: *const chain.catalog.Catalog, backing: storage.Store) chain.Chain {
        return .{
            .interpreter = .{ .context = fixture, .run_fn = run },
            .store = backing,
            .digest = .standard,
            .catalog = mounted,
            .authorize = .{ .context = fixture, .check = authorize },
        };
    }

    fn authorize(context: ?*anyopaque, _: Io, request: chain.Authorization) chain.AuthorizeError!void {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.Denied));
        if (fixture.hold) return error.ApprovalRequired;
        if (!std.mem.eql(u8, request.name, "author") and !std.mem.eql(u8, request.name, "echo")) return error.Denied;
    }

    fn tool(context: ?*anyopaque, _: Allocator, _: Io, _: Json, _: chain.catalog.CallSlot) runner.ScriptFailure!chain.catalog.Result {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.ToolDenied));
        fixture.tool_calls += 1;
        return .{ .value = .{ .integer = 17 } };
    }

    fn run(_: *const anyopaque, allocator: Allocator, io: Io, script: runner.Script, handler: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
        const frames = if (std.mem.eql(u8, script.text, "tool"))
            "{\"call\":{\"name\":\"echo\",\"payload\":{\"key\":\"fixture-only-input\"}}}\n{\"outcome\":{\"_tag\":\"Done\",\"value\":17}}\n"
        else
            "{\"outcome\":{\"_tag\":\"Done\",\"value\":17}}\n";
        var input: Io.Reader = .fixed(frames);
        var buffer: [100]u8 = undefined;
        var output: Io.Writer = .fixed(&buffer);
        return runner.exchange(allocator, io, .standard, &input, &output, handler, 8);
    }
};

const Faults = struct {
    backing: storage.Store,
    before: ?u64 = null,
    after: ?u64 = null,
    const table: storage.Store.VTable = .{ .load = load, .commit = commit };

    fn store(faults: *Faults) storage.Store {
        return .{ .context = faults, .vtable = &table };
    }
    fn load(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8) storage.StoreError!?storage.Snapshot {
        const faults: *const Faults = @ptrCast(@alignCast(context));
        return faults.backing.load(allocator, io, id);
    }
    fn commit(context: *const anyopaque, allocator: Allocator, io: Io, id: []const u8, expected: ?u64, bytes: []const u8) storage.StoreError!u64 {
        const faults: *Faults = @ptrCast(@alignCast(@constCast(context)));
        const next = (expected orelse 0) + 1;
        if (faults.before == next) {
            faults.before = null;
            return error.CommitUncertain;
        }
        const result = try faults.backing.commit(allocator, io, id, expected, bytes);
        if (faults.after == next) {
            faults.after = null;
            return error.CommitUncertain;
        }
        return result;
    }
};

fn authorizeProjection(context: ?*const anyopaque, _: Allocator, io: Io, scope: projection.Scope) projection.Error!bool {
    try io.checkCancel();
    const granted: *const bool = @ptrCast(@alignCast(context orelse return false));
    return granted.* and scope.eql(native);
}

fn now(_: ?*anyopaque, io: Io) journal.JournalError!u64 {
    try io.checkCancel();
    return 42;
}

fn report(_: ?*anyopaque, stage: db.WriteObserver.Event, err: db.DatabaseError) void {
    std.log.warn("Chain outbox fixture database {t}: {t}", .{ stage, err });
}
