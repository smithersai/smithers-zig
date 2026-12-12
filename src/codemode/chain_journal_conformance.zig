//! Pinned Chain wire fixtures and exact event publication on disposable SQL.
const std = @import("std");
const events = @import("chain_events.zig");
const projection = @import("chain_journal_projection.zig");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const journal = @import("../journal/model.zig");
const migrations = @import("../journal_upstream_sql.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const fixture_run = "run-fixture";
const empty_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const docs = [_][]const u8{
    "{\"_tag\":\"ChainStarted\",\"goal\":\"fixture\",\"envelope\":{\"user\":\"test\"}}",
    "{\"_tag\":\"SteeringDrained\",\"link\":0,\"ordinal\":0,\"messages\":[\"short line\",\"next line\"]}",
    "{\"_tag\":\"GateRejected\",\"link\":0,\"ordinal\":1,\"observation\":{\"kind\":\"shape\",\"message\":\"fixture refusal\"}}",
    "{\"_tag\":\"CallSettled\",\"link\":0,\"key\":{\"link\":0,\"scriptDigest\":\"\",\"ordinal\":2,\"entryDigest\":\"" ++ empty_digest ++ "\"},\"name\":\"author\",\"payload\":{\"context\":[\"fixture\"],\"key\":\"fixture-projection-field\"},\"result\":{\"text\":\"\",\"digest\":\"" ++ empty_digest ++ "\"}}",
    "{\"_tag\":\"LinkAuthored\",\"link\":1,\"script\":{\"text\":\"\",\"digest\":\"" ++ empty_digest ++ "\"}}",
    "{\"_tag\":\"LinkEnded\",\"link\":0,\"outcome\":{\"_tag\":\"To\",\"script\":{\"text\":\"\",\"digest\":\"" ++ empty_digest ++ "\"}}}",
    "{\"_tag\":\"LinkEnded\",\"link\":1,\"outcome\":{\"_tag\":\"Park\",\"reason\":{\"code\":\"event\",\"message\":\"finished fixture\"}}}",
};

test "chain journal pinned six event shapes round trip owned bytes and scopes" {
    const allocator = testing.allocator;
    var values: [docs.len]events.Decoded = undefined;
    var decoded_count: usize = 0;
    defer for (values[0..decoded_count]) |*decoded| decoded.deinit();
    var input: [docs.len]events.Event = undefined;
    for (docs, 0..) |body, i| {
        const mutable = try allocator.dupe(u8, body);
        defer allocator.free(mutable);
        values[i] = try events.decode(allocator, mutable);
        decoded_count += 1;
        @memset(mutable, '!');
        input[i] = values[i].event;
        const output = try events.encode(allocator, input[i]);
        defer allocator.free(output);
        try testing.expectEqualStrings(body, output);
    }
    var root = try events.fold(allocator, &input, "", 0);
    defer root.deinit();
    try testing.expect(root.started);
    try testing.expectEqual(@as(usize, 2), root.link_count);
    try testing.expect(root.authored == null);
    try testing.expectEqualStrings("author", root.settled.get(2).?.name);
    try testing.expectEqual(.shape, root.rejected.get(1).?.observation.kind);
    try testing.expectEqualStrings("fixture refusal", root.observations.items[0].message);
    try testing.expectEqualStrings("short line", root.steering.items[0]);
    try testing.expectEqualStrings("next line", root.steering.items[1]);
    try testing.expect(root.steered_ordinals.contains(0));
    try testing.expectEqual(.event, root.terminal.?.Park.code);

    var link = try events.fold(allocator, input[0 .. input.len - 1], "", 1);
    defer link.deinit();
    try testing.expectEqualStrings(empty_digest, link.authored.?.digest);
    try testing.expect(link.terminal == null);

    var child = try events.decode(allocator, "{\"_tag\":\"LinkEnded\",\"chain\":\"parent/0.2\",\"link\":0,\"outcome\":{\"_tag\":\"Done\",\"value\":7}}");
    defer child.deinit();
    const mixed = input ++ [_]events.Event{child.event};
    var child_fold = try events.fold(allocator, &mixed, "parent/0.2", 0);
    defer child_fold.deinit();
    try testing.expect(!child_fold.started);
    try testing.expectEqual(@as(i64, 7), child_fold.terminal.?.Done.integer);
    var independent = try events.fold(allocator, &mixed, "", 0);
    defer independent.deinit();
    try testing.expectEqual(.event, independent.terminal.?.Park.code);

    try testing.expectError(error.InvalidEvent, events.decode(allocator, "{\"_tag\":\"GateRejected\",\"link\":0,\"ordinal\":-1,\"observation\":{\"kind\":\"shape\",\"message\":\"wrong ordinal\"}}"));
    try testing.expectError(error.InvalidEvent, events.decode(allocator, "{\"_tag\":\"Unknown\"}"));
}

test "chain journal observation caps replace legacy surrogates and preserve complete code points" {
    const allocator = testing.allocator;
    const repaired = try events.Observation.make(allocator, .shape, "a\xed\xa0\x80x");
    defer allocator.free(repaired.message);
    try testing.expectEqualStrings("a�x", repaired.message);
    const fill: [8180]u8 = @splat('a');
    const longer = fill ++ "😀" ++ "more text than the cap";
    const observation = try events.Observation.make(allocator, .fuel, longer);
    defer allocator.free(observation.message);
    try testing.expectEqualStrings(fill ++ "[truncated]", observation.message);
    const rendered = try observation.render(allocator);
    defer allocator.free(rendered);
    try testing.expect(std.mem.startsWith(u8, rendered, "[fuel] "));
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const lines = try events.recoveryContext(arena.allocator(), &.{ observation, observation, observation, observation, observation });
    try testing.expectEqual(@as(usize, 4), lines.len);
    try testing.expect(std.mem.endsWith(u8, lines[lines.len - 1], "[truncated]"));
    for (lines) |line| try testing.expect(std.unicode.utf8ValidateSlice(line));
}

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("chain journal SQLite close failed: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = .{ .context = null, .event = report } };
    try verify(allocator, io, &writer);
}

pub fn runPostgres(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var config: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    var admin = try postgres.Connection.open(&library, allocator, io, .system, config);
    defer admin.close();
    var admin_writer: db.DurableWriter = .{ .client = admin.service(), .io = io, .allocator = allocator, .observer = .{ .context = null, .event = report } };
    try admin_writer.write(.{ .context = null, .run = createSchema });
    defer admin_writer.write(.{ .context = null, .run = dropSchema }) catch |err| std.log.err("chain journal PostgreSQL fixture cleanup failed: {t}", .{err});

    config.schema = "chain_journal_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, config);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = admin_writer.observer };
    try verify(allocator, io, &writer);
}

fn verify(allocator: Allocator, io: Io, writer: *db.DurableWriter) !void {
    var applied = try migrations.run(allocator, writer);
    defer applied.deinit();
    const physical: projection.sql.Store = .{
        .journal_store = .{ .writer = writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = now }, .redactor = .structural, .digest = .standard },
    };
    var fixture: Fixture = .{ .physical = physical.destination() };
    var projector = try projection.Projector.init(allocator, fixture.options());
    defer projector.deinit();
    var cursor = projector.cursor();

    fixture.allow = false;
    try testing.expectError(error.FenceLost, projector.catchUp(allocator, io, &cursor, 1));
    try testing.expectEqual(@as(usize, 0), fixture.reads);
    fixture.allow = true;
    fixture.mode = .pending;
    try testing.expectEqual(.pending, (try projector.catchUp(allocator, io, &cursor, 1)).status);
    fixture.mode = .missing;
    try testing.expectEqual(.missing, (try projector.catchUp(allocator, io, &cursor, 1)).status);
    fixture.mode = .stale;
    try testing.expectEqual(.stale, (try projector.catchUp(allocator, io, &cursor, 1)).status);
    fixture.mode = .foreign_scope;
    try testing.expectError(error.ConflictingEvidence, projector.catchUp(allocator, io, &cursor, 1));
    fixture.mode = .foreign_event;
    try testing.expectError(error.ConflictingEvidence, projector.catchUp(allocator, io, &cursor, 1));
    fixture.mode = .changed;
    fixture.reads = 0;
    try testing.expectError(error.ConflictingEvidence, projector.catchUp(allocator, io, &cursor, 1));
    fixture.mode = .vanished;
    fixture.reads = 0;
    try testing.expectEqual(.missing, (try projector.catchUp(allocator, io, &cursor, 1)).status);
    fixture.mode = .revoke;
    fixture.reads = 0;
    try testing.expectError(error.FenceLost, projector.catchUp(allocator, io, &cursor, 1));
    fixture.allow = true;
    fixture.mode = .normal;
    fixture.sink_pending = true;
    try testing.expectEqual(.destination_pending, (try projector.catchUp(allocator, io, &cursor, 1)).status);
    fixture.sink_pending = false;
    try testing.expectEqual(@as(u64, 0), cursor.next);
    var empty = try history(allocator, physical);
    defer empty.deinit();
    try testing.expectEqual(@as(usize, 0), empty.entries.len);

    fixture.drop_ack = 1;
    try testing.expectError(error.SinkFailed, projector.catchUp(allocator, io, &cursor, 2));
    try testing.expectEqual(@as(u64, 1), cursor.next);
    var committed = try history(allocator, physical);
    defer committed.deinit();
    try testing.expectEqual(@as(usize, 2), committed.entries.len);

    var restarted = try projection.Projector.init(allocator, fixture.options());
    defer restarted.deinit();
    fixture.allow = false;
    try testing.expectError(error.FenceLost, restarted.catchUp(allocator, io, &cursor, 1));
    try testing.expectEqual(@as(u64, 1), cursor.next);
    fixture.allow = true;
    const recovered = try restarted.catchUp(allocator, io, &cursor, docs.len);
    try testing.expectEqual(.missing, recovered.status);
    try testing.expectEqual(docs.len - 1, recovered.copied);
    try testing.expectEqual(@as(u64, docs.len), cursor.next);
    try testing.expectEqual(@as(journal.SourceSeq, docs.len - 1), recovered.last.?.source_seq);
    var rows = try history(allocator, physical);
    defer rows.deinit();
    try testing.expectEqual(@as(usize, docs.len), rows.entries.len);
    for (rows.entries, docs, 0..) |entry, expected, index| {
        const id = try journal.makeEventId(allocator, fixture_run, &projector.source_id, index);
        defer allocator.free(id);
        try testing.expectEqualStrings(id, entry.event_id);
        try testing.expectEqual(@as(journal.SourceSeq, @intCast(index)), entry.source_seq);
        var exact = try events.decode(allocator, entry.payload_json);
        defer exact.deinit();
        const reencoded = try events.encode(allocator, exact.event);
        defer allocator.free(reencoded);
        if (index == 3) {
            try testing.expectEqualStrings("[REDACTED]", exact.event.data.CallSettled.payload.object.get("key").?.string);
            try testing.expectEqualStrings(empty_digest, exact.event.data.CallSettled.key.entryDigest);
            try testing.expect(std.mem.indexOf(u8, reencoded, "fixture-projection-field") == null);
        } else try testing.expectEqualStrings(expected, reencoded);
        try testing.expect(std.mem.indexOf(u8, entry.meta_json, "\"lineageId\":\"lineage-fixture\"") != null);
    }

    var changed_cursor = restarted.cursor();
    fixture.mode = .different_content;
    try testing.expectError(error.IdempotencyConflict, restarted.catchUp(allocator, io, &changed_cursor, 1));
    try testing.expectEqual(@as(u64, 0), changed_cursor.next);
    var next_epoch = fixture.options();
    next_epoch.scope.generation = 1;
    var scoped = try projection.Projector.init(allocator, next_epoch);
    defer scoped.deinit();
    try testing.expectError(error.InvalidCursor, scoped.catchUp(allocator, io, &cursor, 1));
}

const Fixture = struct {
    physical: projection.Destination,
    mode: enum { normal, pending, missing, stale, foreign_scope, foreign_event, revoke, changed, vanished, different_content } = .normal,
    reads: usize = 0,
    allow: bool = true,
    sink_pending: bool = false,
    drop_ack: ?u53 = null,

    fn options(fixture: *Fixture) projection.Options {
        return .{
            .scope = .{ .run_id = fixture_run, .lineage_id = "lineage-fixture", .chain = "" },
            .authority = .{ .context = fixture, .verify = permit },
            .source = .{ .context = fixture, .exact = evidence },
            .destination = .{ .context = fixture, .append = append },
            .digest = .standard,
        };
    }

    fn permit(context: ?*const anyopaque, _: Allocator, io: Io, scope: projection.Scope) projection.Error!bool {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.FenceLost));
        try io.checkCancel();
        return fixture.allow and scope.eql(fixtureScope());
    }

    fn evidence(context: ?*const anyopaque, allocator: Allocator, io: Io, scope: projection.Scope, position: u53) projection.Error!projection.Lookup {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        try io.checkCancel();
        fixture.reads += 1;
        if (!scope.eql(fixtureScope())) return .stale;
        if (position >= docs.len) return .missing;
        var record: projection.Record = .{ .scope = scope, .position = position, .revision = @as(u53, position) + 1, .event_json = docs[position] };
        switch (fixture.mode) {
            .pending => return .pending,
            .missing => return .missing,
            .stale => return .stale,
            .foreign_scope => record.scope.chain = "different",
            .foreign_event => record.event_json = "{\"_tag\":\"ChainStarted\",\"chain\":\"different\",\"goal\":\"fixture\",\"envelope\":null}",
            .revoke => if (fixture.reads == 2) {
                fixture.allow = false;
            },
            .vanished => if (fixture.reads == 2) return .missing,
            .changed => if (fixture.reads == 2) {
                record.revision += 1;
            },
            .different_content => record.event_json = "{\"_tag\":\"ChainStarted\",\"goal\":\"changed\",\"envelope\":null}",
            .normal => {},
        }
        record.event_json = try allocator.dupe(u8, record.event_json);
        return .{ .committed = record };
    }

    fn append(context: ?*const anyopaque, allocator: Allocator, io: Io, input: journal.Input) projection.Error!journal.DurableReceipt {
        const fixture: *Fixture = @ptrCast(@alignCast(@constCast(context orelse return error.SinkFailed)));
        if (fixture.sink_pending) return .{ .duplicate = .{ .seq = 0, .source_seq = input.source_seq.?, .status = .pending } };
        const result = try fixture.physical.append(fixture.physical.context, allocator, io, input);
        if (fixture.drop_ack) |position| if (position == input.source_seq.?) {
            fixture.drop_ack = null;
            return error.SinkFailed;
        };
        return result;
    }
};

fn fixtureScope() projection.Scope {
    return .{ .run_id = fixture_run, .lineage_id = "lineage-fixture", .chain = "" };
}

fn history(allocator: Allocator, physical: projection.sql.Store) journal.JournalError!journal.EntriesPage {
    return physical.journal_store.entries(allocator, .{ .run_id = fixture_run, .event_types = &.{projection.event_type}, .limit = 32 }, null);
}

fn now(_: ?*anyopaque, io: Io) journal.JournalError!u64 {
    try io.checkCancel();
    return 42;
}

fn report(_: ?*anyopaque, stage: db.WriteObserver.Event, err: db.DatabaseError) void {
    std.log.warn("chain journal database fixture {t}: {t}", .{ stage, err });
}

fn createSchema(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("CREATE SCHEMA chain_journal_fixture", &.{}, null);
}

fn dropSchema(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("DROP SCHEMA chain_journal_fixture CASCADE", &.{}, null);
}
