//! SQLite and PostgreSQL promotion recovery across a real Chain FileStore.
const std = @import("std");
const chain = @import("chain.zig");
const outbox = @import("chain_outbox.zig");
const projection = @import("chain_journal_projection.zig");
const events = @import("chain_events.zig");
const author = @import("author.zig");
const runner = @import("runner.zig");
const storage = @import("../engine_store.zig");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const notification = @import("../notifications/model.zig");
const durable = @import("../notifications/durable.zig");
const notification_sqlite = @import("../notifications/sqlite.zig");
const notification_postgres = @import("../notifications/postgres.zig");
const payload = @import("../notifications/steer_payload.zig");
const journal = @import("../journal/model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const testing = std.testing;
const same = std.mem.eql;
const bootstrap_scope: projection.Scope = .{ .run_id = "bootstrap-run", .lineage_id = "bootstrap-lineage", .chain = "root", .generation = 4 };
const guest_scope: projection.Scope = .{ .run_id = "guest-run", .lineage_id = "guest-lineage", .chain = "root", .generation = 5 };

pub fn runSqlite(allocator: Allocator, io: Io, library_path: []const u8) !void {
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("Chain steering SQLite close {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    const sql: notification_sqlite.SqliteJournalStore = .{ .writer = &writer, .redactor = .structural, .clock = .{ .context = null, .now_ms = nowSigned } };
    try sql.initialize();
    const queue: durable.DurableQueue = .{ .backend = sql.backend(), .digest = .standard };
    try verify(allocator, io, queue.service());
}

pub fn runPostgres(allocator: Allocator, io: Io, library_path: []const u8, socket_dir: []const u8, port: u16) !void {
    var library = try postgres.Library.open(library_path);
    defer library.close();
    var settings: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    var admin = try postgres.Connection.open(&library, allocator, io, .system, settings);
    defer admin.close();
    _ = try admin.service().execute(allocator, io, "CREATE SCHEMA chain_steering_fixture", &.{}, null);
    defer _ = admin.service().execute(allocator, io, "DROP SCHEMA chain_steering_fixture CASCADE", &.{}, null) catch |err| blk: {
        std.log.err("Chain steering PostgreSQL fixture cleanup {t}", .{err});
        break :blk 0;
    };
    settings.schema = "chain_steering_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, settings);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .allocator = allocator, .io = io, .observer = .{ .context = null, .event = observe } };
    const sql: notification_postgres.PostgresJournalStore = .{
        .journal_store = .{ .writer = &writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = null, .now = now }, .redactor = .structural, .digest = .standard },
    };
    var installed = try sql.initialize(allocator);
    defer installed.deinit();
    const queue: durable.DurableQueue = .{ .backend = sql.backend(), .digest = .standard };
    try verify(allocator, io, queue.service());
}

fn verify(allocator: Allocator, io: Io, queue: notification.NotificationQueue) !void {
    try cutoff(allocator, queue);
    try bootstrap(allocator, io, queue);
    try guestAuthor(allocator, io, queue);
}

fn cutoff(allocator: Allocator, queue: notification.NotificationQueue) !void {
    const scope: projection.Scope = .{ .run_id = "cutoff-run", .lineage_id = "cutoff-lineage", .chain = "root" };
    const admitted = try admit(allocator, queue, scope, "edited", .{ .message = "before" }, 1);
    _ = try admit(allocator, queue, scope, "edited", .{ .message = "after" }, 2);
    _ = try admit(allocator, queue, scope, "seat-control", .{ .seat = "mock" }, null);
    var input: notification.DrainInput = .{
        .run_id = scope.run_id,
        .target_lineage_id = scope.lineage_id,
        .boundary = "chain-pin",
        .would_idle = false,
        .selection = .chain_messages,
        .cutoff_seq = admitted,
    };
    {
        var first = try queue.drain(allocator, input);
        defer first.deinit();
        try testing.expectEqual(admitted, first.chain_cutoff_seq.?);
        try testing.expect(!first.duplicate);
        try testing.expectEqual(@as(usize, 0), first.notifications.len);
    }
    _ = try admit(allocator, queue, scope, "late", .{ .message = "next" }, 1);
    input.cutoff_seq = null;
    {
        var replay = try queue.drain(allocator, input);
        defer replay.deinit();
        try testing.expect(replay.duplicate);
        try testing.expectEqual(admitted, replay.chain_cutoff_seq.?);
        try testing.expectEqual(@as(usize, 0), replay.notifications.len);
    }
    input.cutoff_seq = admitted + 1;
    try testing.expectError(error.NotificationUnavailable, queue.drain(allocator, input));
    input.cutoff_seq = null;
    input.selection = .turn;
    try testing.expectError(error.NotificationUnavailable, queue.drain(allocator, input));

    input.boundary = "limited";
    input.selection = .chain_messages;
    input.chain_limits.bytes = 0;
    try testing.expectError(error.NotificationFull, queue.drain(allocator, input));
    var pending = try queue.pending(allocator, scope.run_id);
    defer pending.deinit();
    try testing.expectEqual(@as(usize, 3), pending.notifications.len);
    input.boundary = "ordinary-turn";
    input.selection = .turn;
    input.cutoff_seq = admitted;
    var ordinary = try queue.drain(allocator, input);
    defer ordinary.deinit();
    try testing.expect(ordinary.chain_cutoff_seq == null);
    try testing.expectEqual(@as(usize, 1), ordinary.notifications.len);
    try testing.expectEqualStrings("after", ordinary.notifications[0].payload.object.get("body").?.string);
    input.selection = .chain_messages;
    try testing.expectError(error.NotificationUnavailable, queue.drain(allocator, input));
}

fn bootstrap(allocator: Allocator, io: Io, queue: notification.NotificationQueue) !void {
    const scope = bootstrap_scope;
    _ = try admit(allocator, queue, scope, "first", .{ .message = "Bearer synthetic-redaction-fixture" }, 1);
    _ = try admit(allocator, queue, scope, "seat-control", .{ .seat = "fixture-seat" }, null);
    var system = notification.Notification.humanSteer(scope.run_id, "system-note", "fixture", .{ .string = "unrelated system" }, null);
    system.target_lineage_id = scope.lineage_id;
    system.tag = .@"system-event";
    system.delivery = .queue;
    var system_receipt = try queue.admit(allocator, scope.run_id, system, null);
    defer system_receipt.deinit();
    var other = scope;
    other.lineage_id = "foreign-lineage";
    _ = try admit(allocator, queue, other, "foreign", .{ .message = "not for root" }, 1);

    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const files: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var faults: Faults = .{ .backing = files.service() };
    var fixture: Fixture = .{ .scope = scope, .held = true, .shape_first = true };
    var seat = try author.link.Entry.init(allocator, "fixture-prefix", .standard, fixture.authorPort());
    defer seat.deinit();
    var catalog = try chain.catalog.Catalog.make(allocator, .standard, &.{seat.declaration()});
    defer catalog.deinit();
    var probe: Probe = .{ .backing = queue, .fixture = &fixture };
    var profile: outbox.Profile = undefined;
    try profile.init(allocator, fixture.driver(&catalog, faults.service()), .{
        .scope = scope,
        .backing = faults.service(),
        .digest = .standard,
        .redactor = .structural,
        .steering = .{ .queue = probe.service(), .queue_id = "fixture-queue", .authority = fixture.scopePort() },
    });
    defer profile.deinit();
    const runtime = profile.runtime(&seat);
    try testing.expectError(error.InvalidJournal, runtime.start(allocator, io, .{ .id = "root/0.1", .goal = "child" }));
    _ = try runtime.start(allocator, io, .{ .id = scope.chain, .goal = "bootstrap", .context = &.{"base"} });
    try testing.expectEqual(.approval_wait, (try runtime.advance(allocator, io, scope.chain)).status);
    try testing.expectEqual(@as(usize, 0), probe.drains);
    fixture.held = false;
    probe.lose = true;
    try testing.expectError(error.SteeringUnavailable, runtime.advance(allocator, io, scope.chain));
    try expectLookup(allocator, io, &profile.outbox, scope, 1, .missing);
    try testing.expectEqual(@as(usize, 0), fixture.author_calls);
    try testing.expectEqual(@as(usize, 1), probe.drains);

    _ = try admit(allocator, queue, scope, "later", .{ .message = "later original" }, 1);
    _ = try admit(allocator, queue, scope, "later", .{ .message = "later edit" }, 2);
    probe.revoke = true;
    try testing.expectError(error.SteeringUnavailable, runtime.advance(allocator, io, scope.chain));
    try expectLookup(allocator, io, &profile.outbox, scope, 1, .missing);
    try testing.expectEqual(@as(usize, 0), fixture.author_calls);
    try testing.expectEqual(@as(usize, 2), probe.drains);
    try testing.expectEqual(probe.first_cutoff, probe.last_cutoff);
    var pending = try queue.pending(allocator, scope.run_id);
    defer pending.deinit();
    try testing.expectEqual(@as(usize, 4), pending.notifications.len);

    fixture.granted = true;
    faults.after = 3;
    try testing.expectError(error.SteeringUnavailable, runtime.advance(allocator, io, scope.chain));
    try expectSteer(allocator, io, &profile.outbox, scope, 1, 0, 0, &.{"[REDACTED]"});
    try testing.expectEqual(@as(usize, 3), probe.drains);
    try testing.expectEqual(@as(usize, 0), fixture.author_calls);
    var unbound: outbox.Profile = undefined;
    try unbound.init(allocator, fixture.driver(&catalog, faults.service()), .{
        .scope = scope,
        .backing = faults.service(),
        .digest = .standard,
        .redactor = .structural,
    });
    defer unbound.deinit();
    try testing.expectError(error.IntegrityMismatch, unbound.runtime(&seat).advance(allocator, io, scope.chain));
    var moved: outbox.Profile = undefined;
    try moved.init(allocator, fixture.driver(&catalog, faults.service()), .{
        .scope = scope,
        .backing = faults.service(),
        .digest = .standard,
        .redactor = .structural,
        .steering = .{ .queue = probe.service(), .queue_id = "different-queue", .authority = fixture.scopePort() },
    });
    defer moved.deinit();
    try testing.expectError(error.IntegrityMismatch, moved.runtime(&seat).advance(allocator, io, scope.chain));
    var reopened: outbox.Profile = undefined;
    try reopened.init(allocator, fixture.driver(&catalog, faults.service()), .{
        .scope = scope,
        .backing = faults.service(),
        .digest = .standard,
        .redactor = .structural,
        .steering = .{ .queue = probe.service(), .queue_id = "fixture-queue", .authority = fixture.scopePort() },
    });
    defer reopened.deinit();
    const restarted = reopened.runtime(&seat);
    _ = try restarted.advance(allocator, io, scope.chain);
    try testing.expectEqual(@as(usize, 3), probe.drains);
    try testing.expectEqual(@as(usize, 1), fixture.author_calls);
    try testing.expect(fixture.first_context_correct);
    try expectLookup(allocator, io, &profile.outbox, scope, 3, .missing);

    fixture.held = true;
    try testing.expectEqual(.approval_wait, (try restarted.advance(allocator, io, scope.chain)).status);
    try testing.expectEqual(@as(usize, 3), probe.drains);
    fixture.held = false;
    _ = try restarted.advance(allocator, io, scope.chain);
    try testing.expectEqual(@as(usize, 4), probe.drains);
    try testing.expectEqual(@as(usize, 2), fixture.author_calls);
    try testing.expect(fixture.second_context_correct);
    try expectSteer(allocator, io, &profile.outbox, scope, 3, 0, 1, &.{"later edit"});
    try testing.expectEqual(.done, (try restarted.advance(allocator, io, scope.chain)).status);
    try testing.expectEqual(@as(usize, 4), probe.drains);
    try expectLookup(allocator, io, &profile.outbox, other, 1, .stale);
    var unsettled = try queue.pending(allocator, scope.run_id);
    defer unsettled.deinit();
    try testing.expectEqual(@as(usize, 3), unsettled.notifications.len);
}

fn guestAuthor(allocator: Allocator, io: Io, queue: notification.NotificationQueue) !void {
    const scope = guest_scope;
    _ = try admit(allocator, queue, scope, "guest-note", .{ .message = "for the guest author" }, null);
    var directory = testing.tmpDir(.{});
    defer directory.cleanup();
    const files: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var faults: Faults = .{ .backing = files.service() };
    var fixture: Fixture = .{ .scope = scope };
    var seat = try author.link.Entry.init(allocator, "guest-prefix", .standard, fixture.authorPort());
    defer seat.deinit();
    var catalog = try chain.catalog.Catalog.make(allocator, .standard, &.{seat.declaration()});
    defer catalog.deinit();
    var probe: Probe = .{ .backing = queue, .fixture = &fixture };
    var profile: outbox.Profile = undefined;
    try profile.init(allocator, fixture.driver(&catalog, faults.service()), .{
        .scope = scope,
        .backing = faults.service(),
        .digest = .standard,
        .redactor = .structural,
        .steering = .{ .queue = probe.service(), .queue_id = "fixture-queue", .authority = fixture.scopePort() },
    });
    defer profile.deinit();
    const runtime = profile.runtime(null);
    _ = try runtime.start(allocator, io, .{ .id = scope.chain, .goal = "fixture", .seed = "ask" });
    probe.cancel = true;
    try testing.expectError(error.Canceled, runtime.advance(allocator, io, scope.chain));
    try expectLookup(allocator, io, &profile.outbox, scope, 2, .missing);
    probe.lose = true;
    try testing.expectError(error.SteeringUnavailable, runtime.advance(allocator, io, scope.chain));
    try expectLookup(allocator, io, &profile.outbox, scope, 2, .missing);
    try testing.expectEqual(@as(usize, 0), fixture.author_calls);
    faults.before = 5;
    try testing.expectError(error.CommitUncertain, runtime.advance(allocator, io, scope.chain));
    try expectSteer(allocator, io, &profile.outbox, scope, 2, 0, 0, &.{"for the guest author"});
    try testing.expect(fixture.first_context_correct);
    try testing.expectEqual(@as(usize, 1), fixture.author_calls);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const receipt = try read(scratch, io, &profile.outbox, scope, 3);
    var call = try events.decode(scratch, receipt.event_json);
    defer call.deinit();
    const context = call.event.data.CallSettled.payload.object.get("context").?.array.items;
    try testing.expectEqual(@as(usize, 1), context.len);
    try testing.expectEqualStrings("guest base", context[0].string);
    _ = try admit(allocator, queue, scope, "next", .{ .message = "do not repeat" }, null);
    try testing.expectEqual(.active, (try runtime.advance(allocator, io, scope.chain)).status);
    try testing.expectEqual(.done, (try runtime.advance(allocator, io, scope.chain)).status);
    try testing.expectEqual(@as(usize, 1), fixture.author_calls);
    try testing.expectEqual(@as(usize, 3), probe.drains);

    // A new generation gets a new promotion identity for the same ordinal.
    var newer = scope;
    newer.generation += 1;
    fixture.scope = newer;
    var reopened: outbox.Profile = undefined;
    try reopened.init(allocator, fixture.driver(&catalog, faults.service()), .{
        .scope = newer,
        .backing = faults.service(),
        .digest = .standard,
        .redactor = .structural,
        .steering = .{ .queue = probe.service(), .queue_id = "fixture-queue", .authority = fixture.scopePort() },
    });
    defer reopened.deinit();
    try expectLookup(allocator, io, &reopened.outbox, scope, 2, .stale);
    const fresh = reopened.runtime(null);
    _ = try fresh.start(allocator, io, .{ .id = scope.chain, .goal = "fixture", .seed = "ask" });
    _ = try fresh.advance(allocator, io, scope.chain);
    try expectSteer(allocator, io, &reopened.outbox, newer, 2, 0, 0, &.{"do not repeat"});

    // An empty promotion also fixes a cutoff on the first attempt. A
    // newly admitted notice belongs to a later boundary after loss of ACK.
    newer.generation += 1;
    fixture.scope = newer;
    var empty: outbox.Profile = undefined;
    try empty.init(allocator, fixture.driver(&catalog, faults.service()), .{
        .scope = newer,
        .backing = faults.service(),
        .digest = .standard,
        .redactor = .structural,
        .steering = .{ .queue = probe.service(), .queue_id = "fixture-queue", .authority = fixture.scopePort() },
    });
    defer empty.deinit();
    const missing = empty.runtime(null);
    _ = try missing.start(allocator, io, .{ .id = scope.chain, .goal = "fixture", .seed = "ask" });
    probe.lose = true;
    try testing.expectError(error.SteeringUnavailable, missing.advance(allocator, io, scope.chain));
    _ = try admit(allocator, queue, newer, "after-empty", .{ .message = "hold for later" }, null);
    _ = try missing.advance(allocator, io, scope.chain);
    try testing.expectEqual(@as(usize, 1), fixture.last_context_size);
    const empty_event = try read(scratch, io, &empty.outbox, newer, 2);
    var event = try events.decode(scratch, empty_event.event_json);
    defer event.deinit();
    try testing.expectEqual(.CallSettled, std.meta.activeTag(event.event.data));
    var waiting = try queue.pending(allocator, scope.run_id);
    defer waiting.deinit();
    try testing.expectEqual(@as(usize, 1), waiting.notifications.len);
    try testing.expectEqualStrings("after-empty", waiting.notifications[0].id);
}

fn admit(allocator: Allocator, queue: notification.NotificationQueue, scope: projection.Scope, id: []const u8, value: payload.SteerPayload, version: ?u64) !journal.Seq {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var notice = notification.Notification.humanSteer(scope.run_id, id, "fixture", try value.encode(arena.allocator()), null);
    notice.target_lineage_id = scope.lineage_id;
    var accepted = try queue.admit(allocator, scope.run_id, notice, version);
    defer accepted.deinit();
    return accepted.seq orelse error.TestUnexpectedResult;
}

fn expectSteer(allocator: Allocator, io: Io, records: *const outbox.Outbox, scope: projection.Scope, position: u53, link: u53, ordinal: u53, messages: []const []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const record = try read(arena.allocator(), io, records, scope, position);
    var event = try events.decode(allocator, record.event_json);
    defer event.deinit();
    try testing.expectEqual(.SteeringDrained, std.meta.activeTag(event.event.data));
    const drained = event.event.data.SteeringDrained;
    try testing.expectEqual(link, drained.link);
    try testing.expectEqual(ordinal, drained.ordinal);
    try testing.expectEqual(messages.len, drained.messages.len);
    for (messages, drained.messages) |expected, actual| try testing.expectEqualStrings(expected, actual);
}

fn expectLookup(allocator: Allocator, io: Io, records: *const outbox.Outbox, scope: projection.Scope, position: u53, expected: std.meta.Tag(projection.Lookup)) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const source = records.source();
    const result = try source.exact(source.context, arena.allocator(), io, scope, position);
    try testing.expectEqual(expected, std.meta.activeTag(result));
}

fn read(arena: Allocator, io: Io, records: *const outbox.Outbox, scope: projection.Scope, position: u53) !projection.Record {
    const source = records.source();
    return switch (try source.exact(source.context, arena, io, scope, position)) {
        .committed => |record| record,
        else => error.TestUnexpectedResult,
    };
}

const Fixture = struct {
    scope: projection.Scope,
    held: bool = false,
    shape_first: bool = false,
    granted: bool = true,
    author_calls: usize = 0,
    first_context_correct: bool = false,
    second_context_correct: bool = false,
    last_context_size: usize = 0,

    fn driver(fixture: *Fixture, catalog: *const chain.catalog.Catalog, backing: storage.Store) chain.Chain {
        return .{
            .interpreter = .{ .context = fixture, .run_fn = runScript },
            .store = backing,
            .catalog = catalog,
            .authorize = .{ .context = fixture, .check = authorize },
            .digest = .standard,
        };
    }

    fn scopePort(fixture: *Fixture) projection.Authority {
        return .{ .context = fixture, .verify = scopeAuthority };
    }

    fn authorPort(fixture: *Fixture) author.Service {
        return .{ .context = fixture, .author = select };
    }

    fn scopeAuthority(context: ?*const anyopaque, _: Allocator, io: Io, scope: projection.Scope) projection.Error!bool {
        try io.checkCancel();
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return false));
        return fixture.granted and fixture.scope.eql(scope);
    }

    fn authorize(context: ?*anyopaque, _: Io, input: chain.Authorization) chain.AuthorizeError!void {
        const fixture: *const Fixture = @ptrCast(@alignCast(context orelse return error.Denied));
        if (!same(u8, fixture.scope.chain, input.slot.chain)) return error.Denied;
        if (fixture.held) return error.ApprovalRequired;
    }

    fn select(context: ?*anyopaque, _: Allocator, io: Io, request: author.Input) author.Error!author.Answer {
        try io.checkCancel();
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.ResourceLimit));
        fixture.author_calls += 1;
        const lines = request.context;
        fixture.last_context_size = lines.len;
        if (fixture.shape_first) {
            if (fixture.author_calls == 1) {
                fixture.first_context_correct = lines.len == 3 and same(u8, lines[0], "bootstrap") and same(u8, lines[1], "base") and
                    same(u8, lines[2], "[steering] [REDACTED]");
                return .{ .output = "synthetic shape refusal" };
            }
            fixture.second_context_correct = lines.len == 5 and same(u8, lines[3], "[steering] [REDACTED]") and
                same(u8, lines[4], "[steering] later edit");
        } else if (fixture.author_calls == 1) {
            fixture.first_context_correct = lines.len == 2 and same(u8, lines[0], "guest base") and same(u8, lines[1], "[steering] for the guest author");
        }
        return .{ .output = "```zig\nplain\n```" };
    }

    fn runScript(_: *const anyopaque, allocator: Allocator, io: Io, script: runner.Script, handler: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
        const frames = if (same(u8, script.text, "ask"))
            "{\"call\":{\"name\":\"author\",\"payload\":{\"context\":[\"guest base\"]}}}\n{\"outcome\":{\"_tag\":\"To\",\"script\":{\"text\":\"plain\"}}}\n"
        else
            "{\"outcome\":{\"_tag\":\"Done\",\"value\":0}}\n";
        var input: Io.Reader = .fixed(frames);
        var buffer: [4096]u8 = undefined;
        var output: Io.Writer = .fixed(&buffer);
        return runner.exchange(allocator, io, .standard, &input, &output, handler, 8);
    }
};

const Probe = struct {
    backing: notification.NotificationQueue,
    fixture: *Fixture,
    drains: usize = 0,
    cancel: bool = false,
    lose: bool = false,
    revoke: bool = false,
    first_cutoff: ?journal.Seq = null,
    last_cutoff: ?journal.Seq = null,

    const table: notification.NotificationQueue.VTable = .{ .admit = admitWrapped, .drain = drain, .pending = pending };

    fn service(probe: *Probe) notification.NotificationQueue {
        return .{ .context = probe, .vtable = &table };
    }

    fn admitWrapped(context: ?*const anyopaque, allocator: Allocator, run: []const u8, notice: notification.Notification, version: ?u64, detail: ?*notification.Diagnostic) notification.Error!notification.AdmissionReceipt {
        const probe: *const Probe = @ptrCast(@alignCast(context orelse return error.NotificationUnavailable));
        return probe.backing.admitWithDetail(allocator, run, notice, version, detail);
    }

    fn pending(context: ?*const anyopaque, allocator: Allocator, run: []const u8) notification.Error!notification.PendingReceipt {
        const probe: *const Probe = @ptrCast(@alignCast(context orelse return error.NotificationUnavailable));
        return probe.backing.pending(allocator, run);
    }

    fn drain(context: ?*const anyopaque, allocator: Allocator, input: notification.DrainInput, detail: ?*notification.Diagnostic) notification.Error!notification.DrainReceipt {
        const probe: *Probe = @ptrCast(@alignCast(@constCast(context orelse return error.NotificationUnavailable)));
        probe.drains += 1;
        if (probe.cancel) {
            probe.cancel = false;
            return error.Canceled;
        }
        var saved = try probe.backing.drainWithDetail(allocator, input, detail);
        if (probe.first_cutoff == null) probe.first_cutoff = saved.chain_cutoff_seq;
        probe.last_cutoff = saved.chain_cutoff_seq;
        if (probe.lose) {
            probe.lose = false;
            saved.deinit();
            return error.NotificationUnavailable;
        }
        if (probe.revoke) {
            probe.revoke = false;
            probe.fixture.granted = false;
        }
        return saved;
    }
};

const Faults = struct {
    backing: storage.Store,
    before: ?u64 = null,
    after: ?u64 = null,
    const table: storage.Store.VTable = .{ .load = load, .commit = commit };

    fn service(faults: *Faults) storage.Store {
        return .{ .context = faults, .vtable = &table };
    }

    fn load(context: *const anyopaque, allocator: Allocator, io: Io, key: []const u8) storage.StoreError!?storage.Snapshot {
        const faults: *const Faults = @ptrCast(@alignCast(context));
        return faults.backing.load(allocator, io, key);
    }

    fn commit(context: *const anyopaque, allocator: Allocator, io: Io, key: []const u8, expected: ?u64, bytes: []const u8) storage.StoreError!u64 {
        const faults: *Faults = @ptrCast(@alignCast(@constCast(context)));
        const next = (expected orelse 0) + 1;
        if (faults.before == next) {
            faults.before = null;
            return error.CommitUncertain;
        }
        const written = try faults.backing.commit(allocator, io, key, expected, bytes);
        if (faults.after == next) {
            faults.after = null;
            return error.CommitUncertain;
        }
        return written;
    }
};

fn now(_: ?*anyopaque, io: Io) journal.JournalError!u64 {
    try io.checkCancel();
    return 42;
}

fn nowSigned(_: ?*anyopaque, _: Io) i64 {
    return 42;
}

fn observe(_: ?*anyopaque, stage: db.WriteObserver.Event, err: db.DatabaseError) void {
    std.log.warn("Chain steering fixture database {t} {t}", .{ stage, err });
}
