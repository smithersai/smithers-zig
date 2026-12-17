//! Two-phase ownership, clocks and revision scopes on actual migrated databases.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const migrations = @import("../migrations.zig");
const run_sql = @import("../run_store_upstream_sql.zig");
const journal_sql = @import("../journal_upstream_sql.zig");
const journal = @import("../journal.zig");
const live_journal = @import("../journal_upstream_store.zig");
const native = @import("../run_store_upstream.zig");
const maintenance = @import("maintenance_conformance.zig");
const lineage = @import("lineage_conformance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = db.DatabaseError;
const Tx = db.Transaction;
const testing = std.testing;
const owner: native.OwnerId = .{ .host_id = "host-A", .pid = 11, .nonce = "original" };
const remote: native.OwnerId = .{ .host_id = "host-B", .pid = 22, .nonce = "remote" };
const local: native.OwnerId = .{ .host_id = "host-A", .pid = 31, .nonce = "local-replacement" };
const initial: native.Snapshot = .{};
const execution = "fixture-🧪";
const payload = "{ \"z\": [1, true], \"a\": \"opaque fixture state\" }";
const deferred = run_sql.set.migrations[0..5].* ++ [_]migrations.Migration{run_sql.deferred_revisions};

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    try runSqlite(allocator, io, sqlite_path);
    try runPostgres(allocator, io, postgres_path, socket_dir, port);
}

pub fn runSqlite(allocator: Allocator, io: Io, library: []const u8) !void {
    var sqlite_library = try sqlite.Library.open(library);
    defer sqlite_library.close();
    var memory = try sqlite.Connection.open(&sqlite_library, io, ":memory:", .{});
    defer memory.close() catch |err| std.log.err("fixture SQLite close failed: {s}", .{@errorName(err)});
    try contract(allocator, io, memory.service());
}

pub fn runPostgres(allocator: Allocator, io: Io, library: []const u8, socket_dir: []const u8, port: u16) !void {
    var pg_library = try postgres.Library.open(library);
    defer pg_library.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA run_store_live_fixture", &.{}, null);
    }
    options.schema = "run_store_live_fixture";
    var connection = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer connection.close();
    try contract(allocator, io, connection.service());
    options.writer_lock_timeout_ms = 100;
    {
        var peer = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
        defer peer.close();
        try partitionTransactions(allocator, io, connection.service(), peer.service());
    }
    options.writer_lock_timeout_ms = 10_000;
    var peer = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer peer.close();
    options.read_only = true;
    var inspector = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer inspector.close();
    try lineage.competing(allocator, io, connection.service(), peer.service(), inspector.service());
}

fn partitionTransactions(allocator: Allocator, io: Io, client: db.SqlClient, peer: db.SqlClient) !void {
    const observer: db.WriteObserver = .{ .context = null, .event = observe };
    var primary: db.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = observer };
    var secondary: db.DurableWriter = .{ .client = peer, .io = io, .allocator = allocator, .observer = observer, .retry = .{ .max_attempts = 1 } };
    var clock: i64 = 100;
    const store: native.Store = .{ .writer = &secondary, .clock = .{ .context = &clock, .now_ms = now }, .consensus = .sql, .transitions = .none };
    var fixture: Partition = .{
        .peer = store,
        .log = .{ .writer = &primary, .consensus = .sql },
        .services = .{ .clock = .{ .context = &clock, .now = journalTime }, .redactor = .structural, .digest = .standard },
    };
    try expect(&store, Partition.run_id, .{ .create = "{}" }, .created);
    try expect(&store, Partition.other, .{ .create = "{}" }, .created);
    try expect(&store, Partition.run_id, .{ .claim_and_own = .{ .claim = .{ .expected = initial, .claimant = owner, .now_ms = clock } } }, .{ .claim_and_own = .activated });
    try primary.writeWithOptions(.{ .context = &fixture, .run = Partition.check }, .{ .partition = Partition.run_id });
    try expect(&store, Partition.run_id, .{ .release = .{ .owner = owner, .to = .completed } }, .{ .release = .transitioned });
    try testing.expectError(error.FenceLost, fixture.log.append(allocator, Partition.event, .{ .owned = owner }, fixture.services));
}

const Partition = struct {
    peer: native.Store,
    log: live_journal.Store,
    services: live_journal.AppendServices,

    const run_id = "partition-fenced-run";
    const other = "partition-independent-run";
    const event: journal.Input = .{ .run_id = run_id, .source_id = "fixture", .event_type = "partition_event", .payload = .null };

    fn check(context: ?*anyopaque, tx: *Tx) Error!void {
        const fixture: *const Partition = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const outcome = fixture.peer.apply(other, .{ .request_cancel = 100 }) catch return error.InvalidTransaction;
        if (outcome != .request_cancel or outcome.request_cancel != .requested) return error.InvalidTransaction;
        try blocked(fixture.peer.apply(other, .{ .request_cancel_lineage = 100 }));
        try blocked(fixture.peer.apply(run_id, .{ .release = .{ .owner = owner, .to = .completed } }));
        const receipt = fixture.log.appendInTransaction(tx, tx.writer.allocator, event, .{ .owned = owner }, fixture.services) catch return error.InvalidTransaction;
        if (receipt != .accepted) return error.InvalidTransaction;
    }

    fn blocked(outcome: native.RunStoreError!native.Outcome) Error!void {
        if (outcome) |_| return error.InvalidTransaction else |err| if (err != error.PersistenceFailed) return error.InvalidTransaction;
    }
};

fn contract(allocator: Allocator, io: Io, client: db.SqlClient) !void {
    var writer: db.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var first = try run_sql.run(allocator, &writer, journal_sql.set);
    defer first.deinit();
    try testing.expectEqual(@as(usize, 11), first.entries.len);
    var clock: i64 = 100;
    const clock_port: native.Clock = .{ .context = &clock, .now_ms = now };
    const companion: native.Companion = .{
        .store = .{ .writer = &writer, .consensus = .sql },
        .services = .{ .clock = .{ .context = &clock, .now = journalTime }, .redactor = .structural, .digest = .standard },
    };
    const store: native.Store = .{ .writer = &writer, .clock = clock_port, .consensus = .sql, .transitions = companion.service() };
    try testing.expectError(error.InvalidRun, store.apply("partial", .{ .create = "{invalid" }));
    try testing.expectError(error.InvalidRun, store.apply("flows.companion/run-store/reserved", .{ .create = "{}" }));
    try testing.expectError(error.InvalidRun, store.get(allocator, "broken\x00id"));
    try testing.expectError(error.NotFoundRow, store.get(allocator, "missing"));
    try expect(&store, execution, .{ .create = payload }, .created);
    try testing.expectError(error.Constraint, store.apply(execution, .{ .create = "{}" }));
    var pending = try store.get(allocator, execution);
    defer pending.deinit();
    try testing.expectEqualStrings(payload, pending.row.state_json);
    try testing.expectEqual(@as(i64, 100), pending.row.created_at_ms);
    try testing.expectEqual(@as(i64, 1), pending.row.position.revision);
    try testing.expectEqualDeep(initial, pending.row.snapshot);
    var smaller = store;
    smaller.max_state_bytes = 2;
    try testing.expectError(error.DecodeFailed, smaller.get(allocator, execution));

    try expect(&store, "missing", .{ .claim = .{ .expected = initial, .claimant = owner, .now_ms = 101 } }, .{ .claim = .not_found });
    try expect(&store, execution, .{ .claim = .{ .expected = initial, .claimant = owner, .now_ms = 101 } }, .{ .claim = .{ .claimed = 101 } });
    try expect(&store, execution, .{ .claim = .{ .expected = initial, .claimant = remote, .now_ms = 101 } }, .{ .claim = .already_claimed });
    try expect(&store, execution, .{ .heartbeat = .{ .owner = owner, .now_ms = 101 } }, .{ .heartbeat = .fence_lost });
    var claimed = try store.get(allocator, execution);
    defer claimed.deinit();
    try testing.expect(claimed.row.claim.?.owner.eql(owner));
    try testing.expectEqual(@as(i64, 101), claimed.row.claim.?.granted_at_ms);
    try testing.expectEqual(@as(i64, 2), claimed.row.position.revision);
    try expect(&store, execution, .{ .activate = .{ .claim = .{ .claimant = owner, .claimed_at_ms = 100 }, .expected = initial } }, .{ .activate = .claim_lost });
    clock = 110;
    try expect(&store, execution, .{ .activate = .{ .claim = .{ .claimant = owner, .claimed_at_ms = 101 }, .expected = initial } }, .{ .activate = .activated });
    clock = 120;
    try testing.expectError(error.InvalidRun, store.apply(execution, .{ .heartbeat = .{ .owner = owner, .now_ms = 10_121 } }));
    try expect(&store, execution, .{ .heartbeat = .{ .owner = owner, .now_ms = 130 } }, .{ .heartbeat = .updated });
    try expect(&store, execution, .{ .heartbeat = .{ .owner = owner, .now_ms = 90 } }, .{ .heartbeat = .updated });
    var running = try store.get(allocator, execution);
    defer running.deinit();
    try testing.expectEqual(@as(?i64, 130), running.row.snapshot.heartbeatAtMs);
    try testing.expectEqual(@as(?i64, 110), running.row.started_at_ms);
    try testing.expectEqual(@as(i64, 5), running.row.position.revision);

    clock = 30_130;
    var take: native.StealRequest = .{ .claim = .{ .expected = running.row.snapshot, .claimant = remote, .now_ms = clock }, .evidence = .{
        .expected_owner = owner,
        .checked_at_ms = clock,
        .kind = .@"lease-expired",
    } };
    try expect(&store, execution, .{ .steal = take }, .{ .steal = .heartbeat_fresh });
    take.claim.now_ms += 1;
    try expect(&store, execution, .{ .steal = take }, .{ .steal = .liveness_unconfirmed });
    try expect(&store, execution, .{ .claim_and_own = .{ .claim = take.claim } }, .{ .claim_and_own = .evidence_required });
    take.evidence.checked_at_ms = take.claim.now_ms;
    try expect(&store, execution, .{ .steal = take }, .{ .steal = .{ .claimed = 30_131 } });
    try expect(&store, execution, .{ .reconfirm = .{ .owner = owner, .now_ms = clock } }, .{ .reconfirm = .fence_lost });
    try expect(&store, execution, .{ .heartbeat = .{ .owner = owner, .now_ms = clock } }, .{ .heartbeat = .updated });
    try expect(&store, execution, .{ .activate = .{ .claim = .{ .claimant = remote, .claimed_at_ms = 30_131 }, .expected = running.row.snapshot } }, .{ .activate = .snapshot_changed });
    try expect(&store, execution, .{ .reconfirm = .{ .owner = owner, .now_ms = clock } }, .{ .reconfirm = .updated });
    var fresh = try store.get(allocator, execution);
    defer fresh.deinit();
    try testing.expectEqual(@as(?i64, 30_130), fresh.row.snapshot.heartbeatAtMs);
    try testing.expectEqual(@as(?native.OwnerId, null), if (fresh.row.claim) |claim| claim.owner else null);
    const proof: native.Evidence = .{ .expected_owner = owner, .checked_at_ms = clock, .kind = .@"same-host-pid-dead" };
    try expect(&store, execution, .{ .steal = .{ .claim = .{ .expected = fresh.row.snapshot, .claimant = remote, .now_ms = clock }, .evidence = proof } }, .{ .steal = .liveness_unconfirmed });
    try expect(&store, execution, .{ .claim_and_own = .{ .claim = .{ .expected = fresh.row.snapshot, .claimant = local, .now_ms = clock }, .evidence = proof } }, .{ .claim_and_own = .activated });
    try expect(&store, execution, .{ .heartbeat = .{ .owner = owner, .now_ms = clock } }, .{ .heartbeat = .fence_lost });
    try expect(&store, execution, .{ .release = .{ .owner = owner, .to = .completed } }, .{ .release = .fence_lost });
    try expect(&store, execution, .{ .release = .{ .owner = local, .to = .completed } }, .{ .release = .transitioned });
    var terminal = try store.get(allocator, execution);
    defer terminal.deinit();
    try testing.expectEqualDeep(native.Snapshot{ .status = .completed }, terminal.row.snapshot);
    try testing.expectEqual(@as(?i64, 30_130), terminal.row.finished_at_ms);
    try testing.expectEqualStrings(payload, terminal.row.state_json);
    try testing.expectEqualSlices(u8, &pending.row.position.source, &terminal.row.position.source);
    try expectFacts(allocator, companion.store, execution, &.{ "claimed", "activated", "stolen", "released", "stolen", "activated", "released" });
    var untouched = try companion.store.entries(allocator, .{ .run_id = execution, .limit = 16 }, null);
    defer untouched.deinit();
    try testing.expectEqual(@as(usize, 0), untouched.entries.len);

    try expect(&store, "another", .{ .create = "{}" }, .created);
    var failing = store;
    failing.transitions = .{ .context = null, .record = unavailable };
    try testing.expectError(error.PersistenceFailed, failing.apply("another", .{ .claim = .{ .expected = initial, .claimant = remote, .now_ms = clock } }));
    try expect(&store, "another", .{ .claim = .{ .expected = initial, .claimant = remote, .now_ms = clock } }, .{ .claim = .{ .claimed = clock } });
    try expect(&store, "another", .{ .abandon = .{ .claimant = remote, .claimed_at_ms = clock + 1 } }, .{ .abandon = .claim_lost });
    try expect(&store, "another", .{ .abandon = .{ .claimant = remote, .claimed_at_ms = clock } }, .{ .abandon = .abandoned });
    try expectFacts(allocator, companion.store, "another", &.{ "claimed", "released" });

    var opted = run_sql.set;
    opted.migrations = &deferred;
    var upgraded = try migrations.run(allocator, &writer, &.{opted});
    defer upgraded.deinit();
    try testing.expectEqual(@as(i32, 1006), upgraded.entries[0].id);
    var scope: Scope = .{ .store = store, .allocator = allocator };
    try testing.expectError(error.Canceled, writer.write(.{ .context = &scope, .run = Scope.rollback }));
    try testing.expect(scope.observed);
    try testing.expectError(error.NotFoundRow, store.get(allocator, "scoped"));
    try expectFacts(allocator, companion.store, "scoped", &.{});
    try maintenance.run(allocator, store, companion.store, &clock);
    try lineage.run(allocator, store);
}

const Scope = struct {
    store: native.Store,
    allocator: Allocator,
    observed: bool = false,

    fn rollback(context: ?*anyopaque, tx: *Tx) Error!void {
        const scope: *Scope = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const first = scope.store.applyInTransaction(tx, "scoped", .{ .create = "{}" }) catch return error.InvalidTransaction;
        if (first != .created) return error.Schema;
        var before = scope.store.getInTransaction(tx, scope.allocator, "scoped") catch return error.Schema;
        defer before.deinit();
        const second = scope.store.applyInTransaction(tx, "scoped", .{ .claim_and_own = .{ .claim = .{ .expected = initial, .claimant = owner, .now_ms = 10 } } }) catch return error.InvalidTransaction;
        if (second != .claim_and_own or second.claim_and_own != .activated) return error.Schema;
        var after = scope.store.getInTransaction(tx, scope.allocator, "scoped") catch return error.Schema;
        defer after.deinit();
        if (after.row.position.revision != before.row.position.revision + 1 or after.row.snapshot.heartbeatAtMs != 10) return error.Schema;
        scope.observed = true;
        return error.Canceled;
    }
};

fn expect(store: *const native.Store, run_id: []const u8, action: native.Command, outcome: native.Outcome) !void {
    try testing.expectEqualDeep(outcome, try store.apply(run_id, action));
}

fn expectFacts(allocator: Allocator, store: live_journal.Store, run_id: []const u8, events: []const []const u8) !void {
    const id = try journal.companionRunId(allocator, .standard, "run-store", run_id);
    defer allocator.free(id);
    var window = try store.entries(allocator, .{ .run_id = id, .limit = 20 }, null);
    defer window.deinit();
    try testing.expectEqual(events.len, window.entries.len);
    for (events, window.entries) |fact, entry| {
        try testing.expectEqualStrings("flows.run-store", entry.source_id);
        try testing.expect(std.mem.startsWith(u8, entry.event_type, "flows.consensus."));
        try testing.expectEqualStrings(fact, entry.event_type["flows.consensus.".len..]);
    }
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: Error) void {}

fn unavailable(_: ?*anyopaque, _: *Tx, _: []const u8, _: @import("model.zig").Fact, _: native.OwnerId, _: ?i64) Error!void {
    return error.UnknownDatabaseFailure;
}

fn now(context: ?*anyopaque, io: Io) native.RunStoreError!i64 {
    try io.checkCancel();
    const time: *const i64 = @ptrCast(@alignCast(context orelse return error.InvalidRun));
    return time.*;
}

fn journalTime(context: ?*anyopaque, io: Io) journal.JournalError!u64 {
    try io.checkCancel();
    const time: *const i64 = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
    return std.math.cast(u64, time.*) orelse error.InvalidEvent;
}
