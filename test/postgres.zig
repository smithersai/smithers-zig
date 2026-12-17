const std = @import("std");
const smithers = @import("smithers");
const options = @import("postgres_options");

test "Score observations migrate and commit idempotent claims on PostgreSQL" {
    try smithers.scorers.ScoreStore.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "Effect SQL queue fences claims and preserves retry and delayed delivery on PostgreSQL" {
    try smithers.effect_queue.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "local PostgreSQL driver scopes connections and fences uncertain commits" {
    try smithers.postgres.testing.run(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "PostgreSQL pool reuses exclusive leases and discards unfinished transactions" {
    try smithers.postgres.testing.runPool(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "PostgreSQL pool warns, cancels and joins blocked acquisitions" {
    try smithers.postgres.testing.runPoolWaiting(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "PostgreSQL durable writer returns pooled sessions before retry and publication" {
    try smithers.postgres.testing.runPooledWriter(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "PostgreSQL pool retires idle sessions without interrupting a lease" {
    try smithers.postgres.testing.runPoolRetirement(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "PostgreSQL pool replaces an idle session after the server closes it" {
    try smithers.postgres.testing.runPoolIdleFailure(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "PostgreSQL checkout deadline covers connecting and waiting for a lease" {
    try smithers.postgres.testing.runPoolAcquisitionDeadline(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "PostgreSQL TCP requires the configured TLS authority and SCRAM credentials" {
    const directory = options.cert_directory orelse return error.SkipZigTest;
    try smithers.postgres.testing.runTcp(std.testing.allocator, std.testing.io, options.library, directory, options.port);
}

test "native Chain journal publication confirms immutable scoped evidence on PostgreSQL" {
    try smithers.chain.journal_projection.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "native Chain outbox verifies the published prefix before reclaiming on PostgreSQL" {
    try smithers.chain.outbox.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "native Chain steering recovers exact authorized queue promotions on PostgreSQL" {
    try smithers.chain.steering.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "native Harness compaction replays authorized summaries and settlement on PostgreSQL" {
    try smithers.harness.compaction_driver.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "native PostgreSQL notification queue serializes capacity and reopens committed decisions" {
    try smithers.notifications.postgres_testing.verify(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
    try smithers.notifications.postgres_testing.verifyReopened(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "Control migrations share the PostgreSQL ledger and preserve the old launch index" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const Fixture = struct {
        fn seed(_: ?*anyopaque, tx: *smithers.database.Transaction) smithers.database.DatabaseError!void {
            _ = try tx.execute("INSERT INTO control_runs(run_id, created_seq) VALUES('legacy-fixture',1)", &.{}, null);
        }

        fn event(_: ?*anyopaque, _: smithers.database.WriteObserver.Event, _: smithers.database.DatabaseError) void {}
    };

    var library = try smithers.postgres.Library.open(options.library);
    defer library.close();
    var config: smithers.postgres.Options = .{
        .socket_dir = options.directory,
        .port = options.port,
        .database_name = "postgres",
        .user = "fixture_admin",
        .schema = "public",
    };
    var setup = try smithers.postgres.Connection.open(&library, allocator, io, .system, config);
    defer setup.close();
    _ = try setup.service().execute(allocator, io, "CREATE SCHEMA control_fixture", &.{}, null);
    config.schema = "control_fixture";
    var runner = try smithers.postgres.Connection.open(&library, allocator, io, .system, config);
    defer runner.close();
    var writer: smithers.database.DurableWriter = .{
        .allocator = allocator,
        .io = io,
        .client = runner.service(),
        .observer = .{ .context = null, .event = Fixture.event },
    };
    var first = smithers.control.migration_set;
    first.migrations = first.migrations[0..3];
    var installed = try smithers.migrations.run(allocator, &writer, &.{first});
    defer installed.deinit();
    try std.testing.expectEqual(@as(usize, 3), installed.entries.len);
    try writer.write(.{ .context = null, .run = Fixture.seed });
    var upgraded = try smithers.migrations.run(allocator, &writer, &.{smithers.control.migration_set});
    defer upgraded.deinit();
    try std.testing.expectEqual(@as(usize, 8), upgraded.entries.len);
    try std.testing.expectEqualStrings("control_launch_fence", upgraded.entries[7].name);

    const Observation = struct {
        found: bool = false,
        fn read(context: ?*anyopaque, fields: []const smithers.database.Field) smithers.database.DatabaseError!void {
            const value: *@This() = @ptrCast(@alignCast(context orelse return error.Schema));
            if (value.found or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
            value.found = true;
        }
    };
    var check: Observation = .{};
    try writer.query(
        "SELECT 1 FROM control_runs WHERE run_id='legacy-fixture' AND launch_pending=0 " ++
            "AND principal_id IS NULL AND principal_kind IS NULL AND handing_nonce IS NULL",
        &.{},
        .{ .context = &check, .row = Observation.read },
    );
    try std.testing.expect(check.found);
    try smithers.control.credential_store.testing.verify(allocator, io, &writer);
}

test "trigger dialect preserves revision order and scopes deferred constraints" {
    const sqlite = options.sqlite_library orelse return error.SkipZigTest;
    try smithers.database_dialect.testing.run(std.testing.allocator, std.testing.io, sqlite, options.library, options.directory, options.port);
}

test "run-store migrations upgrade legacy revisions on both databases" {
    const sqlite = options.sqlite_library orelse return error.SkipZigTest;
    try smithers.run_store_upstream_sql.testing.run(std.testing.allocator, std.testing.io, sqlite, options.library, options.directory, options.port);
}

test "pinned journal migrations preserve receipts, checkpoints and owner fences on both databases" {
    const sqlite = options.sqlite_library orelse return error.SkipZigTest;
    try smithers.journal_upstream_sql.testing.run(std.testing.allocator, std.testing.io, sqlite, options.library, options.directory, options.port);
}

test "upstream journal validates fenced appends and checkpoint-aware cursor pages on both databases" {
    const sqlite = options.sqlite_library orelse return error.SkipZigTest;
    try smithers.journal_upstream_store.testing.run(std.testing.allocator, std.testing.io, sqlite, options.library, options.directory, options.port);
}

test "upstream journal follower observes peer commits and handles durable cursor gaps" {
    const sqlite = options.sqlite_library orelse return error.SkipZigTest;
    try smithers.journal_upstream_store.follower_testing.run(std.testing.allocator, std.testing.io, sqlite, options.library, options.directory, options.port);
}

test "upstream deferred and lossy writes preserve commit boundaries on both databases" {
    const sqlite = options.sqlite_library orelse return error.SkipZigTest;
    try smithers.journal_upstream_store.deferred_testing.run(std.testing.allocator, std.testing.io, sqlite, options.library, options.directory, options.port);
}

test "upstream run-store ownership and journal transitions share PostgreSQL transactions" {
    try smithers.run_store_upstream.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "upstream engine links and journals children under competing PostgreSQL writers" {
    try smithers.engine_store_upstream.testing.runPostgres(std.testing.allocator, std.testing.io, options.library, options.directory, options.port);
}

test "disaster recovery fences every pre-backup PostgreSQL owner without deleting attempts" {
    try smithers.engine_store_upstream.disaster_recovery.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "native parked wake delivery uses committed PostgreSQL state" {
    try smithers.engine_store_upstream.wake_parked.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "terminal children repair parked parent wakes from committed PostgreSQL evidence" {
    try smithers.engine_store_upstream.wake_parent_delivery.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "native retention previews and deletes terminal PostgreSQL histories child first" {
    try smithers.engine_store_upstream.retention.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "PostgreSQL notes share the namespace contract and reject concurrent supersession cycles" {
    try smithers.memory.testing.postgresConformance(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "PostgreSQL memory migrations preserve scoped history and rebuild diacritic-aware FTS" {
    try smithers.memory.migrations.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "cross-store PostgreSQL execution roots preserve live ancestors and validate their identities" {
    try smithers.engine_store_upstream.execution_snapshot_roots.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "native artifact collection preserves marked PostgreSQL roots and the backup lease" {
    try smithers.engine_store_upstream.artifact_gc.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "native PostgreSQL execution facts and lineage cancellation share the durable journal transaction" {
    try smithers.engine_store_upstream.execution_facts.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}

test "annotated PostgreSQL steps and cache hits persist invocation and settlement facts" {
    try smithers.engine_store_upstream.action_facts.testing.runPostgres(
        std.testing.allocator,
        std.testing.io,
        options.library,
        options.directory,
        options.port,
    );
}
