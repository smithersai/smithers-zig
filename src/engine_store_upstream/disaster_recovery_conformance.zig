//! Physical restored-owner fencing on isolated databases.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const runs = @import("../run_store_upstream.zig");
const run = @import("../run_store_upstream/model.zig");
const journal = @import("../journal_upstream_store.zig");
const record = @import("../journal.zig");
const migrations = @import("migrations.zig");
const model = @import("disaster_recovery_model.zig");
const restore = @import("disaster_recovery_fence.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const observer: db.WriteObserver = .{ .context = null, .event = event };
const old: runs.OwnerId = .{ .host_id = "before", .pid = 11, .nonce = "old-owner" };
const next: runs.OwnerId = .{ .host_id = "after", .pid = 12, .nonce = "restored-owner" };

pub fn runSqlite(allocator: Allocator, io: Io, path: []const u8) !void {
    var library = try sqlite.Library.open(path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("restore fixture could not close SQLite: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    try verify(&writer);
}

pub fn runPostgres(allocator: Allocator, io: Io, path: []const u8, socket: []const u8, port: u16) !void {
    var library = try postgres.Library.open(path);
    defer library.close();
    var options: postgres.Options = .{ .socket_dir = socket, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA restore_fixture", &.{}, null);
    }
    options.schema = "restore_fixture";
    var connection = try postgres.Connection.open(&library, allocator, io, .system, options);
    defer connection.close();
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    try verify(&writer);
}

fn verify(writer: *db.DurableWriter) !void {
    const allocator = writer.allocator;
    var applied = try migrations.run(allocator, writer, .{});
    defer applied.deinit();
    const store: runs.Store = .{
        .writer = writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    const active_id = "active-before-restore";
    const pending_id = "claim-before-restore";
    const state = "{\"version\":1,\"flowName\":\"RestoreFixture\",\"payload\":null}";
    try testing.expectEqual(.created, try store.apply(active_id, .{ .create = state }));
    try testing.expectEqual(.created, try store.apply(pending_id, .{ .create = state }));
    var active_initial = try store.get(allocator, active_id);
    defer active_initial.deinit();
    var pending_initial = try store.get(allocator, pending_id);
    defer pending_initial.deinit();
    const activated = try store.apply(active_id, .{ .claim_and_own = .{ .claim = .{ .expected = active_initial.row.snapshot, .claimant = old, .now_ms = 900 } } });
    try testing.expectEqual(.activated, activated.claim_and_own);
    const claimed = try store.apply(pending_id, .{ .claim = .{ .expected = pending_initial.row.snapshot, .claimant = old, .now_ms = 900 } });
    try testing.expect(claimed.claim == .claimed);
    _ = try writer.client.execute(allocator, writer.io, "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,meta_json) " ++
        "VALUES('active-before-restore','fixture-step',1,'running',900,'{}')", &.{}, null);

    const first = applied.entries[0];
    const preserved: model.AppliedMigration = .{ .migrationId = @floatFromInt(first.id), .name = first.name };
    const manifest: model.BackupManifest = .{
        .formatVersion = 1,
        .createdAtMs = 123,
        .database = .{ .file = model.database_file_name, .sha256 = &(@as([64]u8, @splat('a'))), .sizeBytes = 1, .migrations = &.{preserved} },
        .artifacts = &.{},
    };
    var incompatible = manifest;
    incompatible.database.migrations = &.{.{ .migrationId = preserved.migrationId, .name = "different" }};
    try testing.expectError(error.SchemaMismatch, restore.fence(allocator, writer, .{ .draw = entropy }, incompatible));
    try testing.expectError(error.Sql, restore.fence(allocator, writer, .{ .draw = noEntropy }, manifest));
    var before = try store.get(allocator, active_id);
    defer before.deinit();
    try testing.expectEqual(.running, before.row.snapshot.status);
    try testing.expect(old.eql(before.row.snapshot.owner.?));

    // Later migrations in the current ledger do not reject a valid older subset.
    const summary = try restore.fence(allocator, writer, .{ .draw = entropy }, manifest);
    try testing.expectEqualDeep(restore.Summary{ .clearedClaims = 1, .suspendedRuns = 1 }, summary);
    var active = try store.get(allocator, active_id);
    defer active.deinit();
    var pending = try store.get(allocator, pending_id);
    defer pending.deinit();
    try testing.expectEqual(.suspended, active.row.snapshot.status);
    try testing.expect(active.row.snapshot.owner == null);
    try testing.expect(pending.row.claim == null);
    try testing.expect(!std.mem.eql(u8, &before.row.position.source, &active.row.position.source));
    try testing.expectEqualStrings("22222222222222222222222222222222", &active.row.position.source);
    try testing.expectEqual(.fence_lost, (try store.apply(active_id, .{ .heartbeat = .{ .owner = old, .now_ms = 901 } })).heartbeat);
    const events: journal.Store = .{ .writer = writer, .consensus = .sql };
    try testing.expectError(error.FenceLost, events.append(allocator, .{
        .run_id = active_id,
        .source_id = "stale",
        .source_seq = 0,
        .event_type = "restore.fixture",
        .payload = .null,
    }, .{ .owned = old }, .{ .clock = .{ .context = null, .now = clock }, .redactor = .structural, .digest = .standard }));
    var counts = [_]i64{ -1, -1, -1 };
    try writer.query("SELECT (SELECT count(*) FROM flows_consensus_leases)," ++
        "(SELECT count(*) FROM flows_attempts WHERE run_id='active-before-restore' AND state='running')," ++
        "(SELECT count(*) FROM flows_runs WHERE run_id='active-before-restore' AND waiting_reason='released')", &.{}, .{ .context = &counts, .row = checkCounts });
    try testing.expectEqual([_]i64{ 0, 1, 1 }, counts);
    const recovered = try store.apply(active_id, .{ .claim_and_own = .{ .claim = .{ .expected = active.row.snapshot, .claimant = next, .now_ms = 901 } } });
    try testing.expectEqual(.activated, recovered.claim_and_own);
}

fn checkCounts(ctx: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const counts: *[3]i64 = @ptrCast(@alignCast(ctx orelse return error.InvalidStatement));
    if (fields.len != counts.len) return error.Schema;
    for (fields, counts) |field, *item| {
        if (field.value != .integer) return error.Schema;
        item.* = field.value.integer;
    }
}

fn clock(_: ?*anyopaque, _: Io) record.JournalError!u64 {
    return 901;
}

fn now(_: ?*anyopaque, _: Io) runs.RunStoreError!i64 {
    return 900;
}

fn entropy(_: ?*anyopaque, _: Io, bytes: []u8) error{EntropyUnavailable}!void {
    @memset(bytes, 0x22);
}

fn noEntropy(_: ?*anyopaque, _: Io, _: []u8) error{EntropyUnavailable}!void {
    return error.EntropyUnavailable;
}

fn ignore(_: ?*anyopaque, _: *db.Transaction, _: []const u8, _: run.Fact, _: runs.OwnerId, _: ?i64) db.DatabaseError!void {}
fn event(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

pub fn runBackup(allocator: Allocator, io: Io, library_path: []const u8) !void {
    const artifacts = @import("../artifacts.zig");
    const host = @import("disaster_recovery_sqlite.zig");
    const bundle = @import("disaster_recovery_bundle.zig");
    const files = @import("disaster_recovery_files.zig");
    const cache = @import("step_cache_fold.zig");
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var connection = try sqlite.Connection.open(&library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("backup fixture could not close SQLite: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    var applied = try migrations.run(allocator, &writer, .{ .additional_sets = &.{cache.migrations} });
    defer applied.deinit();

    const live: runs.Store = .{
        .writer = &writer,
        .clock = .{ .context = null, .now_ms = now },
        .consensus = .sql,
        .transitions = .{ .context = null, .record = ignore },
    };
    const id = "backup-active-fixture";
    try testing.expectEqual(.created, try live.apply(id, .{ .create = "{\"version\":1,\"flowName\":\"BackupFixture\",\"payload\":null}" }));
    var initial = try live.get(allocator, id);
    defer initial.deinit();
    const claim = try live.apply(id, .{ .claim_and_own = .{ .claim = .{ .expected = initial.row.snapshot, .claimant = old, .now_ms = 900 } } });
    try testing.expectEqual(.activated, claim.claim_and_own);
    const runtime = artifacts.runtime(io, .standard);
    var objects = try artifacts.filesystem.FileStore.open(runtime, temporary.dir, "live-objects", .{});
    defer objects.deinit(runtime);
    const contents = "recovery fixture artifact";
    const address = try objects.store().put(runtime, allocator, contents);
    const hash = address.text();
    const checkpoint = try std.fmt.allocPrint(allocator, "{{\"nested\":[\"{s}\"]}}", .{&hash});
    defer allocator.free(checkpoint);
    _ = try writer.client.execute(allocator, io, "INSERT INTO flows_attempts(run_id,step_key_digest,attempt,state,started_at_ms,meta_json,checkpoint_json) " ++
        "VALUES('backup-active-fixture','fixture-step',1,'running',900,'{}',?1)", &.{.{ .text = checkpoint }}, null);

    const backup_dir = try files.makeDirectory(io, temporary.dir, "backup");
    defer backup_dir.close(io);
    const target = try files.makeDirectory(io, temporary.dir, "restored");
    defer target.close(io);
    var exporter: host.Snapshot = .{ .live = &writer, .library = &library };
    var restore_host: host.Restore = .{ .library = &library, .observer = observer, .random = .{ .draw = entropy } };
    var options: bundle.Backup = .{ .target = backup_dir, .host = exporter.service(), .clock = live.clock };
    try testing.expectError(error.SnapshotIncomplete, bundle.backup(allocator, io, options));
    options.artifacts = .{ .store = objects, .runtime = runtime };
    var saved = try bundle.backup(allocator, io, options);
    defer saved.deinit();
    try testing.expectEqualStrings(&hash, saved.value.artifacts[0].digest);
    try testing.expectEqual(applied.entries.len, saved.value.database.migrations.len);
    try testing.expectError(error.NotEmpty, bundle.backup(allocator, io, options));
    try testing.expectError(error.Io, bundle.verify(allocator, io, backup_dir, .{ .max_file_size_bytes = 0 }));
    var verified = try bundle.verify(allocator, io, backup_dir, .{});
    defer verified.deinit();
    try testing.expectEqualDeep(saved.value, verified.value);

    const settings: bundle.Restore = .{ .backup = backup_dir, .target = target, .clock = live.clock };
    var refused = restore_host;
    refused.random = .{ .draw = noEntropy };
    try testing.expectError(error.Sql, bundle.restoreAndFence(allocator, io, settings, refused.service()));
    var restored = try bundle.restoreAndFence(allocator, io, settings, restore_host.service());
    defer restored.deinit();
    try testing.expectEqual(@as(u64, 1), restored.fence.?.suspendedRuns);
    try target.access(io, restored.database_file, .{});
    try target.access(io, model.restored_marker_file_name, .{});
    const recovered_objects = try artifacts.filesystem.FileStore.open(runtime, target, restored.objects_directory, .{});
    defer recovered_objects.deinit(runtime);
    const artifact_read = try recovered_objects.getBounded(runtime, allocator, address, .unlimited);
    defer artifact_read.deinit(allocator);
    try testing.expectEqualStrings(contents, artifact_read.found);

    const fanout = try files.openDirectory(io, backup_dir, model.objects_directory_name);
    defer fanout.close(io);
    const prefix = try files.openDirectory(io, fanout, hash[0..2]);
    defer prefix.close(io);
    try prefix.writeFile(io, .{ .sub_path = &hash, .data = "corrupted backup" });
    try testing.expectError(error.DigestMismatch, bundle.verify(allocator, io, backup_dir, .{}));
    const retry = try files.makeDirectory(io, temporary.dir, "retry");
    defer retry.close(io);
    var retry_options = settings;
    retry_options.target = retry;
    try testing.expectError(error.DigestMismatch, bundle.restore(allocator, io, retry_options));
    const scan = try files.openDirectory(io, retry, ".");
    defer scan.close(io);
    var children = scan.iterate();
    try testing.expect((try children.next(io)) == null);
}
