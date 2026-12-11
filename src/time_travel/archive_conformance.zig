const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const travel = @import("../time_travel.zig");
const archive = @import("archive_store.zig");
const rewind = @import("rewind_store.zig");
const runs = @import("../run_store.zig");

const Support = struct {
    fn clock(_: ?*anyopaque, _: std.Io) i64 {
        return 100;
    }

    fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
};

const position: travel.Position = .{ .run_id = "run", .frame = .{ .lineage_id = "root", .seq = 1 } };
const owner: runs.OwnerId = .{ .host_id = "host", .nonce = "lease", .pid = 7 };
const observer: db.WriteObserver = .{ .context = null, .event = Support.observe };

/// Runs the archive and its recovery reads against independent SQLite connections.
pub fn sqliteArchiveConformance(allocator: std.mem.Allocator, io: std.Io, lib_path: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/archive.sqlite", .{path[0..len]}, 0);
    defer allocator.free(filename);
    var library = try sqlite.Library.open(lib_path);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, filename, .{});
    defer first.close() catch |err| std.log.err("closing first archive test SQLite connection: {t}", .{err});
    var second = try sqlite.Connection.open(&library, io, filename, .{});
    defer second.close() catch |err| std.log.err("closing second archive test SQLite connection: {t}", .{err});
    var writer_a: db.DurableWriter = .{ .client = first.service(), .io = io, .allocator = allocator, .observer = observer };
    var writer_b: db.DurableWriter = .{ .client = second.service(), .io = io, .allocator = allocator, .observer = observer };
    const a: archive.SqlJournalArchive = .{ .writer = &writer_a, .clock = .{ .context = null, .now_ms = Support.clock }, .fence = archive.sql_run_fence };
    const b: archive.SqlJournalArchive = .{ .writer = &writer_b, .clock = a.clock, .fence = archive.sql_run_fence };
    const audits: rewind.SqlRewindStore = .{ .writer = &writer_a, .quarantine = travel.sql_run_quarantine };
    try seed(&writer_a);
    try a.initialize();
    try b.initialize();
    try audits.initialize();
    try exerciseRefusals(a, b, allocator);
    try exerciseAtomicTruncation(a, b, audits, allocator);
    try exerciseLegacyArchive(allocator, io, &library);
}

fn seed(writer: *db.DurableWriter) !void {
    const ddl = [_][]const u8{
        "CREATE TABLE flows_runs (run_id TEXT PRIMARY KEY, owner_host_id TEXT, owner_pid INTEGER, owner_nonce TEXT, " ++
            "waiting_reason TEXT, waiting_wake_at_ms INTEGER, waiting_token TEXT, waiting_request TEXT)",
        "INSERT INTO flows_runs (run_id, owner_host_id, owner_pid, owner_nonce) VALUES ('run', 'host', 7, 'lease'), ('empty', 'host', 7, 'lease')",
        "CREATE TABLE flows_journal_events (run_id TEXT, seq INTEGER, event_id TEXT, source_id TEXT, source_seq INTEGER, " ++
            "emitted_at_ms INTEGER, event_type TEXT, payload_json TEXT, meta_json TEXT, PRIMARY KEY (run_id, seq))",
        "CREATE TABLE flows_journal_checkpoints (run_id TEXT, seq INTEGER, compacted_at_ms INTEGER)",
        "INSERT INTO flows_journal_checkpoints VALUES ('run', 1, NULL), ('run', 2, NULL)",
        "CREATE TABLE flows_time_travel_snapshots (run_id TEXT, seq INTEGER)",
        "INSERT INTO flows_time_travel_snapshots VALUES ('run', 1), ('run', 2)",
        "INSERT INTO flows_journal_events VALUES " ++
            "('run', 0, 'zero', 'source', 0, 1, 'event', 'null', '{}'), " ++
            "('run', 1, 'one', 'source', 1, 2, 'event', '10', '{\"lineageId\":\"root\"}'), " ++
            "('run', 2, 'old-two', 'source', 2, 3, 'event', '{ \"receipt\": 32 }', '{ \"lineageId\": \"root\" }')",
    };
    for (ddl) |statement| _ = try writer.client.execute(writer.allocator, writer.io, statement, &.{}, null);
}

const Commit = struct {
    archive_store: archive.SqlJournalArchive,
    request: archive.ArchiveRequest,
    audits: ?rewind.SqlRewindStore = null,
    rollback: bool = false,
    handle_refusal: bool = false,
    result: ?archive.ArchiveSuffix = null,
    refusal: ?travel.TimeTravelError = null,
    detail: travel.ErrorDetail = .{},

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const commit: *Commit = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        commit.result = null;
        commit.refusal = null;
        commit.result = commit.archive_store.archiveSuffixIn(tx, commit.request, &commit.detail) catch |err| {
            commit.refusal = err;
            if (commit.handle_refusal) return;
            return error.InvalidStatement;
        };
        if (commit.audits) |audits| {
            audits.recordReceiptIn(tx, .{
                .id = "receipt",
                .audit_id = "rewind",
                .effect_id = "effect",
                .receipt = .{ .integer = 42 },
            }) catch return error.InvalidStatement;
            audits.updateAuditIn(tx, "rewind", .{ .detail = .{ .string = "archive_committed" } }) catch return error.InvalidStatement;
        }
        if (commit.rollback) return error.Constraint;
    }

    fn write(commit: *Commit) db.DatabaseError!void {
        return commit.archive_store.writer.write(.{ .context = commit, .run = execute });
    }
};

fn exerciseRefusals(a: archive.SqlJournalArchive, b: archive.SqlJournalArchive, allocator: std.mem.Allocator) !void {
    var image = try a.observe(allocator, "run");
    defer image.deinit();
    var commit: Commit = .{ .archive_store = b, .request = .{ .position = position, .observed = image.value, .owner = owner } };
    commit.request.owner.nonce = "superseded";
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.FenceLost, commit.refusal.?);

    commit.request.owner = owner;
    commit.request.position.frame.lineage_id = "sibling";
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.NotFound, commit.refusal.?);
    commit.request.position.frame.lineage_id = position.frame.lineage_id;

    commit.request.position.frame.seq = 0;
    commit.request.max_history_entries = 1;
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.LimitExceeded, commit.refusal.?);
    commit.request.position.frame.seq = position.frame.seq;

    _ = try a.writer.client.execute(allocator, a.writer.io, "UPDATE flows_journal_events SET event_id = 'replaced' WHERE run_id = 'run' AND seq = 2", &.{}, null);
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.Busy, commit.refusal.?);
    _ = try a.writer.client.execute(allocator, a.writer.io, "UPDATE flows_journal_events SET event_id = 'old-two' WHERE run_id = 'run' AND seq = 2", &.{}, null);

    _ = try a.writer.client.execute(allocator, a.writer.io, "UPDATE flows_journal_checkpoints SET compacted_at_ms = 4 WHERE run_id = 'run' AND seq = 1", &.{}, null);
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.NotFound, commit.refusal.?);
    try std.testing.expectEqual(@as(?u64, 1), commit.detail.checkpoint_seq);
    try std.testing.expect(!try a.archivedAt("run", 2, null));
    _ = try a.writer.client.execute(allocator, a.writer.io, "UPDATE flows_journal_checkpoints SET compacted_at_ms = NULL WHERE run_id = 'run' AND seq = 1", &.{}, null);

    _ = try a.writer.client.execute(allocator, a.writer.io, "UPDATE flows_journal_events SET payload_json = 'unparseable' WHERE run_id = 'run' AND seq = 2", &.{}, null);
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.Unknown, commit.refusal.?);
    try std.testing.expect(!try a.archivedAt("run", 2, null));
    _ = try a.writer.client.execute(allocator, a.writer.io, "UPDATE flows_journal_events SET payload_json = '{ \"receipt\": 32 }' WHERE run_id = 'run' AND seq = 2", &.{}, null);
}

fn exerciseAtomicTruncation(a: archive.SqlJournalArchive, b: archive.SqlJournalArchive, audits: rewind.SqlRewindStore, allocator: std.mem.Allocator) !void {
    var image = try b.observe(allocator, "run");
    defer image.deinit();
    try audits.writeAudit(.{ .id = "rewind", .run_id = "run", .frame = position.frame, .status = .in_progress, .detail = .{ .string = "compensated" } });
    var commit: Commit = .{
        .archive_store = a,
        .request = .{ .position = position, .observed = image.value, .owner = owner },
        .audits = audits,
        .rollback = true,
    };
    try std.testing.expectError(error.Constraint, commit.write());
    try std.testing.expectEqual(@as(u64, 1), commit.result.?.archived);
    try std.testing.expect(!try b.archivedAt("run", 2, 0));
    var open = try audits.pendingAudits(allocator);
    defer open.deinit();
    try std.testing.expectEqualStrings("compensated", open.items[0].detail.?.string);
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_journal_checkpoints WHERE run_id = 'run'", 2);
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_time_travel_snapshots WHERE run_id = 'run'", 2);

    commit.rollback = false;
    commit.handle_refusal = true;
    _ = try b.writer.client.execute(allocator, b.writer.io, "CREATE TRIGGER archive_failure BEFORE DELETE ON flows_journal_events BEGIN SELECT RAISE(ABORT, 'test rollback'); END", &.{}, null);
    try commit.write();
    try std.testing.expectEqual(error.Unknown, commit.refusal.?);
    try std.testing.expect(!try b.archivedAt("run", 2, 0));
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_journal_generations WHERE run_id = 'run'", 0);
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_journal_checkpoints WHERE run_id = 'run'", 2);
    _ = try b.writer.client.execute(allocator, b.writer.io, "DROP TRIGGER archive_failure", &.{}, null);

    commit.handle_refusal = false;
    try commit.write();
    try std.testing.expectEqual(archive.ArchiveSuffix{ .archived = 1, .previous_generation = 0, .generation = 1 }, commit.result.?);
    try std.testing.expect(try b.archivedAt("run", 2, 0));
    try std.testing.expect(!try b.archivedAt("run", 2, 1));
    try std.testing.expect(!try b.archivedAt("other", 2, null));
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_journal_checkpoints WHERE run_id = 'run'", 1);
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_time_travel_snapshots WHERE run_id = 'run'", 1);
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_time_travel_receipts WHERE audit_id = 'rewind'", 1);
    try expectCount(b.writer, "SELECT COUNT(*) FROM flows_time_travel_archive WHERE " ++
        "generation = 0 AND event_id = 'old-two' AND payload_json = '{ \"receipt\": 32 }' AND archived_at_ms = 100", 1);
    var after = try audits.pendingAudits(allocator);
    defer after.deinit();
    try std.testing.expectEqualStrings("archive_committed", after.items[0].detail.?.string);

    var truncated = try b.observe(allocator, "run");
    defer truncated.deinit();
    try std.testing.expectEqual(@as(u64, 1), truncated.value.generation);
    try std.testing.expectEqual(@as(?i64, 1), truncated.value.after_seq);
    try std.testing.expectEqual(@as(u64, 1), truncated.value.tail.?.seq);
    _ = try b.writer.client.execute(allocator, b.writer.io, "INSERT INTO flows_journal_events VALUES ('run', 2, 'new-two', 'source', 2, 50, 'event', '33', '{}')", &.{}, null);
    try std.testing.expect(try a.archivedAt("run", 2, 0));
    try std.testing.expect(!try a.archivedAt("run", 2, 1));
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.Busy, commit.refusal.?);
    var regrown = try b.observe(allocator, "run");
    defer regrown.deinit();
    commit = .{ .archive_store = a, .request = .{ .position = position, .observed = regrown.value, .owner = owner } };
    commit.request.observed.generation = 0;
    commit.request.observed.after_seq = null;
    try std.testing.expectError(error.InvalidStatement, commit.write());
    try std.testing.expectEqual(error.Busy, commit.refusal.?);
    commit.request.observed = regrown.value;
    try commit.write();
    try std.testing.expect(try b.archivedAt("run", 2, 0));
    try std.testing.expect(try b.archivedAt("run", 2, 1));
    try std.testing.expect(!try b.archivedAt("run", 2, 2));

    var empty = try b.observe(allocator, "empty");
    defer empty.deinit();
    commit = .{ .archive_store = a, .request = .{
        .position = .{ .run_id = "empty", .frame = .{ .lineage_id = "root", .seq = 0 } },
        .observed = empty.value,
        .owner = owner,
    } };
    try commit.write();
    try std.testing.expectEqual(archive.ArchiveSuffix{ .archived = 0, .previous_generation = 0, .generation = 1 }, commit.result.?);
    try std.testing.expect(!try b.archivedAt("empty", 0, null));
}

fn exerciseLegacyArchive(allocator: std.mem.Allocator, io: std.Io, library: *sqlite.Library) !void {
    var connection = try sqlite.Connection.open(library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("closing legacy archive test SQLite connection: {t}", .{err});
    var writer: db.DurableWriter = .{ .client = connection.service(), .io = io, .allocator = allocator, .observer = observer };
    try seed(&writer);
    _ = try writer.client.execute(allocator, io, "CREATE TABLE flows_time_travel_archive (run_id TEXT, seq INTEGER, event_id TEXT, " ++
        "source_id TEXT, source_seq INTEGER, emitted_at_ms INTEGER, event_type TEXT, payload_json TEXT, meta_json TEXT, archived_at_ms INTEGER, PRIMARY KEY (run_id, seq))", &.{}, null);
    _ = try writer.client.execute(allocator, io, "INSERT INTO flows_time_travel_archive VALUES (" ++
        "'run', 2, 'legacy', 'source', 2, 1, 'event', 'null', '{}', 5), ('empty', 1, 'earlier', 'source', 1, 1, 'event', '43', '{}', 5)", &.{}, null);
    const store: archive.SqlJournalArchive = .{ .writer = &writer, .clock = .{ .context = null, .now_ms = Support.clock }, .fence = archive.sql_run_fence };
    try store.initialize();
    try std.testing.expect(try store.archivedAt("run", 2, 0));
    try std.testing.expect(!try store.archivedAt("run", 2, 1));
    var live = try store.observe(allocator, "run");
    defer live.deinit();
    try std.testing.expectEqual(@as(u64, 1), live.value.generation);
    try std.testing.expectEqual(@as(?i64, 2), live.value.after_seq);
    var empty = try store.observe(allocator, "empty");
    defer empty.deinit();
    try std.testing.expectEqual(@as(?i64, -1), empty.value.after_seq);
    try std.testing.expect(empty.value.tail == null);
}

fn expectCount(writer: *db.DurableWriter, statement: []const u8, expected: i64) !void {
    const Count = struct {
        fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const result: *?i64 = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (fields.len != 1 or fields[0].value != .integer or result.* != null) return error.InvalidStatement;
            result.* = fields[0].value.integer;
        }
    };
    var seen: ?i64 = null;
    try writer.query(statement, &.{}, .{ .context = &seen, .row = Count.read });
    try std.testing.expectEqual(expected, seen.?);
}
