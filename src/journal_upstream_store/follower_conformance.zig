//! Real two-connection fixtures with deterministic wake and cancellation injection.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const postgres = @import("../database_postgres.zig");
const journal = @import("../journal_upstream_sql.zig");
const model = @import("../journal/model.zig");
const native = @import("../journal_upstream_store.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const run_id = "follower-fixture";
const owner: model.OwnerId = .{ .host_id = "fixture-host", .pid = 7, .nonce = "fixture-lease" };
const immediate: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(0), .clock = .awake } };
const clock: native.Clock = .{ .context = null, .now = timestamp };
const filename = "journal-follower.sqlite";

pub fn run(allocator: Allocator, io: Io, sqlite_path: []const u8, postgres_path: []const u8, socket_dir: []const u8, port: u16) !void {
    // The caller supplies a private disposable fixture directory.
    const directory = try Io.Dir.openDirAbsolute(io, socket_dir, .{ .follow_symlinks = false });
    defer directory.close(io);
    const staged = try directory.createFile(io, filename, .{ .exclusive = true });
    staged.close(io);
    defer directory.deleteFile(io, filename) catch |err| std.log.err("fixture SQLite removal failed: {s}", .{@errorName(err)});
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ socket_dir, filename }, 0);
    defer allocator.free(path);

    var sqlite_library = try sqlite.Library.open(sqlite_path);
    defer sqlite_library.close();
    var sqlite_peer = try sqlite.Connection.open(&sqlite_library, io, path, .{ .create = false });
    defer sqlite_peer.close() catch |err| std.log.err("fixture SQLite peer close failed: {s}", .{@errorName(err)});
    var sqlite_reader = try sqlite.Connection.open(&sqlite_library, io, path, .{ .create = false, .read_only = true });
    defer sqlite_reader.close() catch |err| std.log.err("fixture SQLite reader close failed: {s}", .{@errorName(err)});
    try contract(allocator, io, sqlite_reader.service(), sqlite_peer.service());

    var pg_library = try postgres.Library.open(postgres_path);
    defer pg_library.close();
    var options: postgres.Options = .{ .socket_dir = socket_dir, .port = port, .database_name = "postgres", .user = "fixture_admin", .schema = "public" };
    {
        var setup = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
        defer setup.close();
        _ = try setup.service().execute(allocator, io, "CREATE SCHEMA journal_follower_fixture", &.{}, null);
    }
    options.schema = "journal_follower_fixture";
    var pg_peer = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer pg_peer.close();
    options.read_only = true;
    var pg_reader = try postgres.Connection.open(&pg_library, allocator, io, .system, options);
    defer pg_reader.close();
    try contract(allocator, io, pg_reader.service(), pg_peer.service());
}

fn contract(allocator: Allocator, io: Io, read: db.SqlClient, write: db.SqlClient) !void {
    var peer_writer: db.DurableWriter = .{ .client = write, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var reader_writer: db.DurableWriter = .{ .client = read, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = observe } };
    var installed = try journal.run(allocator, &peer_writer);
    defer installed.deinit();
    try peer_writer.write(.{ .context = null, .run = seedOwner });
    const reader: native.Store = .{ .writer = &reader_writer, .consensus = .sql };
    const peer: native.Store = .{ .writer = &peer_writer, .consensus = .sql };
    for (0..3) |seq| try publish(peer, allocator, seq);
    var registry = try native.ReaderRegistry.init(allocator, io, 2);
    defer registry.deinit() catch |err| std.log.err("fixture follower scope remained active: {s}", .{@errorName(err)});

    var scripted: Wake = .{ .allocator = allocator, .peer = peer };
    const wait: native.FollowerWait = .{ .context = &scripted, .open = Wake.open, .poll_ms = 100 };
    var watch = try reader.follow(&registry, .{ .run_id = run_id, .limit = 2 }, wait);
    defer watch.close();
    var detail: model.ErrorDetail = .{};
    try testing.expectError(error.ReaderBehind, registry.deinit());
    try expectPage(allocator, &watch, immediate, &.{ 0, 1 }, true);
    try expectPage(allocator, &watch, immediate, &.{2}, false);
    try testing.expectEqual(@as(usize, 0), scripted.pauses);
    try testing.expectEqual(@as(?model.EntriesPage, null), try watch.next(allocator, immediate, &detail));
    try testing.expectEqual(@as(?u64, 2), try watch.cursor());
    const cpu_timeout: Io.Timeout = .{ .duration = .{ .raw = .max, .clock = .cpu_thread } };
    try testing.expectError(error.InvalidEvent, watch.next(allocator, cpu_timeout, null));
    try testing.expectEqual(@as(?u64, 2), try watch.cursor());

    scripted.mode = .publish;
    const distant: Io.Timeout = .{ .duration = .{ .raw = .max, .clock = .awake } };
    try expectPage(allocator, &watch, distant, &.{3}, false);
    try testing.expectEqual(@as(usize, 2), scripted.pauses);
    try testing.expectEqual(@as(?u64, 3), try watch.cursor());
    try testing.expectEqual(@as(?model.EntriesPage, null), try watch.next(allocator, immediate, null));

    {
        var guarded = try registry.guardCompaction(run_id);
        defer guarded.close();
        var peer_guard = try registry.guardCompaction("guarded-peer");
        defer peer_guard.close();
        try testing.expectError(error.ReaderBehind, registry.deinit());
        try testing.expectError(error.ReaderBehind, registry.guardCompaction(run_id));
        try testing.expectError(error.ReaderBehind, reader.follow(&registry, .{ .run_id = "guarded-peer" }, .poll));
        try testing.expectError(error.ReaderBehind, reader.follow(&registry, .{ .run_id = run_id }, wait));
        const guard = peer_guard.readerGuard();
        try testing.expect(try guard.check(guard.context, io, "guarded-peer", 2));
        try testing.expectError(error.InvalidTransaction, guard.check(guard.context, io, run_id, 2));
        peer_guard.close();
        try testing.expectError(error.ReaderBehind, registry.guardCompaction(run_id));
        var other_run = try reader.follow(&registry, .{ .run_id = "other-run" }, .poll);
        defer other_run.close();
        const short: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(2), .clock = .awake } };
        try testing.expectEqual(@as(?model.EntriesPage, null), try other_run.next(allocator, short, null));
        try testing.expectEqual(@as(?u64, null), try other_run.cursor());
    }
    var behind = try reader.follow(&registry, .{ .run_id = run_id }, .poll);
    defer behind.close();
    try testing.expectError(error.QueueOverflow, reader.follow(&registry, .{ .run_id = "third-run" }, wait));
    try testing.expectEqual(@as(usize, 1), scripted.opens);
    try checkpoint(peer, allocator, 3);
    {
        var guarded = try registry.guardCompaction(run_id);
        defer guarded.close();
        const services: native.CompactServices = .{ .clock = clock, .digest = .standard, .readers = guarded.readerGuard() };
        try testing.expectError(error.ReaderBehind, peer.compact(allocator, .{ .run_id = run_id }, owner, services, &detail));
        try testing.expectEqual(@as(?u64, 3), detail.checkpoint_seq);
        behind.close();
        try testing.expectEqualDeep(model.Compacted{ .checkpoint_seq = 3, .deleted = 3 }, try peer.compact(allocator, .{ .run_id = run_id }, owner, services, &detail));
    }
    try testing.expectEqual(@as(?model.EntriesPage, null), try watch.next(allocator, immediate, null));

    // A peer with its own reader registry cannot see this idle subscription.
    scripted.mode = .compact_remotely;
    try testing.expectError(error.Compacted, watch.next(allocator, .none, &detail));
    try testing.expectEqual(@as(?u64, 6), detail.checkpoint_seq);
    try testing.expectEqual(@as(usize, 1), scripted.releases);
    try testing.expectError(error.JournalClosed, watch.cursor());
    watch.close();
    try testing.expectEqual(@as(usize, 1), scripted.releases);

    scripted.mode = .cancel;
    var resumed = try reader.follow(&registry, .{ .run_id = run_id, .after_sequence = detail.checkpoint_seq, .limit = 1 }, wait);
    defer resumed.close();
    try testing.expectEqual(@as(?model.EntriesPage, null), try resumed.next(allocator, immediate, &detail));
    try testing.expectEqual(@as(?u64, null), detail.checkpoint_seq);
    try publish(peer, allocator, 7);
    try expectPage(allocator, &resumed, immediate, &.{7}, false);
    try testing.expectError(error.Canceled, resumed.next(allocator, .none, &detail));
    resumed.close();
    try testing.expectEqual(@as(usize, 2), scripted.releases);

    scripted.mode = .refuse_open;
    try testing.expectError(error.SinkFailed, reader.follow(&registry, .{ .run_id = run_id }, wait));
    try testing.expectEqual(@as(usize, 2), scripted.opens);
    try registry.deinit();
}

const Wake = struct {
    allocator: Allocator,
    peer: native.Store,
    opens: usize = 0,
    pauses: usize = 0,
    releases: usize = 0,
    mode: enum { publish, compact_remotely, cancel, refuse_open } = .publish,

    fn open(context: ?*anyopaque, _: Io, name: model.RunId) model.JournalError!native.FollowerWait.Session {
        const wake: *Wake = @ptrCast(@alignCast(context orelse return error.SinkFailed));
        if (!std.mem.eql(u8, run_id, name) or wake.mode == .refuse_open) return error.SinkFailed;
        wake.opens += 1;
        return .{ .context = wake, .pause = pause, .release = release };
    }

    fn pause(context: ?*anyopaque, io: Io, delay: Io.Clock.Duration) model.JournalError!void {
        try io.checkCancel();
        const wake: *Wake = @ptrCast(@alignCast(context orelse return error.SinkFailed));
        if (delay.raw.nanoseconds <= 0 or delay.raw.nanoseconds > Io.Duration.fromMilliseconds(100).nanoseconds or delay.clock != .awake) return error.InvalidEvent;
        wake.pauses += 1;
        switch (wake.mode) {
            .publish => {
                if (wake.pauses == 1) return;
                if (wake.pauses > 2) return error.SinkFailed;
                publish(wake.peer, wake.allocator, 3) catch return error.SinkFailed;
            },
            .compact_remotely => {
                if (wake.pauses != 3) return error.SinkFailed;
                for (4..7) |seq| publish(wake.peer, wake.allocator, seq) catch return error.SinkFailed;
                checkpoint(wake.peer, wake.allocator, 6) catch return error.SinkFailed;
                const compacted = try wake.peer.compact(wake.allocator, .{ .run_id = run_id }, owner, .{ .clock = clock, .digest = .standard, .readers = .none }, null);
                if (compacted.checkpoint_seq != 6 or compacted.deleted != 3) return error.SinkFailed;
            },
            .cancel => return error.Canceled,
            .refuse_open => return error.SinkFailed,
        }
    }

    fn release(context: ?*anyopaque, _: Io) void {
        const wake: *Wake = @ptrCast(@alignCast(context orelse return));
        wake.releases += 1;
    }
};

fn publish(store: native.Store, allocator: Allocator, seq: u64) !void {
    const saved = try store.appendPrepared(allocator, .{
        .run_id = run_id,
        .source_id = "peer",
        .source_seq = null,
        .emitted_at_ms = 10,
        .event_type = "tick",
        .payload_json = "{}",
        .meta_json = "null",
        .dedupe = .content,
    }, .{ .owned = owner }, .standard);
    try testing.expectEqualDeep(model.DurableReceipt{ .accepted = .{ .seq = seq, .source_seq = seq } }, saved);
}

fn checkpoint(store: native.Store, allocator: Allocator, seq: u64) !void {
    var saved = try store.checkpoint(allocator, .{ .run_id = run_id, .seq = seq, .state_json = "{}" }, owner, clock, null);
    defer saved.deinit();
    try testing.expectEqual(seq, saved.seq);
}

fn expectPage(allocator: Allocator, follower: *native.Follower, timeout: Io.Timeout, expected: []const u64, more: bool) !void {
    var page = (try follower.next(allocator, timeout, null)) orelse return error.MissingPage;
    defer page.deinit();
    try testing.expectEqual(more, page.has_more);
    try testing.expectEqual(expected.len, page.entries.len);
    for (page.entries, expected) |entry, sequence| {
        try testing.expectEqual(sequence, entry.seq);
        try testing.expectEqualStrings(run_id, entry.run_id);
    }
}

fn seedOwner(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("INSERT INTO flows_consensus_leases (run_id,owner_host_id,owner_pid,owner_nonce) VALUES ('follower-fixture','fixture-host',7,'fixture-lease')", &.{}, null);
}

fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}

fn timestamp(_: ?*anyopaque, io: Io) model.JournalError!u64 {
    try io.checkCancel();
    return 20;
}
