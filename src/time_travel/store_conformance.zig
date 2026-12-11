const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const travel = @import("../time_travel.zig");

const Frame = travel.Frame;
const first_frame: Frame = .{ .lineage_id = "run/root", .seq = 3 };

const Support = struct {
    fn clock(context: ?*anyopaque, _: std.Io) i64 {
        const now: *const i64 = @ptrCast(@alignCast(context.?));
        return now.*;
    }

    fn observe(_: ?*anyopaque, _: db.WriteObserver.Event, _: db.DatabaseError) void {}
};

/// Runs against SQLite from the libc-linked package integration suite.
pub fn sqliteStoreConformance(allocator: std.mem.Allocator, io: std.Io, lib_path: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &path);
    const filename = try std.fmt.allocPrintSentinel(allocator, "{s}/time-travel.sqlite", .{path[0..len]}, 0);
    defer allocator.free(filename);

    var library = try sqlite.Library.open(lib_path);
    defer library.close();
    var first = try sqlite.Connection.open(&library, io, filename, .{});
    defer first.close() catch |err| std.log.err("closing first test SQLite connection: {t}", .{err});
    var second = try sqlite.Connection.open(&library, io, filename, .{});
    defer second.close() catch |err| std.log.err("closing second test SQLite connection: {t}", .{err});
    const observer: db.WriteObserver = .{ .context = null, .event = Support.observe };
    var writer_a: db.DurableWriter = .{ .client = first.service(), .io = io, .allocator = allocator, .observer = observer };
    var writer_b: db.DurableWriter = .{ .client = second.service(), .io = io, .allocator = allocator, .observer = observer };
    var now: i64 = 100;
    const a: travel.SqlTimeTravelStore = .{ .writer = &writer_a, .clock = .{ .context = &now, .now_ms = Support.clock } };
    const b: travel.SqlTimeTravelStore = .{ .writer = &writer_b, .clock = a.clock };
    try a.initialize();
    try b.initialize();
    try exerciseClaims(allocator, &now, &a, &b);
    try exerciseCommit(allocator, &a, &b);
    try exerciseConcurrentMints(allocator, io, a.service(), b.service());
    try exerciseLegacyMigration(allocator, io, &library);
}

fn exerciseClaims(allocator: std.mem.Allocator, now: *i64, a: *const travel.SqlTimeTravelStore, b: *const travel.SqlTimeTravelStore) !void {
    const first = try a.service().nextForkId(allocator, "run", first_frame);
    defer allocator.free(first);
    const second = try b.service().nextForkId(allocator, "run", first_frame);
    defer allocator.free(second);
    try std.testing.expectEqualStrings("run:fork:3:1", first);
    try std.testing.expectEqualStrings("run:fork:3:2", second);

    var empty = try a.service().abandonForkIntents(allocator, 100);
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.items.len);
    now.* = 110;
    try b.service().renewForkIntent(second);
    try b.service().renewForkIntent("missing");
    var initial = try a.service().abandonForkIntents(allocator, 101);
    defer initial.deinit();
    try std.testing.expectEqual(@as(usize, 1), initial.items.len);
    try std.testing.expectEqualStrings(first, initial.items[0].child_run_id);
    try std.testing.expectEqualStrings("run", initial.items[0].parent_run_id);
    try std.testing.expectEqual(@as(u64, 3), initial.items[0].parent_seq);
    try std.testing.expectEqual(@as(u64, 100), initial.items[0].reserved_at_ms);
    try std.testing.expectEqual(@as(u64, 110), initial.items[0].reclaimed_at_ms);
    try std.testing.expectError(error.FenceLost, b.service().renewForkIntent(first));

    var claimed = try b.service().abandonForkIntents(allocator, 0);
    defer claimed.deinit();
    try std.testing.expectEqual(@as(usize, 1), claimed.items.len);
    try std.testing.expectEqual(@as(u64, 111), claimed.items[0].reclaimed_at_ms);
    try a.service().forgetForkIntent(first, initial.items[0].reclaimed_at_ms);
    var retried = try b.service().abandonForkIntents(allocator, 0);
    defer retried.deinit();
    try std.testing.expectEqual(@as(u64, 112), retried.items[0].reclaimed_at_ms);
    try a.service().forgetForkIntent(first, retried.items[0].reclaimed_at_ms);
    var forgotten = try b.service().abandonForkIntents(allocator, 0);
    defer forgotten.deinit();
    try std.testing.expectEqual(@as(usize, 0), forgotten.items.len);

    var late: Commit = .{ .store = b, .child = first };
    try b.writer.write(.{ .context = &late, .run = Commit.execute });
    try std.testing.expectEqual(travel.ForkCommitStatus.reclaimed, late.status.?);
    try a.service().forgetForkIntent(first, retried.items[0].reclaimed_at_ms);
    var reopened = try b.service().abandonForkIntents(allocator, 111);
    defer reopened.deinit();
    try std.testing.expectEqual(@as(usize, 2), reopened.items.len);
    try std.testing.expectEqualStrings(first, reopened.items[0].child_run_id);
    try std.testing.expectEqual(@as(u64, 114), reopened.items[0].reclaimed_at_ms);
    try std.testing.expectEqualStrings(second, reopened.items[1].child_run_id);
    try std.testing.expectEqual(@as(u64, 110), reopened.items[1].reclaimed_at_ms);
    for (reopened.items) |intent| try a.service().forgetForkIntent(intent.child_run_id, intent.reclaimed_at_ms);

    const third = try a.service().nextForkId(allocator, "run", first_frame);
    defer allocator.free(third);
    try std.testing.expectEqualStrings("run:fork:3:3", third);
}

const Commit = struct {
    store: *const travel.SqlTimeTravelStore,
    child: []const u8,
    status: ?travel.ForkCommitStatus = null,
    rollback: bool = false,

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const body: *Commit = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const status = body.store.prepareForkCommit(tx, body.child) catch return error.InvalidStatement;
        body.status = status;
        if (status == .reclaimed) return;
        if (body.store.consumeForkIntent(tx, body.child) catch return error.InvalidStatement) return error.InvalidStatement;
        _ = try tx.execute("INSERT INTO flows_time_travel_edges (parent_run_id, parent_seq, child_run_id, kind, attached) " ++
            "VALUES ('run', 3, ?1, 'fork', 0)", &.{.{ .text = body.child }}, null);
        if (!(body.store.consumeForkIntent(tx, body.child) catch return error.InvalidStatement)) return error.InvalidStatement;
        if (body.rollback) return error.Constraint;
    }
};

fn exerciseCommit(allocator: std.mem.Allocator, a: *const travel.SqlTimeTravelStore, b: *const travel.SqlTimeTravelStore) !void {
    const child = "run:fork:3:3";
    var commit: Commit = .{ .store = a, .child = child, .rollback = true };
    try std.testing.expectError(error.Constraint, a.writer.write(.{ .context = &commit, .run = Commit.execute }));
    try std.testing.expectEqual(travel.ForkCommitStatus.allowed, commit.status.?);
    commit = .{ .store = b, .child = child };
    try b.writer.write(.{ .context = &commit, .run = Commit.execute });
    try std.testing.expectEqual(travel.ForkCommitStatus.allowed, commit.status.?);
    var abandoned = try a.service().abandonForkIntents(allocator, travel.max_safe_integer);
    defer abandoned.deinit();
    try std.testing.expectEqual(@as(usize, 0), abandoned.items.len);
    const next = try b.service().nextForkId(allocator, "run", first_frame);
    defer allocator.free(next);
    try std.testing.expectEqualStrings("run:fork:3:4", next);
}

fn exerciseConcurrentMints(allocator: std.mem.Allocator, io: std.Io, a: travel.TimeTravelStore, b: travel.TimeTravelStore) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    // Independent arenas keep allocations local to their issuing thread.
    var background_arena = std.heap.ArenaAllocator.init(allocator);
    defer background_arena.deinit();
    var background = try io.concurrent(travel.TimeTravelStore.nextForkId, .{ a, background_arena.allocator(), "concurrent", first_frame });
    const foreground = b.nextForkId(arena.allocator(), "concurrent", first_frame);
    const first = try background.await(io);
    const second = try foreground;
    const one = "concurrent:fork:3:1";
    const two = "concurrent:fork:3:2";
    if (std.mem.eql(u8, first, one)) {
        try std.testing.expectEqualStrings(two, second);
    } else {
        try std.testing.expectEqualStrings(two, first);
        try std.testing.expectEqualStrings(one, second);
    }
}

fn exerciseLegacyMigration(allocator: std.mem.Allocator, io: std.Io, library: *sqlite.Library) !void {
    var connection = try sqlite.Connection.open(library, io, ":memory:", .{});
    defer connection.close() catch |err| std.log.err("closing legacy test SQLite connection: {t}", .{err});
    const client = connection.service();
    _ = try client.execute(allocator, io, "CREATE TABLE flows_time_travel_fork_intents (child_run_id TEXT PRIMARY KEY, " ++
        "parent_run_id TEXT NOT NULL, parent_seq INTEGER NOT NULL, reserved_at_ms INTEGER NOT NULL, reclaimed_at_ms INTEGER)", &.{}, null);
    _ = try client.execute(allocator, io, "INSERT INTO flows_time_travel_fork_intents VALUES ('run:fork:3:1', 'run', 3, 10, 20)", &.{}, null);
    var writer: db.DurableWriter = .{ .client = client, .io = io, .allocator = allocator, .observer = .{ .context = null, .event = Support.observe } };
    var now: i64 = 0;
    const store: travel.SqlTimeTravelStore = .{ .writer = &writer, .clock = .{ .context = &now, .now_ms = Support.clock } };
    try store.initialize();
    var recovered = try store.service().abandonForkIntents(allocator, 0);
    defer recovered.deinit();
    try std.testing.expectEqual(@as(usize, 1), recovered.items.len);
    try std.testing.expectEqual(@as(u64, 21), recovered.items[0].reclaimed_at_ms);
    const next = try store.service().nextForkId(allocator, "run", first_frame);
    defer allocator.free(next);
    try std.testing.expectEqualStrings("run:fork:3:2", next);
}

test {
    _ = @import("fork_store.zig");
}
