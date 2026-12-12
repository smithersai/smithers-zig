//! Browser receipt laws over a synthetic connection and disposable SQLite WAL.
const std = @import("std");
const db = @import("../database.zig");
const sqlite = @import("../database_sqlite.zig");
const leader = @import("shared_sqlite_leader.zig");
const guarded = @import("shared_sqlite_guard.zig");
const locks = @import("web_lock.zig");
const wire = @import("sql_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const engine = "browser-fixture";
const tab_name = "tab";
const alloc = std.testing.allocator;
const io = std.testing.io;

pub fn sqliteConformance(allocator: Allocator, host_io: Io, library_path: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var root: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(host_io, &root);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/app.db", .{root[0..len]}, 0);
    defer allocator.free(path);
    var library = try sqlite.Library.open(library_path);
    defer library.close();
    var lock: LockFixture = .{ .tab_alive = true };
    const manager = lock.service(host_io);

    {
        var connection = try sqlite.Connection.open(&library, host_io, path, .{});
        defer connection.close() catch |err| std.log.err("closing SQLite fixture: {t}", .{err});
        const sql = connection.service();
        _ = try sql.execute(allocator, host_io, "PRAGMA journal_mode=WAL", &.{}, null);
        _ = try sql.execute(allocator, host_io, "PRAGMA synchronous=FULL", &.{}, null);
        try expectDurability(sql, allocator, host_io);
        _ = try sql.execute(allocator, host_io, "CREATE TABLE fixture(n INTEGER NOT NULL)", &.{}, null);
        var guard = try guarded.Native.init(&library, &connection);
        var first = try leader.Leader.init(allocator, host_io, guard.service(), manager, .{ .context = null, .now_ms = now }, engine, "one", .{});
        defer first.deinit() catch |err| std.log.err("releasing first browser leader fixture: {t}", .{err});
        try first.prepare();
        try std.testing.expectError(error.LeaderBusy, leader.Leader.init(allocator, host_io, guard.service(), manager, .{ .context = null, .now_ms = now }, engine, "other", .{}));
        var write = try request(&first, allocator, "single", 0, null, null, "INSERT INTO fixture VALUES (1) RETURNING n", null);
        defer write.deinit();
        try rowNumber(write.reply.executed.rows, 1);
        const duplicate = try frame(allocator, "single", 0, null, null, "INSERT INTO fixture VALUES (1) RETURNING n", null);
        defer allocator.free(duplicate);
        try std.testing.expect((try first.receive(allocator, duplicate)) == null);

        var open = try request(&first, allocator, tab_name, 1, null, null, "BEGIN IMMEDIATE", null);
        defer open.deinit();
        try std.testing.expectEqual(@as(?u64, 1), open.reply.executed.opened);
        var update = try request(&first, allocator, tab_name, 2, "one", 1, "INSERT INTO fixture VALUES (2)", null);
        defer update.deinit();
        try std.testing.expect(update.reply.executed.open);
        const foreign = try frame(allocator, "single", 1, null, null, "SELECT sum(n) AS n FROM fixture", null);
        defer allocator.free(foreign);
        try std.testing.expectError(error.TransactionBusy, first.tryReceive(allocator, foreign));
        var commit = try request(&first, allocator, tab_name, 3, "one", 1, wire.batch_sql, &.{ .{ .sql = "SELECT sum(n) AS n FROM fixture" }, .{ .sql = "COMMIT" } });
        defer commit.deinit();
        try rowNumber(commit.reply.executed.results.?.array.items[0], 3);
        try std.testing.expect(!commit.reply.executed.open);
        try std.testing.expect(!try first.reap(tab_name));
        const first_client = (try first.nextReapClient(allocator, null, true)).?;
        defer allocator.free(first_client.client);
        try std.testing.expectEqualStrings("single", first_client.client);
        const next_client = (try first.nextReapClient(allocator, first_client.client, true)).?;
        defer allocator.free(next_client.client);
        try std.testing.expectEqualStrings(tab_name, next_client.client);
    }

    var connection = try sqlite.Connection.open(&library, host_io, path, .{});
    defer connection.close() catch |err| std.log.err("closing replacement SQLite fixture: {t}", .{err});
    const sql = connection.service();
    _ = try sql.execute(allocator, host_io, "PRAGMA synchronous=FULL", &.{}, null);
    try expectDurability(sql, allocator, host_io);
    var guard = try guarded.Native.init(&library, &connection);
    var second = try leader.Leader.init(allocator, host_io, guard.service(), manager, .{ .context = null, .now_ms = now }, engine, "two", .{});
    defer second.deinit() catch |err| std.log.err("releasing replacement browser leader fixture: {t}", .{err});
    try second.prepare();
    var write = try request(&second, allocator, "single", 0, null, null, "INSERT INTO fixture VALUES (1) RETURNING n", null);
    defer write.deinit();
    try rowNumber(write.reply.executed.rows, 1);
    var commit = try request(&second, allocator, tab_name, 3, "one", 1, wire.batch_sql, &.{ .{ .sql = "SELECT sum(n) AS n FROM fixture" }, .{ .sql = "COMMIT" } });
    defer commit.deinit();
    try rowNumber(commit.reply.executed.results.?.array.items[0], 3);
    try std.testing.expect(!commit.reply.executed.open);
    var wrong = try request(&second, allocator, tab_name, 4, "one", 2, "COMMIT", null);
    defer wrong.deinit();
    try std.testing.expectEqualStrings(wire.transaction_lost, wrong.reply.failed.tag);
    var count = try request(&second, allocator, "single", 1, null, null, "SELECT count(*) AS n FROM fixture", null);
    defer count.deinit();
    try rowNumber(count.reply.executed.rows, 2);

    var open = try request(&second, allocator, tab_name, 5, null, null, "BEGIN", null);
    defer open.deinit();
    var stash = try request(&second, allocator, tab_name, 6, "two", 5, "INSERT INTO fixture VALUES (50)", null);
    defer stash.deinit();
    try std.testing.expect(stash.reply.executed.open);
    lock.tab_alive = false;
    try std.testing.expect(try second.reap(tab_name));
    const orphan = try frame(allocator, tab_name, 7, "two", 5, "COMMIT", null);
    defer allocator.free(orphan);
    try std.testing.expect((try second.receive(allocator, orphan)) == null);

    _ = try sql.execute(allocator, host_io, "CREATE TRIGGER fail_reply BEFORE INSERT ON shared_sqlite_replies WHEN NEW.client='refuse' " ++
        "BEGIN SELECT RAISE(ABORT,'fixture receipt refusal'); END", &.{}, null);
    var refused = try request(&second, allocator, "refuse", 0, null, null, "INSERT INTO fixture VALUES (99) RETURNING n", null);
    defer refused.deinit();
    try std.testing.expectEqualStrings(wire.transaction_unrecorded, refused.reply.failed.tag);
    _ = try sql.execute(allocator, host_io, "DROP TRIGGER fail_reply", &.{}, null);

    var protected = try request(&second, allocator, "single", 2, null, null, "SELECT opened FROM shared_sqlite_commits", null);
    defer protected.deinit();
    try std.testing.expectEqualStrings("SqlError", protected.reply.failed.tag);
    _ = try sql.execute(allocator, host_io, "DROP TABLE shared_sqlite_commits", &.{}, null);
    var unknown = try request(&second, allocator, "fresh", 1, "missing", 0, "COMMIT", null);
    defer unknown.deinit();
    try std.testing.expectEqualStrings(wire.transaction_undecided, unknown.reply.failed.tag);
    try std.testing.expectEqual(@as(?bool, null), unknown.reply.failed.open);
    var blocked = try request(&second, allocator, "blocked", 0, null, null, "INSERT INTO fixture VALUES (77)", null);
    defer blocked.deinit();
    try std.testing.expectEqualStrings(wire.transaction_undecided, blocked.reply.failed.tag);
    var read = try request(&second, allocator, "reader", 0, null, null, "SELECT sum(n) AS n FROM fixture", null);
    defer read.deinit();
    try rowNumber(read.reply.executed.rows, 3);
}

test "SharedSqlite leader fails closed on a reply write fault and recovers its first request from durable receipt" {
    var lock: LockFixture = .{ .tab_alive = true };
    var sql: Fake = .{};
    var first = try leader.Leader.init(alloc, io, sql.service(), lock.service(io), .{ .context = null, .now_ms = now }, engine, "one", .{});
    var released = false;
    defer if (!released) first.deinit() catch |err| std.log.err("releasing fake browser leader fixture: {t}", .{err});
    try first.prepare();
    sql.refuse_reply = true;
    var failed = try request(&first, alloc, tab_name, 0, null, null, "INSERT fixture", null);
    defer failed.deinit();
    try std.testing.expectEqualStrings(wire.transaction_unrecorded, failed.reply.failed.tag);
    try std.testing.expectEqual(@as(i64, 0), sql.committed_n);
    try std.testing.expectEqual(@as(?i64, null), sql.committed_open);
    sql.refuse_reply = false;
    var landed = try request(&first, alloc, tab_name, 1, null, null, "INSERT fixture", null);
    defer landed.deinit();
    try rowNumber(landed.reply.executed.rows, 1);
    try first.deinit();
    released = true;

    var new = try leader.Leader.init(alloc, io, sql.service(), lock.service(io), .{ .context = null, .now_ms = now }, engine, "two", .{});
    defer new.deinit() catch |err| std.log.err("releasing replacement fake browser leader fixture: {t}", .{err});
    var replay = try request(&new, alloc, tab_name, 1, null, null, "INSERT fixture", null);
    defer replay.deinit();
    try rowNumber(replay.reply.executed.rows, 1);
    try std.testing.expectEqual(@as(i64, 1), sql.committed_n);
}

fn now(_: ?*anyopaque, _: Io) i64 {
    return 100;
}

fn expectDurability(sql: db.SqlClient, allocator: Allocator, host_io: Io) !void {
    const Check = struct {
        fn wal(_: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            if (fields.len != 1 or fields[0].value != .text or !std.mem.eql(u8, fields[0].value.text, "wal"))
                return error.InvalidStatement;
        }

        fn sync(_: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            if (fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 2)
                return error.InvalidStatement;
        }
    };
    _ = try sql.execute(allocator, host_io, "PRAGMA journal_mode", &.{}, .{ .context = null, .row = Check.wal });
    _ = try sql.execute(allocator, host_io, "PRAGMA synchronous", &.{}, .{ .context = null, .row = Check.sync });
}

fn frame(allocator: Allocator, client: []const u8, id: u64, holder: ?[]const u8, opener: ?u64, sql: []const u8, batch: ?[]const wire.Statement) ![]u8 {
    return wire.encode(allocator, .{ .client = client, .id = id, .transaction = holder, .opened = opener, .sql = sql, .params = &.{}, .batch = batch }, 1024 * 1024);
}

fn request(host: *leader.Leader, allocator: Allocator, client: []const u8, id: u64, holder: ?[]const u8, opener: ?u64, sql: []const u8, batch: ?[]const wire.Statement) !wire.Message {
    const input = try frame(allocator, client, id, holder, opener, sql, batch);
    defer allocator.free(input);
    const output = (try host.receive(allocator, input)) orelse return error.TestUnexpectedResult;
    defer allocator.free(output);
    return wire.decode(allocator, output, 1024 * 1024);
}

fn rowNumber(rows: wire.Json, value: i64) !void {
    try std.testing.expectEqual(@as(usize, 1), rows.array.items.len);
    try std.testing.expectEqual(value, rows.array.items[0].object.get("n").?.integer);
}

const LockFixture = struct {
    elected: bool = false,
    tab_alive: bool = false,

    fn service(lock: *LockFixture, host_io: Io) locks.Service {
        return .{ .io = host_io, .manager = .{ .context = lock, .request = hold } };
    }

    fn hold(context: ?*anyopaque, _: Io, name: []const u8, mode: locks.Mode) locks.HostError!?locks.Ticket {
        const lock: *LockFixture = @ptrCast(@alignCast(context orelse return error.LockManagerUnavailable));
        if (mode != .if_available) return error.LockManagerRefused;
        if (std.mem.eql(u8, name, engine)) {
            if (lock.elected) return null;
            lock.elected = true;
            return .{ .context = lock, .await_lost = lost, .release = release };
        }
        if (!std.mem.startsWith(u8, name, engine ++ "/sql/")) return error.LockManagerRefused;
        if (!std.mem.eql(u8, name, engine ++ "/sql/" ++ tab_name) or lock.tab_alive) return null;
        return .{ .context = null, .await_lost = lost, .release = unused };
    }

    fn lost(_: ?*anyopaque, _: Io) Io.Cancelable!void {
        return error.Canceled;
    }

    fn release(context: ?*anyopaque, _: Io) void {
        const lock: *LockFixture = @ptrCast(@alignCast(context orelse return));
        lock.elected = false;
    }

    fn unused(_: ?*anyopaque, _: Io) void {}
};

const Fake = struct {
    open: bool = false,
    refuse_reply: bool = false,
    pending_n: i64 = 0,
    committed_n: i64 = 0,
    pending_open: ?i64 = null,
    committed_open: ?i64 = null,
    pending_request: ?i64 = null,
    committed_request: ?i64 = null,

    fn service(fake: *Fake) guarded.Port {
        return .{ .context = fake, .connection = .{ .context = fake, .vtable = &.{ .control = control, .execute = execute }, .dialect = .sqlite }, .autocommit = auto, .statement = statement };
    }

    fn auto(context: *anyopaque) bool {
        const fake: *const Fake = @ptrCast(@alignCast(context));
        return !fake.open;
    }

    fn control(context: *anyopaque, _: Io, command: db.Command) db.DatabaseError!void {
        const fake: *Fake = @ptrCast(@alignCast(context));
        switch (command) {
            .begin => {
                if (fake.open) return error.InvalidTransaction;
                fake.open = true;
                fake.pending_n = fake.committed_n;
                fake.pending_open = fake.committed_open;
                fake.pending_request = fake.committed_request;
            },
            .commit => {
                if (!fake.open) return error.InvalidTransaction;
                fake.open = false;
                fake.committed_n = fake.pending_n;
                fake.committed_open = fake.pending_open;
                fake.committed_request = fake.pending_request;
            },
            .rollback => fake.open = false,
            else => return error.InvalidTransaction,
        }
    }

    fn execute(context: *anyopaque, _: Allocator, _: Io, sql: []const u8, args: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        const fake: *Fake = @ptrCast(@alignCast(context));
        if (std.mem.startsWith(u8, sql, "CREATE TABLE")) return 0;
        if (std.mem.startsWith(u8, sql, "SELECT opened")) {
            if (fake.open) return error.InvalidTransaction;
            if (fake.committed_open) |opened| {
                const reply: db.Value = if (fake.committed_request == args[1].integer) .{ .text = "[{\"n\":1}]" } else .null;
                const selected = sink orelse return error.InvalidStatement;
                try selected.row(selected.context, &.{ .{ .name = "opened", .value = .{ .integer = opened } }, .{ .name = "rows", .value = reply } });
            }
            return 0;
        }
        if (!fake.open) return error.InvalidTransaction;
        if (std.mem.startsWith(u8, sql, "INSERT OR REPLACE INTO main.shared_sqlite_commits")) {
            fake.pending_open = args[1].integer;
            return 1;
        }
        if (std.mem.startsWith(u8, sql, "INSERT OR REPLACE INTO main.shared_sqlite_replies")) {
            if (fake.refuse_reply) return error.Constraint;
            fake.pending_request = args[1].integer;
            return 1;
        }
        return error.InvalidStatement;
    }

    fn statement(context: *anyopaque, _: Allocator, _: Io, mode: guarded.Mode, sql: []const u8, _: []const db.Value, sink: db.RowSink) guarded.Error!void {
        const fake: *Fake = @ptrCast(@alignCast(context));
        if (!std.mem.eql(u8, sql, "INSERT fixture")) return error.InvalidStatement;
        if (mode == .read_only) return error.WriteRequired;
        if (!fake.open) return error.InvalidTransaction;
        fake.pending_n += 1;
        try sink.row(sink.context, &.{.{ .name = "n", .value = .{ .integer = fake.pending_n } }});
    }
};
