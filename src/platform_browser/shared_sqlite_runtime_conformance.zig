//! One in-process origin with synthetic broadcast, Web Locks and app.db.
const std = @import("std");
const db = @import("../database.zig");
const channel = @import("tab_channel.zig");
const locks = @import("web_lock.zig");
const guard = @import("shared_sqlite_guard.zig");
const runtime = @import("shared_sqlite_runtime.zig");
const wire = @import("sql_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const alloc = std.testing.allocator;
const io = std.testing.io;
const engine = "origin";
const clients = [_][]const u8{ "first", "second", "tab" };

test "scoped browser runtime queues a peer behind the active owner and then serves it" {
    var world: Origin = .{};
    const owner = try runtime.Runtime.open(alloc, io, world.host(true), .{ .engine = engine, .client_id = "first" });
    defer owner.close();
    try owner.start();
    try std.testing.expectEqual(@as(usize, 1), world.ready);
    try std.testing.expectEqual(@as(usize, 1), world.opens);
    try std.testing.expect(world.held(engine));

    world.route = owner;
    const peer = try runtime.Runtime.open(alloc, io, world.host(false), .{ .engine = engine, .client_id = "tab" });
    defer peer.close();
    try peer.start();
    world.route = null;

    var opened = try owner.execute(.{ .sql = "BEGIN IMMEDIATE" });
    defer opened.deinit();
    try std.testing.expect(opened.reply.executed.open);
    const frame = try wire.encode(alloc, .{ .client = "tab", .id = 1, .transaction = null, .sql = "SELECT n", .params = &.{} }, 1024);
    defer alloc.free(frame);
    try peer.link.port.post(frame);
    const blocked = try owner.poll();
    try std.testing.expectEqual(@as(usize, 1), blocked.pending);
    var changed = try owner.execute(.{ .sql = "INSERT fixture" });
    defer changed.deinit();
    var ended = try owner.execute(.{ .sql = "COMMIT" });
    defer ended.deinit();
    const drained = try owner.poll();
    try std.testing.expectEqual(@as(usize, 0), drained.pending);
    var got = try takeReply(peer.link.inbox, "tab", 1);
    defer got.deinit();
    try std.testing.expect(got.reply.executed.leader.len != 0);
    try std.testing.expectEqual(@as(i64, 1), got.reply.executed.rows.array.items[0].object.get("n").?.integer);
}

test "scoped browser runtime transfers election after closing the old database and reaps persisted departed receipts" {
    var world: Origin = .{};
    const first = try runtime.Runtime.open(alloc, io, world.host(true), .{ .engine = engine, .client_id = "first" });
    defer first.close();
    try first.start();
    world.route = first;
    const next = try runtime.Runtime.open(alloc, io, world.host(true), .{ .engine = engine, .client_id = "second" });
    defer next.close();
    try next.start();
    const departed = try runtime.Runtime.open(alloc, io, world.host(false), .{ .engine = engine, .client_id = "tab" });
    var tab_closed = false;
    defer if (!tab_closed) departed.close();
    try departed.start();
    world.drop_tab_reply = true;
    world.replacement = next;
    // First commits the write but its reply is dropped. A synthetic steal
    // makes the former leader close before the replacement opens app.db.
    var answer = try departed.execute(.{ .sql = "INSERT fixture" });
    defer answer.deinit();
    try std.testing.expectEqualStrings("second/1", answer.reply.executed.leader);
    try std.testing.expectEqual(@as(i64, 1), world.sql.committed);
    try std.testing.expectEqual(@as(usize, 2), world.opens);
    try std.testing.expectEqual(@as(usize, 1), world.closes);
    try std.testing.expectEqual(@as(usize, 2), world.ready);
    try std.testing.expect(world.sql.records[tabIndex("tab").?].opened != null);
    departed.close();
    tab_closed = true;
    for (0..3) |_| _ = try next.poll();
    try std.testing.expect(world.sql.records[tabIndex("tab").?].opened == null);
    try std.testing.expectEqual(@as(i64, 1), world.sql.committed);
    try std.testing.expect(!world.held(engine ++ "/sql/tab"));
}

test "scoped browser runtime times out startup and gives back the unanswered tab lock" {
    var world: Origin = .{};
    const orphan = try runtime.Runtime.open(alloc, io, world.host(false), .{ .engine = engine, .client_id = "tab", .startup_ms = 4 });
    defer orphan.close();
    try std.testing.expect(world.held(engine ++ "/sql/tab"));
    try std.testing.expectError(error.LeaderTimeout, orphan.start());
    try std.testing.expect(!world.held(engine ++ "/sql/tab"));
    try std.testing.expectError(error.RuntimeClosed, orphan.execute(.{ .sql = "SELECT n" }));
    try std.testing.expectEqual(@as(usize, 0), world.opens);
}

test "scoped browser runtime reaps an abandoned transaction before taking the next reader" {
    var world: Origin = .{};
    const owner = try runtime.Runtime.open(alloc, io, world.host(true), .{ .engine = engine, .client_id = "first" });
    defer owner.close();
    try owner.start();
    world.route = owner;
    const peer = try runtime.Runtime.open(alloc, io, world.host(false), .{ .engine = engine, .client_id = "tab" });
    var peer_closed = false;
    defer if (!peer_closed) peer.close();
    try peer.start();
    var opened = try peer.execute(.{ .sql = "BEGIN IMMEDIATE" });
    defer opened.deinit();
    var changed = try peer.execute(.{ .sql = "INSERT fixture" });
    defer changed.deinit();
    try std.testing.expect(changed.reply.executed.open);
    try std.testing.expect(world.sql.open);
    peer.close();
    peer_closed = true;
    world.route = null;
    const progress = try owner.poll();
    try std.testing.expectEqual(@as(usize, 1), progress.reaped);
    try std.testing.expect(!world.sql.open);
    try std.testing.expectEqual(@as(i64, 0), world.sql.committed);
    var rows = try owner.execute(.{ .sql = "SELECT n" });
    defer rows.deinit();
    try std.testing.expectEqual(@as(i64, 0), rows.reply.executed.rows.array.items[0].object.get("n").?.integer);
}

test "closing a browser runtime joins an unanswered startup and releases its resources" {
    const Worker = struct {
        fn start(orphan: *runtime.Runtime) runtime.Error!void {
            return orphan.start();
        }
    };
    var posted: Io.Event = .unset;
    var world: Origin = .{ .posted = &posted };
    const orphan = try runtime.Runtime.open(alloc, io, world.host(false), .{ .engine = engine, .client_id = "tab" });
    var scope_closed = false;
    defer if (!scope_closed) orphan.close();
    var starting = try io.concurrent(Worker.start, .{orphan});
    errdefer if (!scope_closed) {
        orphan.close();
        scope_closed = true;
        if (starting.await(io)) |_| {} else |err| std.log.warn("startup fixture cleanup: {t}", .{err});
    };
    try posted.wait(io);
    orphan.close();
    scope_closed = true;
    const result = starting.await(io);
    try std.testing.expectError(error.TransportUnavailable, result);
    try std.testing.expect(!world.held(engine ++ "/sql/tab"));
}

fn takeReply(queue: *channel.Subscription, client_id: []const u8, id: u64) !wire.Message {
    while (try queue.tryTake()) |received| {
        var message = received;
        defer message.deinit();
        var reply = wire.decode(alloc, message.bytes, 1024) catch continue;
        if (reply.reply.addressed()) |addr| {
            if (addr.id == id and same(addr.client, client_id)) return reply;
        }
        reply.deinit();
    }
    return error.TestUnexpectedResult;
}

const Port = struct { world: *Origin, receiver: channel.Receiver };
const Key = struct { name: []const u8, current: ?usize = null };
const Ticket = struct { world: *Origin, key: usize, id: usize, lost: bool = false };

const Origin = struct {
    ports: [12]?Port = @splat(null),
    keys: [4]Key = .{
        .{ .name = engine }, .{ .name = engine ++ "/sql/first" }, .{ .name = engine ++ "/sql/second" }, .{ .name = engine ++ "/sql/tab" },
    },
    tickets: [128]Ticket = undefined,
    issued: usize = 0,
    sql: App = .{},
    opens: usize = 0,
    closes: usize = 0,
    ready: usize = 0,
    route: ?*runtime.Runtime = null,
    replacement: ?*runtime.Runtime = null,
    drop_tab_reply: bool = false,
    dispatching: bool = false,
    posted: ?*Io.Event = null,

    fn host(world: *Origin, eligible: bool) runtime.Host {
        return .{
            .transport = .{ .context = world, .open = openPort },
            .lock_service = .{ .io = io, .manager = .{ .context = world, .request = lock } },
            .clock = .{ .context = null, .now_ms = now },
            .database = if (eligible) .{ .context = world, .open = openDatabase } else null,
        };
    }

    fn now(_: ?*anyopaque, _: Io) i64 {
        return 9;
    }

    fn openPort(context: ?*anyopaque, _: Io, label: []const u8, receiver: channel.Receiver) channel.TransportError!channel.Connection {
        const world: *Origin = @ptrCast(@alignCast(context orelse return error.ChannelUnavailable));
        if (!same(label, engine ++ "/sql")) return error.ChannelUnavailable;
        for (&world.ports) |*slot| {
            if (slot.* != null) continue;
            slot.* = .{ .world = world, .receiver = receiver };
            return .{ .context = slot, .post = post, .close = closePort };
        }
        return error.ChannelUnavailable;
    }

    fn post(context: ?*anyopaque, host_io: Io, frame: []const u8) channel.TransportError!void {
        const source: *?Port = @ptrCast(@alignCast(context orelse return error.ChannelUnavailable));
        const world = (source.* orelse return error.ChannelUnavailable).world;
        if (same(frame, "{\"_tag\":\"Ready\"}")) world.ready += 1;
        if (world.drop_tab_reply and world.dispatching and std.mem.startsWith(u8, frame, "{\"_tag\":\"Executed\",\"client\":\"tab\"")) return;
        for (&world.ports) |*slot| {
            if (slot == source) continue;
            const target = slot.* orelse continue;
            target.receiver.accept(target.receiver.context, frame);
        }
        if (!world.dispatching and std.mem.startsWith(u8, frame, "{\"_tag\":\"Execute\"")) {
            if (world.posted) |event| event.set(host_io);
            if (world.route) |service| {
                world.dispatching = true;
                defer world.dispatching = false;
                _ = service.poll() catch return error.ChannelUnavailable;
                if (world.replacement) |next| {
                    world.replacement = null;
                    world.drop_tab_reply = false;
                    const election = world.keys[0].current orelse return error.ChannelUnavailable;
                    world.tickets[election].lost = true;
                    world.keys[0].current = null;
                    _ = service.poll() catch return error.ChannelUnavailable;
                    _ = next.poll() catch return error.ChannelUnavailable;
                    world.route = next;
                }
            }
        }
    }

    fn closePort(context: ?*anyopaque, _: Io) void {
        const slot: *?Port = @ptrCast(@alignCast(context orelse return));
        slot.* = null;
    }

    fn lock(context: ?*anyopaque, _: Io, name: []const u8, mode: locks.Mode) locks.HostError!?locks.Ticket {
        const world: *Origin = @ptrCast(@alignCast(context orelse return error.LockManagerUnavailable));
        for (&world.keys, 0..) |*key, idx| {
            if (!same(key.name, name)) continue;
            if (mode != .if_available) return error.LockManagerRefused;
            if (key.current != null) return null;
            if (world.issued == world.tickets.len) return error.LockManagerUnavailable;
            const id = world.issued;
            world.issued += 1;
            world.tickets[id] = .{ .world = world, .key = idx, .id = id };
            key.current = id;
            return .{ .context = &world.tickets[id], .await_lost = awaitLost, .poll_lost = pollLost, .release = release };
        }
        return error.LockManagerRefused;
    }

    fn held(world: *const Origin, name: []const u8) bool {
        for (world.keys) |key| if (same(name, key.name)) return key.current != null;
        return false;
    }

    fn awaitLost(_: ?*anyopaque, _: Io) Io.Cancelable!void {
        return error.Canceled;
    }

    fn pollLost(context: ?*anyopaque) bool {
        const token: *const Ticket = @ptrCast(@alignCast(context orelse return true));
        return token.lost;
    }

    fn release(context: ?*anyopaque, _: Io) void {
        const token: *Ticket = @ptrCast(@alignCast(context orelse return));
        const slot = &token.world.keys[token.key];
        if (slot.current == token.id) slot.current = null;
    }

    fn openDatabase(context: ?*anyopaque, _: Allocator, host_io: Io, name: []const u8, filename: []const u8, deadline: Io.Clock.Timestamp) runtime.DatabaseError!runtime.Database {
        const world: *Origin = @ptrCast(@alignCast(context orelse return error.DatabaseUnavailable));
        if (!same(name, engine) or !same(filename, "app.db") or !world.held(engine)) return error.DatabaseUnavailable;
        if (deadline.durationFromNow(host_io).raw.nanoseconds <= 0) return error.LeaderTimeout;
        if (world.sql.leased) return error.DatabaseBusy;
        world.sql.leased = true;
        world.opens += 1;
        const sql = &world.sql;
        return .{ .context = world, .sql = sql.service(), .close = closeDatabase };
    }

    fn closeDatabase(context: ?*anyopaque, _: Io) void {
        const world: *Origin = @ptrCast(@alignCast(context orelse return));
        world.sql.leased = false;
        world.sql.open = false;
        world.closes += 1;
    }
};

const Record = struct { opened: ?i64 = null, reply: ?i64 = null };
const App = struct {
    leased: bool = false,
    open: bool = false,
    committed: i64 = 0,
    current: i64 = 0,
    records: [clients.len]Record = @splat(.{}),
    staged: [clients.len]Record = @splat(.{}),

    fn service(app: *App) guard.Port {
        return .{ .context = app, .connection = .{ .context = app, .vtable = &.{ .control = control, .execute = execute }, .dialect = .sqlite }, .autocommit = auto, .statement = statement };
    }

    fn auto(context: *anyopaque) bool {
        const app: *const App = @ptrCast(@alignCast(context));
        return !app.open;
    }

    fn control(context: *anyopaque, _: Io, command: db.Command) db.DatabaseError!void {
        const app: *App = @ptrCast(@alignCast(context));
        if (!app.leased) return error.DatabaseIo;
        switch (command) {
            .begin => {
                if (app.open) return error.InvalidTransaction;
                app.open = true;
                app.current = app.committed;
                app.staged = app.records;
            },
            .commit => {
                if (!app.open) return error.InvalidTransaction;
                app.open = false;
                app.committed = app.current;
                app.records = app.staged;
            },
            .rollback => app.open = false,
            else => return error.InvalidTransaction,
        }
    }

    fn execute(context: *anyopaque, _: Allocator, _: Io, sql: []const u8, args: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
        const app: *App = @ptrCast(@alignCast(context));
        if (!app.leased) return error.DatabaseIo;
        if (std.mem.startsWith(u8, sql, "CREATE TABLE")) return 0;
        if (std.mem.startsWith(u8, sql, "SELECT opened")) {
            if (app.open) return error.InvalidTransaction;
            const idx = tabIndex(args[0].text) orelse return error.InvalidStatement;
            if (app.records[idx].opened) |opened| {
                const rows: db.Value = if (app.records[idx].reply == args[1].integer) .{ .text = "[{\"n\":1}]" } else .null;
                const selected = sink orelse return error.InvalidStatement;
                try selected.row(selected.context, &.{ .{ .name = "opened", .value = .{ .integer = opened } }, .{ .name = "rows", .value = rows } });
            }
            return 0;
        }
        if (std.mem.startsWith(u8, sql, "SELECT client")) {
            for (clients, app.records) |name, saved| {
                if (saved.opened == null or std.mem.order(u8, name, args[0].text) != .gt) continue;
                const selected = sink orelse return error.InvalidStatement;
                try selected.row(selected.context, &.{.{ .name = "client", .value = .{ .text = name } }});
                break;
            }
            return 0;
        }
        if (!app.open) return error.InvalidTransaction;
        const idx = tabIndex(args[0].text) orelse return error.InvalidStatement;
        if (std.mem.startsWith(u8, sql, "INSERT OR REPLACE INTO main.shared_sqlite_commits")) {
            app.staged[idx].opened = args[1].integer;
        } else if (std.mem.startsWith(u8, sql, "INSERT OR REPLACE INTO main.shared_sqlite_replies")) {
            app.staged[idx].reply = args[1].integer;
        } else if (std.mem.startsWith(u8, sql, "DELETE FROM main.shared_sqlite_commits")) {
            app.staged[idx].opened = null;
        } else if (std.mem.startsWith(u8, sql, "DELETE FROM main.shared_sqlite_replies")) {
            app.staged[idx].reply = null;
        } else return error.InvalidStatement;
        return 1;
    }

    fn statement(context: *anyopaque, _: Allocator, _: Io, mode: guard.Mode, sql: []const u8, _: []const db.Value, sink: db.RowSink) guard.Error!void {
        const app: *App = @ptrCast(@alignCast(context));
        if (!app.leased) return error.DatabaseIo;
        const value = value: {
            if (same(sql, "SELECT 1")) break :value 1;
            if (same(sql, "SELECT n")) break :value if (app.open) app.current else app.committed;
            if (!same(sql, "INSERT fixture")) return error.InvalidStatement;
            if (mode == .read_only) return error.WriteRequired;
            if (!app.open) return error.InvalidTransaction;
            app.current += 1;
            break :value app.current;
        };
        try sink.row(sink.context, &.{.{ .name = "n", .value = .{ .integer = value } }});
    }
};

fn tabIndex(name: []const u8) ?usize {
    for (clients, 0..) |client, idx| if (same(name, client)) return idx;
    return null;
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
