//! Synthetic transcripts from the shared SQLite follower contract.
const std = @import("std");
const json = @import("../rpc/json.zig");
const sqlite = @import("shared_sqlite.zig");
const wire = @import("sql_wire.zig");
const tab = @import("tab_channel.zig");
const bridge = @import("shared_sqlite_tab.zig");
const locks = @import("web_lock.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const alloc = std.testing.allocator;
const io = std.testing.io;
const lost = ",\"error\":\"" ++ wire.transaction_lost ++ "\"}";
const undecided = ",\"error\":\"" ++ wire.transaction_undecided ++ "\"}";
const none = ",\"leader\":\"one\",\"open\":false,\"rows\":[]}";
const begin = ",\"leader\":\"one\",\"open\":true,\"opened\":0,\"rows\":[]}";

const Step = struct {
    sql: []const u8,
    suffix: []const u8,
    leader: ?[]const u8 = null,
    opened: ?u64 = null,
    failure: bool = false,
    batches: usize = 0,
    params: usize = 0,
};

const Script = struct {
    steps: []const Step,
    next: usize = 0,
    closed: usize = 0,

    fn service(script: *Script) sqlite.Exchange {
        return .{ .context = script, .request = request, .abandon = abandon };
    }

    fn request(context: ?*anyopaque, allocator: Allocator, _: Io, addr: wire.Address, frame: []const u8) sqlite.ExchangeError![]u8 {
        const script: *Script = @ptrCast(@alignCast(context orelse return error.InvalidSqlProtocol));
        if (script.closed != 0 or script.next >= script.steps.len or addr.id != script.next or !same(addr.client, "tab-id"))
            return error.InvalidSqlProtocol;
        const step = script.steps[script.next];
        script.next += 1;
        var parsed = json.parse(allocator, frame, .{}) catch return error.InvalidSqlProtocol;
        defer parsed.deinit();
        const obj = json.object(parsed.value) catch return error.InvalidSqlProtocol;
        const sql = json.field(obj, "sql") catch return error.InvalidSqlProtocol;
        const tx_leader = json.nullable(obj, "transaction") catch return error.InvalidSqlProtocol;
        const opened = if (obj.get("opened") != null) json.natur(obj, "opened") catch return error.InvalidSqlProtocol else null;
        const tag = json.field(obj, "_tag") catch return error.InvalidSqlProtocol;
        const id = json.natur(obj, "id") catch return error.InvalidSqlProtocol;
        const client = json.field(obj, "client") catch return error.InvalidSqlProtocol;
        const params = obj.get("params") orelse return error.InvalidSqlProtocol;
        if (!same(tag, "Execute") or !same(sql, step.sql) or !same(client, addr.client) or id != addr.id or opened != step.opened or
            (tx_leader == null) != (step.leader == null) or params != .array or params.array.items.len != step.params or
            (tx_leader != null and !same(tx_leader.?, step.leader.?))) return error.InvalidSqlProtocol;
        if (step.leader == null and (obj.get("transaction") == null or obj.get("transaction").? != .null)) return error.InvalidSqlProtocol;
        if (obj.get("batch")) |batch| {
            if (batch != .array or batch.array.items.len != step.batches) return error.InvalidSqlProtocol;
        } else if (step.batches != 0) return error.InvalidSqlProtocol;
        return std.fmt.allocPrint(allocator, "{{\"_tag\":\"{s}\",\"client\":\"tab-id\",\"id\":{d}{s}", .{
            if (step.failure) "Failed" else "Executed", addr.id, step.suffix,
        });
    }

    fn abandon(context: ?*anyopaque, _: Io) void {
        const script: *Script = @ptrCast(@alignCast(context orelse return));
        script.closed += 1;
    }
};

test "lost SQLite transaction compares the rows before retrying, then accepts a replacement's committed receipt" {
    var script: Script = .{ .steps = &.{
        .{ .sql = "BEGIN IMMEDIATE", .suffix = begin },
        .{ .sql = "SELECT a, b FROM fixture", .leader = "one", .opened = 0, .suffix = ",\"leader\":\"one\",\"open\":true,\"rows\":[{\"a\":1,\"b\":{\"blob\":[0,255]}}]}" },
        .{ .sql = "UPDATE fixture SET a=?", .leader = "one", .opened = 0, .params = 1, .suffix = lost, .failure = true },
        .{ .sql = "BEGIN IMMEDIATE", .suffix = ",\"leader\":\"two\",\"open\":true,\"opened\":3,\"rows\":[]}" },
        .{ .sql = "SELECT a, b FROM fixture", .leader = "two", .opened = 3, .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[{\"b\":{\"blob\":[0,255]},\"a\":1.0}]}" },
        .{ .sql = "UPDATE fixture SET a=?", .leader = "two", .opened = 3, .params = 1, .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "two", .opened = 3, .suffix = ",\"leader\":\"three\",\"open\":false,\"rows\":[]}" },
        .{ .sql = "SELECT a FROM fixture", .suffix = ",\"leader\":\"three\",\"open\":false,\"rows\":[{\"a\":2}]}" },
    } };
    var client = try sqlite.Client.init(alloc, io, script.service(), "tab-id", .{});
    defer client.deinit();
    try done(&client, "BEGIN IMMEDIATE");
    try done(&client, "SELECT a, b FROM fixture");
    var update = try client.execute(.{ .sql = "UPDATE fixture SET a=?", .params = &.{.{ .integer = 2 }} });
    defer update.deinit();
    try std.testing.expectEqual(.executed, std.meta.activeTag(update.reply));
    try done(&client, "COMMIT");
    var read = try client.execute(.{ .sql = "SELECT a FROM fixture" });
    defer read.deinit();
    try std.testing.expectEqual(@as(i64, 2), read.reply.executed.rows.array.items[0].object.get("a").?.integer);
    try std.testing.expectEqual(script.steps.len, script.next);
}

test "changed batch read rolls the replacement back before returning TransactionLost" {
    var script: Script = .{ .steps = &.{
        .{ .sql = "BEGIN", .suffix = begin },
        .{ .sql = wire.batch_sql, .leader = "one", .opened = 0, .batches = 2, .suffix = ",\"leader\":\"one\",\"open\":true,\"rows\":[],\"results\":[[{\"a\":1}],[]]}" },
        .{ .sql = "COMMIT", .leader = "one", .opened = 0, .suffix = lost, .failure = true },
        .{ .sql = "BEGIN", .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[]}" },
        .{ .sql = wire.batch_sql, .leader = "two", .opened = 3, .batches = 2, .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[],\"results\":[[{\"a\":5}],[]]}" },
        .{ .sql = "ROLLBACK", .leader = "two", .opened = 3, .suffix = ",\"leader\":\"two\",\"open\":false,\"rows\":[]}" },
        .{ .sql = "SELECT a FROM fixture", .suffix = ",\"leader\":\"two\",\"open\":false,\"rows\":[{\"a\":5}]}" },
    } };
    var client = try sqlite.Client.init(alloc, io, script.service(), "tab-id", .{});
    defer client.deinit();
    try done(&client, "BEGIN");
    var batch = try client.executeBatch(&.{ .{ .sql = "SELECT a FROM fixture" }, .{ .sql = "UPDATE fixture SET a=2" } });
    defer batch.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), batch.rows.items.len);
    try fails(&client, "COMMIT", wire.transaction_lost);
    try done(&client, "SELECT a FROM fixture");
    try std.testing.expectEqual(script.steps.len, script.next);
}

test "replay budget is shared across losses and receipt uncertainty never replays" {
    var script: Script = .{ .steps = &.{
        .{ .sql = "SELECT 1", .suffix = lost, .failure = true },
        .{ .sql = "BEGIN", .suffix = ",\"leader\":\"one\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "one", .opened = 1, .suffix = lost, .failure = true },
        .{ .sql = "BEGIN", .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "two", .opened = 3, .suffix = lost, .failure = true },
        .{ .sql = "BEGIN", .suffix = ",\"leader\":\"three\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "three", .opened = 5, .suffix = lost, .failure = true },
        .{ .sql = "BEGIN", .suffix = ",\"leader\":\"four\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "four", .opened = 7, .suffix = lost, .failure = true },
        .{ .sql = "BEGIN", .suffix = ",\"leader\":\"five\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "five", .opened = 9, .suffix = undecided, .failure = true },
        .{ .sql = "ROLLBACK", .leader = "five", .opened = 9, .suffix = lost, .failure = true },
    } };
    var client = try sqlite.Client.init(alloc, io, script.service(), "tab-id", .{});
    defer client.deinit();
    try fails(&client, "SELECT 1", wire.transaction_lost);
    try done(&client, "BEGIN");
    try fails(&client, "COMMIT", wire.transaction_lost);
    try done(&client, "BEGIN");
    try fails(&client, "COMMIT", wire.transaction_undecided);
    try fails(&client, "ROLLBACK", wire.transaction_lost);
    try std.testing.expectEqual(script.steps.len, script.next);
}

test "legacy leader handles inert batch marker and preserves SQLite failure details" {
    var script: Script = .{ .steps = &.{
        .{ .sql = wire.batch_sql, .suffix = none, .batches = 2 },
        .{ .sql = "SELECT 1 AS n", .suffix = ",\"leader\":\"one\",\"open\":false,\"rows\":[{\"n\":{\"integer\":\"9223372036854775807\"}}]}" },
        .{ .sql = "SELECT 2 AS n", .suffix = ",\"leader\":\"one\",\"open\":false,\"rows\":[{\"n\":2}]}" },
        .{ .sql = "SELECT missing FROM fixture", .suffix = ",\"error\":\"SqlError\",\"code\":1,\"message\":\"missing column\",\"open\":false}", .failure = true },
    } };
    var client = try sqlite.Client.init(alloc, io, script.service(), "tab-id", .{});
    defer client.deinit();
    var empty = try client.executeBatch(&.{});
    defer empty.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), empty.rows.items.len);
    var batch = try client.executeBatch(&.{ .{ .sql = "SELECT 1 AS n" }, .{ .sql = "SELECT 2 AS n" } });
    defer batch.deinit(alloc);
    try std.testing.expectEqualStrings("9223372036854775807", batch.rows.items[0].array.items[0].object.get("n").?.object.get("integer").?.string);
    try std.testing.expectEqual(@as(i64, 2), batch.rows.items[1].array.items[0].object.get("n").?.integer);
    var refused = try client.execute(.{ .sql = "SELECT missing FROM fixture" });
    defer refused.deinit();
    try std.testing.expectEqual(@as(?i64, 1), refused.reply.failed.code);
    try std.testing.expectEqualStrings("missing column", refused.reply.failed.message.?);
    try std.testing.expectEqual(script.steps.len, script.next);
}

test "legacy batch replay sends the inert marker to a newer leader without repeating its batch" {
    var script: Script = .{ .steps = &.{
        .{ .sql = "BEGIN", .suffix = begin },
        .{ .sql = wire.batch_sql, .leader = "one", .opened = 0, .batches = 1, .suffix = ",\"leader\":\"one\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "UPDATE fixture SET a=1", .leader = "one", .opened = 0, .suffix = ",\"leader\":\"one\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "one", .opened = 0, .suffix = lost, .failure = true },
        .{ .sql = "BEGIN", .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[]}" },
        .{ .sql = wire.batch_sql, .leader = "two", .opened = 4, .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "UPDATE fixture SET a=1", .leader = "two", .opened = 4, .suffix = ",\"leader\":\"two\",\"open\":true,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "two", .opened = 4, .suffix = ",\"leader\":\"two\",\"open\":false,\"rows\":[]}" },
    } };
    var client = try sqlite.Client.init(alloc, io, script.service(), "tab-id", .{});
    defer client.deinit();
    try done(&client, "BEGIN");
    var batch = try client.executeBatch(&.{.{ .sql = "UPDATE fixture SET a=1" }});
    defer batch.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), batch.rows.items.len);
    try done(&client, "COMMIT");
    try std.testing.expectEqual(script.steps.len, script.next);
}

test "a changed transaction opener is retained for receipt lookup and frame refusal sends nothing" {
    var script: Script = .{ .steps = &.{
        .{ .sql = "BEGIN", .suffix = begin },
        .{ .sql = "ROLLBACK; BEGIN", .leader = "one", .opened = 0, .suffix = ",\"leader\":\"one\",\"open\":true,\"opened\":1,\"rows\":[]}" },
        .{ .sql = "COMMIT", .leader = "one", .opened = 1, .suffix = ",\"leader\":\"two\",\"open\":false,\"rows\":[]}" },
    } };
    var client = try sqlite.Client.init(alloc, io, script.service(), "tab-id", .{ .frame_bytes = 256 });
    defer client.deinit();
    const oversized: [257]u8 = @splat('x');
    try std.testing.expectError(error.SqlFrameTooLarge, client.execute(.{ .sql = &oversized }));
    try std.testing.expectEqual(@as(usize, 0), script.next);
    try done(&client, "BEGIN");
    try done(&client, "ROLLBACK; BEGIN");
    try done(&client, "COMMIT");
    try std.testing.expectEqual(script.steps.len, script.next);
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn done(client: *sqlite.Client, sql: []const u8) !void {
    var reply = try client.execute(.{ .sql = sql });
    defer reply.deinit();
    try std.testing.expectEqual(.executed, std.meta.activeTag(reply.reply));
}

fn fails(client: *sqlite.Client, sql: []const u8, name: []const u8) !void {
    var reply = try client.execute(.{ .sql = sql });
    defer reply.deinit();
    try std.testing.expectEqualStrings(name, reply.reply.failed.tag);
}

test "tab channel resends exactly the pending request on Ready, excludes other clients and releases liveness" {
    var bus: Broadcast = .{};
    defer alloc.free(bus.posted);
    var link = try bridge.Link.open(alloc, io, .{ .context = &bus, .open = Broadcast.open }, .{
        .io = io,
        .manager = .{ .context = &bus, .request = Broadcast.lock },
    }, "fixture", "tab-id", .{ .capacity = 8 }, null);
    defer link.deinit();
    var client = try sqlite.Client.init(alloc, io, link.service(), "tab-id", .{});
    defer client.deinit();
    try std.testing.expect(bus.held);
    const exchange = link.service();
    try std.testing.expectError(error.InvalidSqlProtocol, exchange.request(exchange.context, alloc, io, .{ .client = "tab-id", .id = 0 }, "{\"_tag\":\"Execute\",\"client\":\"other-tab\",\"id\":0}"));
    try done(&client, "SELECT 1");
    try std.testing.expectEqual(@as(usize, 2), bus.posts);
    link.stop();
    try std.testing.expectError(error.TransportUnavailable, client.execute(.{ .sql = "SELECT 2" }));
    try std.testing.expectEqual(@as(usize, 2), bus.posts);
    try std.testing.expect(!bus.held);
    try std.testing.expectError(error.ClientClosed, client.execute(.{ .sql = "SELECT 3" }));
}

const Broadcast = struct {
    posted: []u8 = &.{},
    receiver: ?tab.Receiver = null,
    held: bool = false,
    posts: usize = 0,

    fn open(context: ?*anyopaque, _: Io, label: []const u8, receiver: tab.Receiver) tab.TransportError!tab.Connection {
        const bus: *Broadcast = @ptrCast(@alignCast(context orelse return error.ChannelUnavailable));
        if (!same(label, "fixture/sql")) return error.ChannelUnavailable;
        bus.receiver = receiver;
        return .{ .context = bus, .post = post, .close = close };
    }

    fn post(context: ?*anyopaque, _: Io, frame: []const u8) tab.TransportError!void {
        const bus: *Broadcast = @ptrCast(@alignCast(context orelse return error.ChannelUnavailable));
        const receiver = bus.receiver orelse return error.ChannelUnavailable;
        bus.posts += 1;
        if (bus.posts == 1) {
            bus.posted = try alloc.dupe(u8, frame);
            receiver.accept(receiver.context, "{\"_tag\":\"Executed\",\"client\":\"stranger\",\"id\":0,\"leader\":\"one\",\"open\":false,\"rows\":[]}");
            receiver.accept(receiver.context, "{\"_tag\":\"Ready\"}");
            return;
        }
        if (bus.posts == 2) {
            if (!same(bus.posted, frame)) return error.ChannelUnavailable;
            receiver.accept(receiver.context, "{\"_tag\":\"Executed\",\"client\":\"tab-id\",\"id\":0,\"leader\":\"two\",\"open\":false,\"rows\":[{\"n\":1}]}");
        }
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const bus: *Broadcast = @ptrCast(@alignCast(context orelse return));
        bus.receiver = null;
    }

    fn lock(context: ?*anyopaque, _: Io, name: []const u8, mode: locks.Mode) locks.HostError!?locks.Ticket {
        const bus: *Broadcast = @ptrCast(@alignCast(context orelse return error.LockManagerUnavailable));
        if (!same(name, "fixture/sql/tab-id") or mode != .wait or bus.held) return error.LockManagerRefused;
        bus.held = true;
        return .{ .context = bus, .await_lost = lostLock, .release = release };
    }

    fn lostLock(_: ?*anyopaque, _: Io) Io.Cancelable!void {
        return error.Canceled;
    }

    fn release(context: ?*anyopaque, _: Io) void {
        const bus: *Broadcast = @ptrCast(@alignCast(context orelse return));
        bus.held = false;
    }
};
