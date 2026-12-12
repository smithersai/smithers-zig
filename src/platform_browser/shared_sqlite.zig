//! Scoped follower for the shared SQLite leader and its transaction receipts.
const std = @import("std");
const canonical = @import("../canonical.zig");
const wire = @import("sql_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Statement = wire.Statement;
pub const filename = "app.db";
pub const max_recoveries: u8 = 3;

pub const ExchangeError = Allocator.Error || Io.Cancelable || error{ TransportUnavailable, TabChannelOverflow, InvalidSqlProtocol, SqlFrameTooLarge, LeaderTimeout };
pub const Error = ExchangeError || error{ ClientClosed, RequestIdExhausted, InvalidConfiguration };

pub const Exchange = struct {
    context: ?*anyopaque,
    /// Accept one encoded request. Return caller-owned bytes for its reply.
    /// A host may resend this exact frame to a replacement leader on Ready.
    request: *const fn (?*anyopaque, Allocator, Io, wire.Address, []const u8) ExchangeError![]u8,
    /// End the client's answerable scope, letting the leader abandon its
    /// transaction. The call must be idempotent.
    abandon: *const fn (?*anyopaque, Io) void,
};

pub const Limits = struct {
    frame_bytes: usize = 1024 * 1024,
    replay_bytes: usize = 8 * 1024 * 1024,
    replay_requests: usize = 256,
};

const Recorded = struct { query: []u8, rows: []u8 };
const Transaction = struct {
    leader: []u8,
    opened: u64,
    replayable: bool = true,
    bytes: usize = 0,
    transcript: std.ArrayList(Recorded) = .empty,

    fn forget(tx: *Transaction, allocator: Allocator) void {
        for (tx.transcript.items) |record| {
            allocator.free(record.query);
            allocator.free(record.rows);
        }
        tx.transcript.deinit(allocator);
        tx.transcript = .empty;
        tx.bytes = 0;
        tx.replayable = false;
    }

    fn deinit(tx: *Transaction, allocator: Allocator) void {
        tx.forget(allocator);
        allocator.free(tx.leader);
        tx.* = undefined;
    }
};

pub const BatchReply = union(enum) {
    failed: wire.Message,
    rows: struct {
        items: []const wire.Json,
        messages: []wire.Message = &.{},
        owned_items: bool = false,
    },

    pub fn deinit(reply: *BatchReply, allocator: Allocator) void {
        switch (reply.*) {
            .failed => |*message| message.deinit(),
            .rows => |rows| {
                for (rows.messages) |*message| message.deinit();
                allocator.free(rows.messages);
                if (rows.owned_items) allocator.free(rows.items);
            },
        }
        reply.* = undefined;
    }
};

pub const Client = struct {
    allocator: Allocator,
    io: Io,
    exchange: Exchange,
    id: []u8,
    limits: Limits,
    gate: Io.Mutex = .init,
    next: u64 = 0,
    transaction: ?Transaction = null,
    closed: bool = false,

    /// The host supplies a fresh client ID and one per-tab exchange.
    pub fn init(allocator: Allocator, io: Io, exchange: Exchange, client_id: []const u8, limits: Limits) Error!Client {
        if (!wire.validName(client_id) or limits.frame_bytes < 256 or limits.frame_bytes > 16 * 1024 * 1024 or
            limits.replay_requests > 4096 or limits.replay_bytes > 64 * 1024 * 1024) return error.InvalidConfiguration;
        return .{ .allocator = allocator, .io = io, .exchange = exchange, .id = try allocator.dupe(u8, client_id), .limits = limits };
    }

    /// Join callers before releasing the client. The underlying tab can be
    /// stopped separately to break an unanswered exchange.
    pub fn deinit(client: *Client) void {
        client.abandon();
        client.allocator.free(client.id);
        client.* = undefined;
    }

    /// Release the answerable scope after the transport has stopped and
    /// callers have joined, while keeping the client value available to deinit.
    pub fn disconnect(client: *Client) void {
        client.gate.lockUncancelable(client.io);
        defer client.gate.unlock(client.io);
        client.abandon();
    }

    /// A reply owns its parsed data. A Failed reply retains the upstream
    /// failure tag and optional SQLite code and message.
    pub fn execute(client: *Client, statement: Statement) Error!wire.Message {
        try client.gate.lock(client.io);
        defer client.gate.unlock(client.io);
        try client.io.checkCancel();
        var budget: u8 = max_recoveries;
        var result = try client.run(.{ .sql = statement.sql, .params = statement.params }, &budget);
        errdefer result.deinit();
        try client.io.checkCancel();
        return result;
    }

    pub fn executeBatch(client: *Client, statements: []const Statement) Error!BatchReply {
        if (statements.len == 0) return .{ .rows = .{ .items = &.{} } };
        try client.gate.lock(client.io);
        defer client.gate.unlock(client.io);
        try client.io.checkCancel();
        var result = try client.runBatch(statements);
        errdefer result.deinit(client.allocator);
        try client.io.checkCancel();
        return result;
    }

    fn runBatch(client: *Client, statements: []const Statement) Error!BatchReply {
        const allocator = client.allocator;
        var budget: u8 = max_recoveries;
        var answer = try client.run(.{ .sql = wire.batch_sql, .batch = statements }, &budget);
        if (answer.reply == .failed) return .{ .failed = answer };
        if (answer.reply.executed.results) |groups| {
            errdefer answer.deinit();
            const messages = try allocator.alloc(wire.Message, 1);
            messages[0] = answer;
            return .{ .rows = .{ .items = groups.array.items, .messages = messages } };
        }
        const inert = answer.reply.executed.rows.array.items.len == 0;
        answer.deinit();
        if (!inert) {
            client.abandon();
            return error.InvalidSqlProtocol;
        }

        // Older leaders execute only the SQL placeholder. It changes no data.
        const messages = try allocator.alloc(wire.Message, statements.len);
        errdefer allocator.free(messages);
        const groups = try allocator.alloc(wire.Json, statements.len);
        errdefer allocator.free(groups);
        var filled: usize = 0;
        errdefer for (messages[0..filled]) |*message| message.deinit();
        for (statements) |statement| {
            budget = max_recoveries;
            const reply = try client.run(.{ .sql = statement.sql, .params = statement.params }, &budget);
            if (reply.reply == .failed) {
                for (messages[0..filled]) |*message| message.deinit();
                allocator.free(groups);
                allocator.free(messages);
                return .{ .failed = reply };
            }
            messages[filled] = reply;
            groups[filled] = reply.reply.executed.rows;
            filled += 1;
        }
        return .{ .rows = .{ .items = groups, .messages = messages, .owned_items = true } };
    }

    fn run(client: *Client, query: wire.Query, budget: *u8) Error!wire.Message {
        var reply = try client.send(query);
        errdefer reply.deinit();
        switch (reply.reply) {
            .ready => return error.InvalidSqlProtocol,
            .executed => |answer| {
                if (!answer.open) {
                    client.clear();
                } else {
                    try client.opened(answer.leader, answer.opened, answer.address.id);
                    const ran: wire.Query = if (query.batch != null and answer.results == null)
                        .{ .sql = wire.batch_sql }
                    else
                        query;
                    client.record(ran, answer);
                }
                return reply;
            },
            .failed => |failure| {
                if (!std.mem.eql(u8, failure.tag, wire.transaction_lost)) {
                    if (failure.open == false) client.clear();
                    if (failure.open == true) {
                        if (failure.leader) |leader| {
                            try client.opened(leader, failure.opened, failure.address.id);
                        } else if (client.transaction == null) {
                            client.abandon();
                        }
                    }
                    if (client.transaction) |*tx| tx.forget(client.allocator);
                    return reply;
                }
            },
        }

        var prior = client.transaction orelse return reply;
        client.transaction = null;
        defer prior.deinit(client.allocator);
        if (!prior.replayable or budget.* == 0) return reply;
        budget.* -= 1;
        if (!try client.replay(prior.transcript.items, budget)) return reply;
        const resumed = try client.run(query, budget);
        reply.deinit();
        return resumed;
    }

    fn replay(client: *Client, transcript: []const Recorded, budget: *u8) Error!bool {
        for (transcript) |entry| {
            var query = std.json.parseFromSlice(wire.Query, client.allocator, entry.query, .{}) catch |err| {
                client.rollback();
                return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidSqlProtocol;
            };
            defer query.deinit();
            var repeated = client.run(query.value, budget) catch |err| {
                client.rollback();
                return err;
            };
            defer repeated.deinit();
            if (repeated.reply != .executed or client.transaction == null) {
                client.rollback();
                return false;
            }
            const readback = compareBytes(client.allocator, repeated.reply.executed) catch |err| {
                client.rollback();
                return err;
            };
            defer client.allocator.free(readback);
            if (!std.mem.eql(u8, entry.rows, readback)) {
                client.rollback();
                return false;
            }
        }
        return client.transaction != null;
    }

    fn rollback(client: *Client) void {
        if (client.transaction == null) return;
        var cleanup = client.send(.{ .sql = "ROLLBACK" }) catch {
            client.abandon();
            return;
        };
        defer cleanup.deinit();
        const ended = switch (cleanup.reply) {
            .ready => false,
            .executed => |answer| !answer.open,
            .failed => |failure| failure.open == false or std.mem.eql(u8, failure.tag, wire.transaction_lost),
        };
        if (ended) client.clear() else client.abandon();
    }

    fn send(client: *Client, query: wire.Query) Error!wire.Message {
        if (client.closed) return error.ClientClosed;
        const id = client.next;
        if (id > wire.max_id) return error.RequestIdExhausted;
        const transaction = client.transaction;
        const frame = try wire.encode(client.allocator, .{
            .client = client.id,
            .id = id,
            .sql = query.sql,
            .params = query.params,
            .batch = query.batch,
            .transaction = if (transaction) |tx| tx.leader else null,
            .opened = if (transaction) |tx| tx.opened else null,
        }, client.limits.frame_bytes);
        defer client.allocator.free(frame);
        client.next += 1;

        // Once sent, the tab still has to consume its reply and update its
        // transaction state. Closing the exchange can interrupt that wait.
        const protection = client.io.swapCancelProtection(.blocked);
        defer _ = client.io.swapCancelProtection(protection);
        const exchange = client.exchange;
        const bytes = exchange.request(exchange.context, client.allocator, client.io, .{ .client = client.id, .id = id }, frame) catch |err| {
            client.abandon();
            return err;
        };
        defer client.allocator.free(bytes);
        var message = wire.decode(client.allocator, bytes, client.limits.frame_bytes) catch |err| {
            client.abandon();
            return err;
        };
        errdefer message.deinit();
        const address = message.reply.addressed();
        if (address == null or address.?.id != id or !std.mem.eql(u8, address.?.client, client.id)) {
            client.abandon();
            return error.InvalidSqlProtocol;
        }
        if (message.reply == .executed) {
            if (message.reply.executed.results) |groups| {
                if (query.batch == null or query.batch.?.len != groups.array.items.len or message.reply.executed.rows.array.items.len != 0) {
                    client.abandon();
                    return error.InvalidSqlProtocol;
                }
            }
        }
        return message;
    }

    fn opened(client: *Client, leader: []const u8, identified: ?u64, id: u64) Error!void {
        if (client.transaction) |*tx| {
            if (!std.mem.eql(u8, tx.leader, leader)) {
                client.abandon();
                return error.InvalidSqlProtocol;
            }
            if (identified) |opened_id| {
                if (opened_id < tx.opened) {
                    client.abandon();
                    return error.InvalidSqlProtocol;
                }
                // The request crossed a transaction boundary. Retain its
                // authoritative opener for a receipt, and forego replay of
                // statements that may already have committed.
                if (opened_id != tx.opened) tx.forget(client.allocator);
                tx.opened = opened_id;
            }
            return;
        }
        const owned = client.allocator.dupe(u8, leader) catch |err| {
            client.abandon();
            return err;
        };
        client.transaction = .{ .leader = owned, .opened = identified orelse id, .replayable = identified == null or identified == id };
    }

    fn record(client: *Client, query: wire.Query, answer: wire.Answer) void {
        const tx = client.transaction orelse return;
        if (!tx.replayable) return;
        // Capture failure leaves this attempt usable on its current leader.
        // Its transcript is unavailable for replay after a subsequent loss.
        client.capture(query, answer) catch {
            if (client.transaction) |*open| open.forget(client.allocator);
        };
    }

    fn capture(client: *Client, query: wire.Query, answer: wire.Answer) Error!void {
        const tx = &client.transaction.?;
        if (tx.transcript.items.len == client.limits.replay_requests) return error.SqlFrameTooLarge;
        const allocator = client.allocator;
        const request = try std.json.Stringify.valueAlloc(allocator, query, .{ .emit_null_optional_fields = false });
        errdefer allocator.free(request);
        const witness = try compareBytes(allocator, answer);
        errdefer allocator.free(witness);
        const added = request.len +| witness.len;
        if (added > client.limits.replay_bytes - tx.bytes) return error.SqlFrameTooLarge;
        try tx.transcript.append(allocator, .{ .query = request, .rows = witness });
        tx.bytes += added;
    }

    fn clear(client: *Client) void {
        if (client.transaction) |*tx| tx.deinit(client.allocator);
        client.transaction = null;
    }

    fn abandon(client: *Client) void {
        if (client.closed) return;
        client.closed = true;
        client.clear();
        client.exchange.abandon(client.exchange.context, client.io);
    }
};

fn compareBytes(allocator: Allocator, answer: wire.Answer) Error![]u8 {
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    canonical.write(allocator, &output.writer, answer.rows) catch |err| return writeError(err);
    if (answer.results) |results| {
        output.writer.writeByte('\n') catch return error.OutOfMemory;
        canonical.write(allocator, &output.writer, results) catch |err| return writeError(err);
    }
    return output.toOwnedSlice();
}

fn writeError(err: canonical.CanonicalError) Error {
    return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        else => error.InvalidSqlProtocol,
    };
}
