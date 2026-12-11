//! Hosted shard sequencer over an injected SQLite transaction service.
const std = @import("std");
const db = @import("../database.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const protocol = @import("shard_protocol.zig");

const Allocator = std.mem.Allocator;
pub const Error = db.DatabaseError || canonical.CanonicalError || crypto.DigestError || error{ InvalidPayload, WrongShard, OutOfRange };
pub const Decision = union(enum) { accepted: []const protocol.Json, refused: []const u8 };
pub const Decider = struct {
    context: ?*const anyopaque = null,
    decide: *const fn (?*const anyopaque, View, Head, protocol.Command) db.DatabaseError!Decision,
};
pub const Head = struct { epoch: u64, head: u64, floor: u64, snapshot: protocol.Json };
const Receipt = struct { hash: [64]u8, epoch: u64, seq: ?u64, reason: ?[]const u8 };

const tables = [_][]const u8{
    "CREATE TABLE IF NOT EXISTS shard_head (shard TEXT PRIMARY KEY, epoch INTEGER NOT NULL, head INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS shard_snapshot (shard TEXT PRIMARY KEY, floor INTEGER NOT NULL, state TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS shard_entries (shard TEXT NOT NULL, seq INTEGER NOT NULL, epoch INTEGER NOT NULL, " ++
        "origin_node TEXT NOT NULL, command_id TEXT NOT NULL, stream TEXT NOT NULL, events TEXT NOT NULL, " ++
        "PRIMARY KEY (shard, seq), UNIQUE (shard, origin_node, command_id))",
    "CREATE TABLE IF NOT EXISTS shard_receipts (shard TEXT NOT NULL, origin_node TEXT NOT NULL, command_id TEXT NOT NULL, " ++
        "hash TEXT NOT NULL, epoch INTEGER NOT NULL, seq INTEGER, reason TEXT, PRIMARY KEY (shard, origin_node, command_id))",
};

pub const Shard = struct {
    id: []const u8,
    writer: *db.DurableWriter,
    digest: crypto.Digest,
    decider: ?Decider = null,

    pub fn initialize(shard: Shard) db.DatabaseError!void {
        if (shard.writer.client.dialect != .sqlite) return error.UnsupportedBackend;
        const Table = struct {
            name: []const u8,
            fn install(context: ?*anyopaque, transaction: *db.Transaction) db.DatabaseError!void {
                const table: *const @This() = @ptrCast(@alignCast(context.?));
                const name = table.name;
                for (tables) |statement| _ = try transaction.execute(statement, &.{}, null);
                if (name.len == 0) {
                    const view: View = .{ .tx = transaction, .arena = transaction.writer.allocator, .shard = name };
                    try view.assertHeadExists();
                    return;
                }
                _ = try transaction.execute("INSERT OR IGNORE INTO shard_head (shard, epoch, head) VALUES (?1, 0, 0)", &.{.{ .text = name }}, null);
            }
        };
        if (!std.unicode.utf8ValidateSlice(shard.id)) return error.InvalidStatement;
        var table: Table = .{ .name = shard.id };
        try shard.writer.write(.{ .context = &table, .run = Table.install });
    }

    pub fn head(shard: Shard, arena: *std.heap.ArenaAllocator) Error!protocol.Position {
        const result = try shard.readHead(arena);
        return shard.position(result.epoch, result.head);
    }

    /// The result borrows `arena`. An empty snapshot means a replay from zero.
    pub fn snapshot(shard: Shard, arena: *std.heap.ArenaAllocator, requested: []const u8) Error!protocol.Snapshot {
        if (!std.mem.eql(u8, shard.id, requested)) return error.WrongShard;
        const result = try shard.readHead(arena);
        return .{ .position = shard.position(result.epoch, result.floor), .state = result.snapshot };
    }

    fn readHead(shard: Shard, arena: *std.heap.ArenaAllocator) db.DatabaseError!Head {
        const Read = struct {
            id: []const u8,
            arena: Allocator,
            value: Head = undefined,
            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const read: *@This() = @ptrCast(@alignCast(context.?));
                const view: View = .{ .tx = tx, .arena = read.arena, .shard = read.id };
                read.value = try view.head();
            }
        };
        var read: Read = .{ .id = shard.id, .arena = arena.allocator() };
        try shard.writer.write(.{ .context = &read, .run = Read.run });
        return read.value;
    }

    /// A successful response borrows the request identity and `arena`.
    pub fn submit(shard: Shard, arena: *std.heap.ArenaAllocator, request: protocol.Submit) Error!protocol.SubmitResult {
        if (!std.mem.eql(u8, shard.id, request.shard)) return error.WrongShard;
        try request.validate();
        const fingerprint = try request.command.hash(arena.allocator(), shard.digest);
        const Pending = struct {
            owner: Shard,
            request: protocol.Submit,
            fingerprint: [64]u8,
            arena: Allocator,
            value: protocol.SubmitResult = undefined,
            exhausted: bool = false,

            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const call: *@This() = @ptrCast(@alignCast(context.?));
                var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
                defer scratch.deinit();
                const owner = call.owner;
                const view: View = .{ .tx = tx, .arena = scratch.allocator(), .shard = owner.id };
                const current = try view.head();
                const command = call.request.command;
                if (current.epoch != call.request.epoch) {
                    call.value = .{ .StaleEpoch = .{ .key = command.key, .shard = owner.id, .epoch = current.epoch } };
                    return;
                }
                if (try view.receipt(command.key)) |prior| {
                    const known = if (prior.seq) |seq| owner.position(prior.epoch, seq) else null;
                    if (!std.mem.eql(u8, &prior.hash, &call.fingerprint)) {
                        call.value = .{ .IdempotencyConflict = .{ .key = command.key, .shard = owner.id, .position = known } };
                    } else if (known) |previous| {
                        call.value = .{ .Duplicate = .{ .key = command.key, .position = previous } };
                    } else {
                        const reason = try call.arena.dupe(u8, prior.reason orelse return error.Schema);
                        call.value = .{ .Refused = .{ .key = command.key, .shard = owner.id, .reason = reason } };
                    }
                    return;
                }
                const default_events = [_]protocol.Json{command.payload};
                const verdict = if (owner.decider) |choose|
                    try choose.decide(choose.context, view, current, command)
                else
                    Decision{ .accepted = &default_events };
                switch (verdict) {
                    .refused => |reason| {
                        try view.putReceipt(command.key, .{ .hash = call.fingerprint, .epoch = current.epoch, .seq = null, .reason = reason });
                        call.value = .{ .Refused = .{ .key = command.key, .shard = owner.id, .reason = try call.arena.dupe(u8, reason) } };
                    },
                    .accepted => |events| {
                        if (current.head >= protocol.max_safe_integer) {
                            call.exhausted = true;
                            return error.InvalidTransaction;
                        }
                        const seq = current.head + 1;
                        try view.append(.{ .seq = seq, .epoch = current.epoch, .key = command.key, .stream = command.stream, .events = events });
                        try view.putReceipt(command.key, .{ .hash = call.fingerprint, .epoch = current.epoch, .seq = seq, .reason = null });
                        try view.setPosition(current.epoch, seq);
                        call.value = .{ .Accepted = .{ .key = command.key, .position = owner.position(current.epoch, seq) } };
                    },
                }
            }
        };
        var call: Pending = .{ .owner = shard, .request = request, .fingerprint = fingerprint, .arena = arena.allocator() };
        shard.writer.write(.{ .context = &call, .run = Pending.run }) catch |err| {
            if (err == error.InvalidTransaction and call.exhausted) return error.OutOfRange;
            return err;
        };
        return call.value;
    }

    pub fn pull(shard: Shard, arena: *std.heap.ArenaAllocator, request: protocol.Pull) Error!protocol.PullResult {
        if (!std.mem.eql(u8, shard.id, request.shard)) return error.WrongShard;
        try request.validate();
        const Read = struct {
            request: protocol.Pull,
            arena: Allocator,
            result: protocol.PullResult = undefined,
            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const read: *@This() = @ptrCast(@alignCast(context.?));
                const query = read.request;
                const view: View = .{ .tx = tx, .arena = read.arena, .shard = query.shard };
                const current = try view.head();
                if (query.epoch != current.epoch or query.after < current.floor or query.after > current.head) {
                    read.result = .{ .Resync = .{ .shard = query.shard, .epoch = current.epoch, .snapshotSeq = current.floor } };
                    return;
                }
                const through = @min(query.after + query.limit, current.head);
                const page = try view.entries(query.after, through - query.after);
                if (page.len != through - query.after) return error.Schema;
                read.result = .{ .Page = .{
                    .shard = query.shard,
                    .epoch = current.epoch,
                    .entries = page,
                    .through = through,
                    .head = current.head,
                    .done = through == current.head,
                } };
            }
        };
        var read: Read = .{ .request = request, .arena = arena.allocator() };
        try shard.writer.write(.{ .context = &read, .run = Read.run });
        return read.result;
    }

    pub fn compact(shard: Shard, seq: u64, state: protocol.Json) Error!protocol.Position {
        const data = try canonical.serialize(shard.writer.allocator, state);
        defer shard.writer.allocator.free(data);
        return shard.update(.{ .compact = .{ .seq = seq, .bytes = data, .empty = state == .null } });
    }

    pub fn advanceEpoch(shard: Shard) Error!protocol.Position {
        return shard.update(.advance);
    }

    const Update = union(enum) { advance, compact: struct { seq: u64, bytes: []const u8, empty: bool } };
    fn update(shard: Shard, action: Update) Error!protocol.Position {
        const Pending = struct {
            id: []const u8,
            action: Update,
            result: ?protocol.Position = null,
            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const call: *@This() = @ptrCast(@alignCast(context.?));
                var scratch: std.heap.ArenaAllocator = .init(tx.writer.allocator);
                defer scratch.deinit();
                const view: View = .{ .tx = tx, .arena = scratch.allocator(), .shard = call.id };
                const current = try view.head();
                call.result = null;
                switch (call.action) {
                    .advance => {
                        if (current.epoch >= protocol.max_safe_integer) return;
                        try view.setPosition(current.epoch + 1, current.head);
                        call.result = .{ .shard = call.id, .epoch = current.epoch + 1, .seq = current.head };
                    },
                    .compact => |next| {
                        if (next.seq < current.floor or next.seq > current.head) return;
                        _ = try tx.execute("DELETE FROM shard_entries WHERE shard = ?1 AND seq <= ?2", &.{
                            .{ .text = call.id }, sqlInt(next.seq),
                        }, null);
                        if (next.seq == 0 and next.empty) {
                            _ = try tx.execute("DELETE FROM shard_snapshot WHERE shard = ?1", &.{.{ .text = call.id }}, null);
                        } else {
                            _ = try tx.execute("INSERT INTO shard_snapshot (shard, floor, state) VALUES (?1, ?2, ?3) " ++
                                "ON CONFLICT(shard) DO UPDATE SET floor = excluded.floor, state = excluded.state", &.{
                                .{ .text = call.id }, sqlInt(next.seq), .{ .text = next.bytes },
                            }, null);
                        }
                        call.result = .{ .shard = call.id, .epoch = current.epoch, .seq = next.seq };
                    },
                }
            }
        };
        var call: Pending = .{ .id = shard.id, .action = action };
        try shard.writer.write(.{ .context = &call, .run = Pending.run });
        return call.result orelse error.OutOfRange;
    }

    fn position(shard: Shard, epoch: u64, seq: u64) protocol.Position {
        return .{ .shard = shard.id, .epoch = epoch, .seq = seq };
    }
};

/// All values produced by this transaction view borrow its scratch arena.
pub const View = struct {
    tx: *db.Transaction,
    arena: Allocator,
    shard: []const u8,

    fn assertHeadExists(view: View) db.DatabaseError!void {
        // The empty shard name is read-only for existing legacy storage.
        var scratch: std.heap.ArenaAllocator = .init(view.arena);
        defer scratch.deinit();
        var copy = view;
        copy.arena = scratch.allocator();
        _ = try copy.head();
    }

    pub fn head(view: View) db.DatabaseError!Head {
        const Row = struct {
            arena: Allocator,
            value: ?Head = null,
            fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const out: *@This() = @ptrCast(@alignCast(context.?));
                if (fields.len != 4 or out.value != null) return error.Schema;
                const seq = try natural(fields[1]);
                const floor = try natural(fields[2]);
                if (floor > seq) return error.Schema;
                out.value = .{ .epoch = try natural(fields[0]), .head = seq, .floor = floor, .snapshot = try parseValue(out.arena, try text(fields[3])) };
            }
        };
        var row: Row = .{ .arena = view.arena };
        _ = try view.tx.execute("SELECT h.epoch, h.head, COALESCE(s.floor, 0), COALESCE(s.state, 'null') " ++
            "FROM shard_head h LEFT JOIN shard_snapshot s ON s.shard = h.shard WHERE h.shard = ?1", &.{.{ .text = view.shard }}, .{ .context = &row, .row = Row.read });
        return row.value orelse error.Schema;
    }

    pub fn entries(view: View, after: u64, limit: u64) db.DatabaseError![]const protocol.Entry {
        if (after > protocol.max_safe_integer or limit > protocol.max_safe_integer) return error.InvalidStatement;
        if (limit == 0) return &.{};
        const Rows = struct {
            arena: Allocator,
            after: u64,
            values: std.ArrayList(protocol.Entry) = .empty,
            fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const out: *@This() = @ptrCast(@alignCast(context.?));
                if (fields.len != 6) return error.Schema;
                const seq = try natural(fields[0]);
                if (seq != out.after + out.values.items.len + 1) return error.Schema;
                const events = try parseValue(out.arena, try text(fields[5]));
                if (events != .array) return error.Schema;
                try out.values.append(out.arena, .{
                    .seq = seq,
                    .epoch = try natural(fields[1]),
                    .key = .{ try out.arena.dupe(u8, try text(fields[2])), try out.arena.dupe(u8, try text(fields[3])) },
                    .stream = try out.arena.dupe(u8, try text(fields[4])),
                    .events = events.array.items,
                });
            }
        };
        var rows: Rows = .{ .arena = view.arena, .after = after };
        _ = try view.tx.execute("SELECT seq, epoch, origin_node, command_id, stream, events FROM shard_entries " ++
            "WHERE shard = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3", &.{ .{ .text = view.shard }, sqlInt(after), sqlInt(limit) }, .{ .context = &rows, .row = Rows.read });
        return rows.values.toOwnedSlice(view.arena);
    }

    fn receipt(view: View, key: protocol.Key) db.DatabaseError!?Receipt {
        const Row = struct {
            arena: Allocator,
            value: ?Receipt = null,
            fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const out: *@This() = @ptrCast(@alignCast(context.?));
                if (fields.len != 4 or out.value != null) return error.Schema;
                const encoded = crypto.parseDigest(try text(fields[0])) catch return error.Schema;
                const seq = if (fields[2].value == .null) null else try natural(fields[2]);
                const reason = if (fields[3].value == .null) null else try out.arena.dupe(u8, try text(fields[3]));
                if ((seq == null) == (reason == null)) return error.Schema;
                out.value = .{ .hash = encoded, .epoch = try natural(fields[1]), .seq = seq, .reason = reason };
            }
        };
        var row: Row = .{ .arena = view.arena };
        _ = try view.tx.execute("SELECT hash, epoch, seq, reason FROM shard_receipts WHERE shard = ?1 AND origin_node = ?2 AND command_id = ?3", &.{
            .{ .text = view.shard }, .{ .text = key[0] }, .{ .text = key[1] },
        }, .{ .context = &row, .row = Row.read });
        return row.value;
    }

    fn putReceipt(view: View, key: protocol.Key, value: Receipt) db.DatabaseError!void {
        const rows = try view.tx.execute("INSERT INTO shard_receipts (shard, origin_node, command_id, hash, epoch, seq, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", &.{
            .{ .text = view.shard },                     .{ .text = key[0] },                                       .{ .text = key[1] }, .{ .text = &value.hash }, sqlInt(value.epoch),
            if (value.seq) |seq| sqlInt(seq) else .null, if (value.reason) |reason| .{ .text = reason } else .null,
        }, null);
        if (rows != 1) return error.Schema;
    }

    fn append(view: View, entry: protocol.Entry) db.DatabaseError!void {
        var array: std.json.Array = .init(view.arena);
        array.items = try view.arena.dupe(protocol.Json, entry.events);
        const events = canonical.serialize(view.arena, .{ .array = array }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Schema,
        };
        const rows = try view.tx.execute("INSERT INTO shard_entries (shard, seq, epoch, origin_node, command_id, stream, events) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", &.{
            .{ .text = view.shard },   sqlInt(entry.seq),         sqlInt(entry.epoch), .{ .text = entry.key[0] },
            .{ .text = entry.key[1] }, .{ .text = entry.stream }, .{ .text = events },
        }, null);
        if (rows != 1) return error.Schema;
    }

    fn setPosition(view: View, epoch: u64, seq: u64) db.DatabaseError!void {
        const rows = try view.tx.execute("UPDATE shard_head SET epoch = ?1, head = ?2 WHERE shard = ?3", &.{
            sqlInt(epoch), sqlInt(seq), .{ .text = view.shard },
        }, null);
        if (rows != 1) return error.Schema;
    }
};

fn parseValue(arena: Allocator, bytes: []const u8) db.DatabaseError!protocol.Json {
    return std.json.parseFromSliceLeaky(protocol.Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Schema,
    };
}
fn text(field: db.Field) db.DatabaseError![]const u8 {
    if (field.value != .text or !std.unicode.utf8ValidateSlice(field.value.text)) return error.Schema;
    return field.value.text;
}
fn natural(field: db.Field) db.DatabaseError!u64 {
    if (field.value != .integer or field.value.integer < 0 or field.value.integer > protocol.max_safe_integer) return error.Schema;
    return @intCast(field.value.integer);
}
fn sqlInt(value: u64) db.Value {
    return .{ .integer = @intCast(value) };
}
