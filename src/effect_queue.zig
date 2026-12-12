//! SQL PersistedQueue offers, fenced claims and settlements over the pinned schema.
const std = @import("std");
const canonical = @import("canonical.zig");
const crypto = @import("crypto.zig");
const db = @import("database.zig");
const sql = @import("effect_queue_sql.zig");

const Allocator = std.mem.Allocator;
pub const schema = @import("effect_queue_schema.zig");
pub const testing = @import("effect_queue_conformance.zig");
pub const PersistedQueueError = error{ InvalidQueueItem, InvalidClaim, QueueStateFault, EntropyUnavailable };
pub const Error = db.DatabaseError || PersistedQueueError;
const max_safe_millis = std.math.maxInt(u53);

pub const Limits = struct {
    element_bytes: usize = 1024 * 1024,
    failure_bytes: usize = 16 * 1024,
    rows: u16 = 64,

    fn valid(limits: Limits) bool {
        return limits.rows > 0 and limits.rows <= 1000 and limits.element_bytes > 0 and
            limits.element_bytes <= 64 * 1024 * 1024 and limits.failure_bytes <= 1024 * 1024;
    }
};

pub const Offer = struct {
    queue: []const u8,
    id: []const u8,
    element_json: []const u8,
    delay_ms: u64 = 0,
};

pub const Take = struct {
    queue: []const u8,
    max_attempts: u31 = 10,
    count: u16 = 1,
    lease_ms: u64 = 120_000,
};

pub const Claim = struct {
    queue: []const u8,
    id: []const u8,
    sequence: i64,
    lock: crypto.Uuid,
    attempt: u31,
    max_attempts: u31,
};

pub const Item = struct { claim: Claim, element_json: []const u8, visible_at: []const u8 };
pub const Delivery = struct { items: []const Item, dead_lettered: usize };
pub const Settlement = union(enum) {
    completed,
    interrupted,
    failed: []const u8,
    retry: struct { reason: []const u8, delay_ms: u64 },
};

pub const Prune = struct { state: enum { completed, failed }, ttl_ms: u64, count: u16 = 64 };
pub const Command = union(enum) {
    offer: Offer,
    take: Take,
    renew: Claim,
    settle: struct { claim: Claim, disposition: Settlement },
    recover_exhausted: Take,
    prune: Prune,
};

pub const Outcome = union(enum) {
    offered: enum { inserted, existing },
    taken: Delivery,
    renewed: bool,
    settled: bool,
    recovered: u64,
    pruned: u64,
};

pub const Receipt = struct {
    arena: std.heap.ArenaAllocator,
    outcome: Outcome,

    pub fn deinit(receipt: *Receipt) void {
        receipt.arena.deinit();
        receipt.* = undefined;
    }
};

pub const Store = struct {
    writer: *db.DurableWriter,
    random: crypto.host.SecureRandom,
    limits: Limits = .{},
    scope: ?*db.Transaction = null,

    pub fn inTransaction(store: Store, tx: *db.Transaction) Error!Store {
        if (tx.writer != store.writer or tx.poisoned or (store.scope != null and store.scope.? != tx))
            return error.InvalidTransaction;
        var scoped = store;
        scoped.scope = tx;
        return scoped;
    }

    pub fn apply(store: Store, allocator: Allocator, command: Command) Error!Receipt {
        if (!store.limits.valid()) return error.InvalidQueueItem;
        try store.writer.io.checkCancel();
        try store.admit(allocator, command);
        const lock = if (command == .take)
            store.random.uuidV4(store.writer.io) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return error.EntropyUnavailable,
            }
        else
            null;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var operation: Operation = .{ .store = store, .command = command, .lock = lock, .arena = &arena };
        const body: db.Body = .{ .context = &operation, .run = Operation.run };
        const result = if (store.scope) |tx| tx.savepoint(body) else store.writer.write(body);
        result catch |err| return if (err == error.InvalidStatement) operation.refusal orelse err else err;
        return .{ .arena = arena, .outcome = operation.result orelse return error.QueueStateFault };
    }

    fn admit(store: Store, allocator: Allocator, command: Command) Error!void {
        switch (command) {
            .offer => |offer| {
                if (!boundedName(offer.queue) or !boundedName(offer.id) or offer.delay_ms > max_safe_millis)
                    return error.InvalidQueueItem;
                if (!try validElement(allocator, offer.element_json, store.limits.element_bytes)) return error.InvalidQueueItem;
            },
            .take, .recover_exhausted => |take| {
                if (!boundedName(take.queue) or take.max_attempts == 0 or take.count == 0 or take.count > store.limits.rows or
                    take.lease_ms == 0 or take.lease_ms > max_safe_millis or
                    store.limits.element_bytes > (64 * 1024 * 1024) / @as(usize, take.count)) return error.InvalidQueueItem;
            },
            .renew => |claim| try validateClaim(claim),
            .settle => |request| {
                try validateClaim(request.claim);
                switch (request.disposition) {
                    .failed => |reason| try validateFailure(reason, store.limits.failure_bytes),
                    .retry => |retry| {
                        if (retry.delay_ms > max_safe_millis) return error.InvalidQueueItem;
                        try validateFailure(retry.reason, store.limits.failure_bytes);
                    },
                    .completed, .interrupted => {},
                }
            },
            .prune => |prune| {
                if (prune.ttl_ms > max_safe_millis or prune.count == 0 or prune.count > store.limits.rows)
                    return error.InvalidQueueItem;
            },
        }
    }
};

fn validateClaim(claim: Claim) Error!void {
    if (!boundedName(claim.queue) or !boundedName(claim.id) or claim.sequence < 1 or
        claim.attempt < 1 or claim.attempt > claim.max_attempts or
        claim.lock.bytes[6] & 0xf0 != 0x40 or claim.lock.bytes[8] & 0xc0 != 0x80) return error.InvalidClaim;
}

fn validateFailure(reason: []const u8, maximum: usize) Error!void {
    if (reason.len > maximum or std.mem.indexOfScalar(u8, reason, 0) != null or !std.unicode.utf8ValidateSlice(reason))
        return error.InvalidQueueItem;
}

fn boundedName(value: []const u8) bool {
    if (value.len > 255 * 4 or std.mem.indexOfScalar(u8, value, 0) != null or !std.unicode.utf8ValidateSlice(value)) return false;
    return (std.unicode.utf8CountCodepoints(value) catch return false) <= 255;
}

fn validElement(allocator: Allocator, element: []const u8, maximum: usize) Error!bool {
    if (element.len > maximum or std.mem.indexOfScalar(u8, element, 0) != null) return false;
    const doc = canonical.parseLegacyDocument(allocator, element, .{ .max_bytes = maximum }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer doc.deinit();
    return true;
}

fn seconds(millis: u64) i64 {
    return @intCast(@divFloor(millis + 999, 1000));
}

fn text(value: []const u8) db.Value {
    return .{ .text = value };
}

fn integer(value: i64) db.Value {
    return .{ .integer = value };
}

const Operation = struct {
    store: Store,
    command: Command,
    lock: ?crypto.Uuid,
    arena: *std.heap.ArenaAllocator,
    result: ?Outcome = null,
    refusal: ?PersistedQueueError = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        operation.refusal = null;
        operation.result = null;
        _ = operation.arena.reset(.free_all);
        operation.result = operation.apply(tx) catch |err| switch (err) {
            error.InvalidClaim, error.InvalidQueueItem, error.QueueStateFault, error.EntropyUnavailable => |refusal| {
                operation.refusal = refusal;
                return error.InvalidStatement;
            },
            else => |cause| return cause,
        };
    }

    fn apply(operation: *Operation, tx: *db.Transaction) Error!Outcome {
        _ = try operation.store.inTransaction(tx);
        const statements = sql.Queries.forDialect(tx.writer.client.dialect);
        return switch (operation.command) {
            .offer => |offer| .{ .offered = if (try changeOne(tx, statements.offer, &.{
                text(offer.id), text(offer.queue), text(offer.element_json), integer(seconds(offer.delay_ms)),
            })) .inserted else .existing },
            .take => |options| .{ .taken = try operation.take(tx, statements, options) },
            .renew => |claim| .{ .renewed = try changeOne(tx, statements.renew, &claimArgs(claim, &claim.lock.text())) },
            .settle => |request| .{ .settled = try settle(tx, statements, request.claim, request.disposition) },
            .recover_exhausted => |options| .{ .recovered = try tx.execute(statements.recover, &.{
                text(options.queue), integer(options.max_attempts), integer(seconds(options.lease_ms)), integer(options.count),
            }, null) },
            .prune => |prune| .{ .pruned = try tx.execute(statements.cleanup, &.{
                text(@tagName(prune.state)), integer(seconds(prune.ttl_ms)), integer(prune.count),
            }, null) },
        };
    }

    fn take(operation: *Operation, tx: *db.Transaction, statements: sql.Queries, request: Take) Error!Delivery {
        const allocator = operation.arena.allocator();
        const lock = operation.lock orelse return error.QueueStateFault;
        const queue = try allocator.dupe(u8, request.queue);
        var candidates: Candidates = .{ .arena = allocator, .lock = lock, .queue = queue, .options = request };
        const changed = try tx.execute(statements.take, &.{
            text(queue),            integer(request.max_attempts), integer(seconds(request.lease_ms)),
            integer(request.count), text(&lock.text()),            integer(@intCast(operation.store.limits.element_bytes)),
        }, .{ .context = &candidates, .row = Candidates.receive });
        if (tx.writer.client.dialect == .sqlite) {
            // SQLite reports the UPDATE count. PostgreSQL's outer SELECT
            // supplies the ordered receipts through the row sink.
            if (changed != candidates.rows.items.len) {
                std.log.warn("Queue claim changed {d} rows and emitted {d} receipts", .{ changed, candidates.rows.items.len });
                return error.QueueStateFault;
            }
            std.mem.sort(Candidate, candidates.rows.items, {}, Candidate.before);
        }
        var items: std.ArrayList(Item) = .empty;
        var dead: usize = 0;
        for (candidates.rows.items) |candidate| {
            if (candidate.raw) |raw| {
                if (try validElement(operation.arena.child_allocator, raw, operation.store.limits.element_bytes)) {
                    try items.append(allocator, .{ .claim = candidate.claim, .element_json = raw, .visible_at = candidate.visible_at });
                    continue;
                }
            }
            const reason = if (candidate.raw == null) "PersistedQueue element exceeds its byte limit" else "PersistedQueue element is not valid JSON";
            if (!try settle(tx, statements, candidate.claim, .{ .failed = reason[0..@min(reason.len, operation.store.limits.failure_bytes)] }))
                return error.QueueStateFault;
            dead += 1;
        }
        return .{ .items = try items.toOwnedSlice(allocator), .dead_lettered = dead };
    }
};

const Candidate = struct {
    claim: Claim,
    raw: ?[]const u8,
    visible_at: []const u8,

    fn before(_: void, left: Candidate, right: Candidate) bool {
        return switch (std.mem.order(u8, left.visible_at, right.visible_at)) {
            .lt => true,
            .gt => false,
            .eq => left.claim.sequence < right.claim.sequence,
        };
    }
};

const Candidates = struct {
    arena: Allocator,
    lock: crypto.Uuid,
    queue: []const u8,
    options: Take,
    rows: std.ArrayList(Candidate) = .empty,

    fn receive(context: ?*anyopaque, row: []const db.Field) db.DatabaseError!void {
        const candidates: *Candidates = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (row.len != 5 or candidates.rows.items.len == candidates.options.count or
            row[0].value != .integer or row[0].value.integer < 1 or row[1].value != .text or
            row[3].value != .integer or row[3].value.integer < 1 or row[3].value.integer > candidates.options.max_attempts or
            row[4].value != .text or !boundedName(row[1].value.text)) return error.Schema;
        const arena = candidates.arena;
        try candidates.rows.append(arena, .{
            .claim = .{
                .queue = candidates.queue,
                .id = try arena.dupe(u8, row[1].value.text),
                .sequence = row[0].value.integer,
                .lock = candidates.lock,
                .attempt = @intCast(row[3].value.integer),
                .max_attempts = candidates.options.max_attempts,
            },
            .raw = switch (row[2].value) {
                .text => |raw| try arena.dupe(u8, raw),
                .null => null,
                else => return error.Schema,
            },
            .visible_at = try arena.dupe(u8, row[4].value.text),
        });
    }
};

fn claimArgs(claim: Claim, lock: []const u8) [5]db.Value {
    return .{ integer(claim.sequence), text(claim.id), text(claim.queue), text(lock), integer(claim.attempt) };
}

fn changeOne(tx: *db.Transaction, statement: []const u8, args: []const db.Value) Error!bool {
    return switch (try tx.execute(statement, args, null)) {
        0 => false,
        1 => true,
        else => error.QueueStateFault,
    };
}

fn settle(tx: *db.Transaction, statements: sql.Queries, claim: Claim, settlement: Settlement) Error!bool {
    const lock = claim.lock.text();
    const args = claimArgs(claim, &lock);
    return switch (settlement) {
        .completed => changeOne(tx, statements.complete, &args),
        .interrupted => changeOne(tx, statements.interrupt, &args),
        .failed => |reason| changeOne(tx, statements.fail, &(args ++ [_]db.Value{text(reason)})),
        .retry => |retry| if (claim.attempt == claim.max_attempts)
            changeOne(tx, statements.fail, &(args ++ [_]db.Value{text(retry.reason)}))
        else
            changeOne(tx, statements.retry, &(args ++ [_]db.Value{ text(retry.reason), integer(seconds(retry.delay_ms)) })),
    };
}
