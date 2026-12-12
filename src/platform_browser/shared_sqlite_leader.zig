//! Scoped leader for native SharedSqlite requests and durable receipts.
const std = @import("std");
const db = @import("../database.zig");
const json = @import("../rpc/json.zig");
const locks = @import("web_lock.zig");
const wire = @import("sql_wire.zig");
const receipt = @import("shared_sqlite_receipts.zig");
const guard = @import("shared_sqlite_guard.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = wire.Json;
const begin_limit = 16 * 1024 * 1024;
const vacuum_unsupported = "@smthrs/platform-browser/VacuumUnsupported";

pub const Error = guard.Error || locks.Error || wire.Error || error{
    InvalidConfiguration,
    LeaderBusy,
    TransactionBusy,
    TooManyTabs,
    LeaderPoisoned,
};
const RunError = Error || error{ TransactionLost, TransactionUndecided, TransactionUnrecorded, VacuumUnsupported };

pub const Clock = struct { context: ?*anyopaque, now_ms: *const fn (?*anyopaque, Io) i64 };
pub const Limits = struct { frame_bytes: usize = 1024 * 1024, tabs: usize = 1024 };
pub const ready = "{\"_tag\":\"Ready\"}";
pub const ReapCandidate = struct { client: []u8, active: bool };

const Request = struct {
    _tag: []const u8,
    client: []const u8,
    id: u64,
    transaction: ?[]const u8,
    opened: ?u64 = null,
    sql: []const u8,
    params: []const Json,
    batch: ?[]const wire.Statement = null,
};
const Holder = struct { owner: []const u8, opened: u64 };
const Action = enum { sql, begin, begin_immediate, begin_deferred, begin_exclusive, commit, rollback };
const Plan = struct { first: Action, last: Action };

pub const Leader = struct {
    allocator: Allocator,
    io: Io,
    sql: guard.Port,
    lock_service: locks.Service,
    election: locks.Held,
    engine: []u8,
    name: []u8,
    clock: Clock,
    limits: Limits,
    gate: Io.Mutex = .init,
    changed: Io.Condition = .init,
    seen: std.StringHashMapUnmanaged(u64) = .empty,
    holder: ?Holder = null,
    poisoned: bool = false,

    /// The host supplies the exclusive app.db connection and lock manager.
    /// WAL and synchronous FULL settings belong to the connection provider.
    pub fn init(allocator: Allocator, io: Io, sql: guard.Port, manager: locks.Service, clock: Clock, engine: []const u8, name: []const u8, limits: Limits) Error!Leader {
        var election = (try manager.tryHold(engine)) orelse return error.LeaderBusy;
        errdefer election.deinit();
        return initHeld(allocator, io, sql, manager, clock, engine, name, limits, &election);
    }

    /// The caller acquired the engine lock before opening its database.
    /// Transfers the election only after the leader is successfully built.
    pub fn initHeld(allocator: Allocator, io: Io, sql: guard.Port, manager: locks.Service, clock: Clock, engine: []const u8, name: []const u8, limits: Limits, election: *locks.Held) Error!Leader {
        if (!wire.validName(engine) or !wire.validName(name) or limits.frame_bytes < 256 or limits.frame_bytes > begin_limit or
            limits.tabs == 0 or limits.tabs > 16_384 or sql.connection.dialect != .sqlite or sql.connection.read_only or election.ticket == null)
            return error.InvalidConfiguration;
        const owned_engine = try allocator.dupe(u8, engine);
        errdefer allocator.free(owned_engine);
        const owned_name = try allocator.dupe(u8, name);
        errdefer allocator.free(owned_name);
        if (!sql.autocommit(sql.context)) return error.InvalidConfiguration;
        const held = election.*;
        election.ticket = null;
        return .{
            .allocator = allocator,
            .io = io,
            .sql = sql,
            .lock_service = manager,
            .election = held,
            .engine = owned_engine,
            .name = owned_name,
            .clock = clock,
            .limits = limits,
        };
    }

    /// Receipt installation can fail independently of election. If the host
    /// continues serving, uncertain first requests can still perform reads.
    pub fn prepare(leader: *Leader) Error!void {
        try leader.gate.lock(leader.io);
        defer leader.gate.unlock(leader.io);
        if (leader.holder != null or leader.poisoned) return error.TransactionBusy;
        try leader.store(leader.allocator).initialize();
    }

    /// The host may wait for a stolen election ticket while servicing tabs.
    /// Close the receiving scope and join accepted requests before deinit.
    pub fn lost(leader: *const Leader) locks.Error!void {
        return leader.election.lost();
    }

    pub fn deinit(leader: *Leader) Error!void {
        const protection = leader.io.swapCancelProtection(.blocked);
        const io = leader.io;
        defer _ = io.swapCancelProtection(protection);
        if (!leader.sql.autocommit(leader.sql.context)) try leader.sql.connection.control(io, .rollback);
        leader.releaseAfterClose();
    }

    /// Cleanup after the host has closed the SQL handle following failed
    /// rollback. No accepted calls can remain when ownership is released.
    pub fn releaseAfterClose(leader: *Leader) void {
        leader.election.deinit();
        var keys = leader.seen.keyIterator();
        while (keys.next()) |key| leader.allocator.free(key.*);
        leader.seen.deinit(leader.allocator);
        leader.allocator.free(leader.name);
        leader.allocator.free(leader.engine);
        leader.* = undefined;
    }

    /// Caller-owned reply bytes. Duplicates and older ids produce no reply.
    /// A waiter is cancellable until the request claims its connection turn.
    pub fn receive(leader: *Leader, allocator: Allocator, bytes: []const u8) Error!?[]u8 {
        return leader.accept(allocator, bytes, true);
    }

    /// Event-driven hosts can queue busy requests and retry after ownership changes.
    pub fn tryReceive(leader: *Leader, allocator: Allocator, bytes: []const u8) Error!?[]u8 {
        return leader.accept(allocator, bytes, false);
    }

    fn accept(leader: *Leader, allocator: Allocator, bytes: []const u8, wait: bool) Error!?[]u8 {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const work = arena.allocator();
        const request = try decode(work, bytes, leader.limits.frame_bytes);
        try leader.gate.lock(leader.io);
        defer leader.gate.unlock(leader.io);
        while (true) {
            if (leader.poisoned) return error.LeaderPoisoned;
            if (leader.seen.get(request.client)) |previous| if (previous >= request.id) return null;
            const holder = leader.holder orelse break;
            if (std.mem.eql(u8, holder.owner, request.client)) break;
            if (!wait) return error.TransactionBusy;
            try leader.changed.wait(leader.io, &leader.gate);
        }
        if (!leader.seen.contains(request.client)) {
            var ended = try leader.tryDeparted(request.client);
            if (ended) |*ticket| {
                ticket.deinit();
                return null;
            }
        }
        const owner, const first = try leader.admit(request);
        const protection = leader.io.swapCancelProtection(.blocked);
        defer _ = leader.io.swapCancelProtection(protection);
        const result = leader.run(work, request, owner, first) catch |err| {
            return switch (err) {
                error.Canceled, error.OutOfMemory => |host| host,
                else => try leader.failure(allocator, request, err),
            };
        };
        return try leader.success(allocator, request, result);
    }

    /// Try the tab's lifetime lock before rolling back its open transaction
    /// and removing receipts. A live tab keeps its evidence for failover.
    pub fn reap(leader: *Leader, client: []const u8) Error!bool {
        if (!validClient(client)) return error.InvalidSqlProtocol;
        try leader.gate.lock(leader.io);
        defer leader.gate.unlock(leader.io);
        if (leader.poisoned) return error.LeaderPoisoned;
        var departed = (try leader.tryDeparted(client)) orelse return false;
        defer departed.deinit();
        if (leader.holder) |holder| if (!std.mem.eql(u8, holder.owner, client)) return error.TransactionBusy;
        const protection = leader.io.swapCancelProtection(.blocked);
        defer _ = leader.io.swapCancelProtection(protection);
        try leader.rollback();
        const connection = leader.sql.connection;
        try connection.control(leader.io, .begin);
        leader.store(leader.allocator).forget(client) catch |err| {
            try leader.rollback();
            return err;
        };
        connection.control(leader.io, .commit) catch |err| {
            try leader.rollback();
            return err;
        };
        if (!leader.sql.autocommit(leader.sql.context)) {
            try leader.rollback();
            return error.InvalidTransaction;
        }
        if (leader.seen.fetchRemove(client)) |entry| leader.allocator.free(entry.key);
        return true;
    }

    /// An open owner must be checked first. Otherwise visit live inbox ids
    /// and persisted receipt ids in name order without materializing either set.
    pub fn nextReapClient(leader: *Leader, allocator: Allocator, after: ?[]const u8, persisted: bool) Error!?ReapCandidate {
        try leader.gate.lock(leader.io);
        defer leader.gate.unlock(leader.io);
        if (leader.poisoned) return error.LeaderPoisoned;
        if (leader.holder) |holder| return .{ .client = try allocator.dupe(u8, holder.owner), .active = true };
        const floor = after orelse "";
        var first: ?[]const u8 = null;
        var names = leader.seen.keyIterator();
        while (names.next()) |key| {
            if (std.mem.order(u8, key.*, floor) != .gt) continue;
            if (first == null or std.mem.order(u8, key.*, first.?) == .lt) first = key.*;
        }
        if (persisted) {
            if (try leader.store(allocator).nextClient(floor)) |saved| {
                if (first == null or std.mem.order(u8, saved, first.?) != .gt) return .{ .client = saved, .active = false };
                allocator.free(saved);
            }
        }
        if (first) |name| return .{ .client = try allocator.dupe(u8, name), .active = false };
        return null;
    }

    fn tryDeparted(leader: *const Leader, client: []const u8) Error!?locks.Held {
        const name = try std.mem.concat(leader.allocator, u8, &.{ leader.engine, "/sql/", client });
        defer leader.allocator.free(name);
        return leader.lock_service.tryHold(name);
    }

    fn admit(leader: *Leader, request: Request) Error!struct { []const u8, bool } {
        if (leader.seen.getEntry(request.client)) |entry| {
            entry.value_ptr.* = request.id;
            return .{ entry.key_ptr.*, false };
        }
        if (leader.seen.count() == leader.limits.tabs) return error.TooManyTabs;
        const owned = try leader.allocator.dupe(u8, request.client);
        errdefer leader.allocator.free(owned);
        try leader.seen.putNoClobber(leader.allocator, owned, request.id);
        return .{ owned, true };
    }

    fn run(leader: *Leader, work: Allocator, request: Request, owner: []const u8, first: bool) RunError!Json {
        const one = [_]wire.Statement{.{ .sql = request.sql, .params = request.params }};
        const statements = request.batch orelse &one;
        var undecided = false;
        if (request.transaction) |holding| {
            if (!std.mem.eql(u8, holding, leader.name)) {
                if (leader.holder != null) return error.TransactionLost;
                const prior = leader.find(work, request) catch |err| return lookupError(err);
                if (prior) |saved| if (request.opened == saved.opened) return defaultRows(work, request, saved.rows);
                return error.TransactionLost;
            }
            const live = leader.holder orelse return error.TransactionLost;
            if (request.opened) |opened| if (opened != live.opened) return error.TransactionLost;
        } else {
            if (leader.holder != null) return error.InvalidTransaction;
            if (first) {
                const prior = leader.find(work, request) catch |err| fault: {
                    if (err == error.OutOfMemory or err == error.Canceled) return err;
                    undecided = true;
                    break :fault null;
                };
                if (prior) |saved| if (saved.opened == request.id) return defaultRows(work, request, saved.rows);
            }
        }

        const plan = try classify(statements);
        const starts = isBegin(plan.first);
        const ends = plan.last == .commit or plan.last == .rollback;
        const continuing = leader.holder != null;
        if ((starts and continuing) or (ends and !starts and !continuing)) return error.InvalidTransaction;
        if (starts and undecided) return error.TransactionUndecided;
        if (!starts and !continuing) {
            const read = leader.runStatements(work, request, statements, .read_only) catch |err| {
                if (err != error.WriteRequired) return err;
                if (undecided) return error.TransactionUndecided;
                try leader.open(work, request, owner, .begin_immediate);
                return leader.writing(work, request, statements, .{ .wrapped = true, .end = .commit });
            };
            return read;
        }
        if (starts) try leader.open(work, request, owner, plan.first);
        return leader.writing(work, request, statements, .{ .wrapped = false, .end = plan.last });
    }

    const Finish = struct { wrapped: bool, end: Action };

    fn writing(leader: *Leader, work: Allocator, request: Request, statements_to_run: []const wire.Statement, finish: Finish) RunError!Json {
        const result = leader.runStatements(work, request, statements_to_run, .transaction) catch |err| {
            if (finish.wrapped or err == error.OutOfMemory or err == error.SqlFrameTooLarge or err == error.SqlGuardUnavailable) try leader.rollback();
            return err;
        };
        if (finish.end == .rollback) {
            try leader.rollback();
            return result;
        }
        if (finish.end != .commit) return result;
        const payload = std.json.Stringify.valueAlloc(work, result, .{}) catch |err| {
            try leader.rollback();
            return err;
        };
        if (hasRows(request, result)) leader.store(work).recordReply(request.client, request.id, payload) catch |err| {
            try leader.rollback();
            return receiptError(err);
        };
        leader.sql.connection.control(leader.io, .commit) catch |err| {
            const uncertain = leader.sql.autocommit(leader.sql.context);
            try leader.rollback();
            return if (uncertain) error.TransactionUndecided else err;
        };
        if (!leader.sql.autocommit(leader.sql.context)) {
            try leader.rollback();
            return error.TransactionUndecided;
        }
        leader.clearHolder();
        return result;
    }

    fn runStatements(leader: *Leader, work: Allocator, request: Request, group: []const wire.Statement, mode: guard.Mode) RunError!Json {
        var remaining = leader.limits.frame_bytes;
        var sets = try std.json.Array.initCapacity(work, group.len);
        for (group) |statement| {
            var rows = receipt.Collector.init(work, &remaining);
            if (action(statement.sql) == .sql) {
                const args = try receipt.bindings(work, statement.params);
                leader.sql.statement(leader.sql.context, work, leader.io, mode, statement.sql, args, rows.sink()) catch |err| {
                    if (leader.sql.autocommit(leader.sql.context)) leader.clearHolder();
                    if (err == error.SqlGuardUnavailable) leader.poison();
                    if (rows.over_limit) return error.SqlFrameTooLarge;
                    return err;
                };
                if (mode == .transaction and leader.sql.autocommit(leader.sql.context)) {
                    leader.poison();
                    return error.TransactionUndecided;
                }
            }
            sets.appendAssumeCapacity(.{ .array = rows.rows });
        }
        const result: Json = if (request.batch == null) sets.items[0] else .{ .array = sets };
        _ = try leader.success(work, request, result);
        return result;
    }

    fn open(leader: *Leader, work: Allocator, request: Request, owner: []const u8, variant: Action) RunError!void {
        const time = leader.clock.now_ms(leader.clock.context, leader.io);
        if (time < 0 or time > wire.max_id) return error.InvalidConfiguration;
        switch (variant) {
            .begin_immediate => try leader.sql.connection.control(leader.io, .begin),
            .begin, .begin_deferred, .begin_exclusive => {
                const phrase = if (variant == .begin_exclusive) "BEGIN EXCLUSIVE" else "BEGIN DEFERRED";
                _ = try leader.sql.connection.execute(work, leader.io, phrase, &.{}, null);
            },
            else => return error.InvalidTransaction,
        }
        if (leader.sql.autocommit(leader.sql.context)) {
            leader.poison();
            return error.LeaderPoisoned;
        }
        leader.holder = .{ .owner = owner, .opened = request.id };
        leader.store(work).recordOpen(request.client, request.id, time) catch |err| {
            try leader.rollback();
            return receiptError(err);
        };
    }

    fn rollback(leader: *Leader) Error!void {
        if (!leader.sql.autocommit(leader.sql.context)) {
            leader.sql.connection.control(leader.io, .rollback) catch |err| {
                leader.poison();
                return err;
            };
            if (!leader.sql.autocommit(leader.sql.context)) {
                leader.poison();
                return error.RollbackFailed;
            }
        }
        leader.clearHolder();
    }

    fn poison(leader: *Leader) void {
        leader.poisoned = true;
        leader.changed.broadcast(leader.io);
    }

    fn clearHolder(leader: *Leader) void {
        if (leader.holder == null) return;
        leader.holder = null;
        leader.changed.broadcast(leader.io);
    }

    fn store(leader: *const Leader, allocator: Allocator) receipt.Store {
        return .{ .connection = leader.sql.connection, .allocator = allocator, .io = leader.io };
    }

    fn find(leader: *const Leader, work: Allocator, request: Request) db.DatabaseError!?receipt.Receipt {
        if (leader.holder != null or !leader.sql.autocommit(leader.sql.context)) return error.InvalidTransaction;
        return leader.store(work).lookup(request.client, request.id, if (request.batch) |batch| batch.len else null, leader.limits.frame_bytes);
    }

    fn success(leader: *const Leader, allocator: Allocator, request: Request, payload: Json) Error![]u8 {
        return leader.encode(allocator, .{
            ._tag = "Executed",
            .client = request.client,
            .id = request.id,
            .leader = leader.name,
            .open = leader.holder != null,
            .opened = if (leader.holder) |holder| holder.opened else null,
            .rows = if (request.batch == null) payload else emptyArray(allocator),
            .results = if (request.batch != null) @as(?Json, payload) else null,
        });
    }

    fn failure(leader: *const Leader, allocator: Allocator, request: Request, err: RunError) Error![]u8 {
        const tag = switch (err) {
            error.TransactionLost => wire.transaction_lost,
            error.TransactionUndecided => wire.transaction_undecided,
            error.TransactionUnrecorded => wire.transaction_unrecorded,
            error.VacuumUnsupported => vacuum_unsupported,
            else => "SqlError",
        };
        return leader.encode(allocator, .{
            ._tag = "Failed",
            .client = request.client,
            .id = request.id,
            .leader = leader.name,
            .@"error" = tag,
            .open = if (err == error.TransactionUndecided) @as(?bool, null) else leader.holder != null,
            .opened = if (err != error.TransactionUndecided and leader.holder != null) @as(?u64, leader.holder.?.opened) else null,
        });
    }

    fn encode(leader: *const Leader, allocator: Allocator, frame: anytype) Error![]u8 {
        const output = try std.json.Stringify.valueAlloc(allocator, frame, .{ .emit_null_optional_fields = false });
        errdefer allocator.free(output);
        if (output.len > leader.limits.frame_bytes) return error.SqlFrameTooLarge;
        return output;
    }
};

fn receiptError(err: db.DatabaseError) RunError {
    return if (err == error.OutOfMemory or err == error.Canceled) err else error.TransactionUnrecorded;
}

fn lookupError(err: db.DatabaseError) RunError {
    return if (err == error.OutOfMemory or err == error.Canceled) err else error.TransactionUndecided;
}

fn decode(allocator: Allocator, bytes: []const u8, limit: usize) Error!Request {
    if (bytes.len > limit) return error.SqlFrameTooLarge;
    json.preflight(allocator, bytes, .{ .max_frame = limit, .max_depth = 12 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSqlProtocol,
    };
    const request = std.json.parseFromSliceLeaky(Request, allocator, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSqlProtocol,
    };
    if (!std.mem.eql(u8, request._tag, "Execute") or !validClient(request.client) or request.id > wire.max_id)
        return error.InvalidSqlProtocol;
    if (request.transaction) |owner| if (!wire.validName(owner)) return error.InvalidSqlProtocol;
    if (request.opened) |id| if (id >= request.id or request.transaction == null) return error.InvalidSqlProtocol;
    try wire.validate(.{ .sql = request.sql, .params = request.params, .batch = request.batch }, limit);
    return request;
}

fn validClient(client: []const u8) bool {
    return wire.validName(client) and std.mem.findScalar(u8, client, '/') == null;
}

fn action(sql: []const u8) Action {
    const text = std.mem.trim(u8, sql, " \t\r\n;");
    const allowed = .{
        .{ "BEGIN", Action.begin },                     .{ "BEGIN TRANSACTION", Action.begin },
        .{ "BEGIN IMMEDIATE", Action.begin_immediate }, .{ "BEGIN DEFERRED", Action.begin_deferred },
        .{ "BEGIN EXCLUSIVE", Action.begin_exclusive }, .{ "COMMIT", Action.commit },
        .{ "END", Action.commit },                      .{ "ROLLBACK", Action.rollback },
    };
    inline for (allowed) |entry| if (std.ascii.eqlIgnoreCase(text, entry[0])) return entry[1];
    return .sql;
}

fn isBegin(kind: Action) bool {
    return switch (kind) {
        .begin, .begin_immediate, .begin_deferred, .begin_exclusive => true,
        else => false,
    };
}

fn classify(statements: []const wire.Statement) RunError!Plan {
    for (statements, 0..) |statement, index| {
        const text = std.mem.trim(u8, statement.sql, " \t\r\n;");
        const word = text[0 .. std.mem.findAny(u8, text, " \t\r\n;") orelse text.len];
        if (std.ascii.eqlIgnoreCase(word, "VACUUM")) return error.VacuumUnsupported;
        const entry = action(statement.sql);
        if (entry == .sql) continue;
        if (statement.params.len != 0 or (isBegin(entry) and index != 0) or
            (!isBegin(entry) and index + 1 != statements.len)) return error.InvalidTransaction;
    }
    return .{ .first = action(statements[0].sql), .last = action(statements[statements.len - 1].sql) };
}

fn emptyArray(allocator: Allocator) Json {
    return .{ .array = .init(allocator) };
}

fn defaultRows(allocator: Allocator, request: Request, rows: ?Json) Allocator.Error!Json {
    if (rows) |saved| return saved;
    const batch = request.batch orelse return emptyArray(allocator);
    var result = try std.json.Array.initCapacity(allocator, batch.len);
    for (batch) |_| result.appendAssumeCapacity(emptyArray(allocator));
    return .{ .array = result };
}

fn hasRows(request: Request, payload: Json) bool {
    if (request.batch == null) return payload.array.items.len != 0;
    for (payload.array.items) |item| if (item.array.items.len != 0) return true;
    return false;
}
