//! Durable reservations for fork workspace provisioning and recovery.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store.zig");
const travel = @import("../time_travel.zig");

const Allocator = std.mem.Allocator;
const Error = travel.TimeTravelError;
const max_safe_integer = travel.max_safe_integer;

pub const ForkIntent = struct {
    child_run_id: journal.RunId,
    parent_run_id: journal.RunId,
    parent_seq: journal.Seq,
    reserved_at_ms: u64,
    reclaimed_at_ms: u64,
};

pub const ForkIntents = struct {
    arena: std.heap.ArenaAllocator,
    items: []const ForkIntent,

    pub fn deinit(batch: *ForkIntents) void {
        batch.arena.deinit();
        batch.* = undefined;
    }
};

/// The decision shares the caller's transaction with the eventual fork write.
pub const ForkCommitStatus = enum { allowed, reclaimed };

pub const TimeTravelStore = struct {
    context: *const anyopaque,
    vtable: *const VTable,

    pub const tag = "@smthrs/time-travel/TimeTravelStore";
    pub const VTable = struct {
        next_fork_id: *const fn (*const anyopaque, Allocator, journal.RunId, travel.Frame) Error![]u8,
        renew_fork_intent: *const fn (*const anyopaque, journal.RunId) Error!void,
        abandon_fork_intents: *const fn (*const anyopaque, Allocator, u64) Error!ForkIntents,
        forget_fork_intent: *const fn (*const anyopaque, journal.RunId, u64) Error!void,
    };

    /// The caller owns the persisted child ID.
    pub fn nextForkId(store: TimeTravelStore, allocator: Allocator, parent: journal.RunId, frame: travel.Frame) Error![]u8 {
        return store.vtable.next_fork_id(store.context, allocator, parent, frame);
    }

    pub fn renewForkIntent(store: TimeTravelStore, child: journal.RunId) Error!void {
        return store.vtable.renew_fork_intent(store.context, child);
    }

    pub fn abandonForkIntents(store: TimeTravelStore, allocator: Allocator, stale_before_ms: u64) Error!ForkIntents {
        return store.vtable.abandon_fork_intents(store.context, allocator, stale_before_ms);
    }

    pub fn forgetForkIntent(store: TimeTravelStore, child: journal.RunId, stamp: u64) Error!void {
        return store.vtable.forget_fork_intent(store.context, child, stamp);
    }
};

pub const SqlTimeTravelStore = struct {
    writer: *db.DurableWriter,
    clock: runs.Clock,

    pub fn service(store: *const SqlTimeTravelStore) TimeTravelStore {
        return .{
            .context = store,
            .vtable = &.{
                .next_fork_id = reserve,
                .renew_fork_intent = renew,
                .abandon_fork_intents = abandon,
                .forget_fork_intent = forget,
            },
        };
    }

    pub fn initialize(store: *const SqlTimeTravelStore) Error!void {
        store.writer.write(.{ .context = null, .run = initializeTables }) catch |err| return fromDatabase(err);
    }

    /// A reclaimed result must commit before the caller reports FenceLost.
    /// On allowed, the caller can write the child and its edge in this transaction.
    pub fn prepareForkCommit(store: *const SqlTimeTravelStore, tx: *db.Transaction, child: journal.RunId) Error!ForkCommitStatus {
        if (tx.writer != store.writer or !validId(child)) return error.Invalid;
        lockMints(tx) catch |err| return fromDatabase(err);
        const now = store.currentTime() catch |err| return fromDatabase(err);
        const updated = tx.execute(sql(
            "UPDATE flows_time_travel_fork_intents SET forgotten_at_ms = NULL, " ++ advance_stamp ++
                " WHERE child_run_id = ?2 AND reclaimed_at_ms IS NOT NULL",
            tx.writer.client.dialect,
        ), &.{ .{ .integer = now }, .{ .text = child } }, null) catch |err| return fromDatabase(err);
        return if (updated == 0) .allowed else .reclaimed;
    }

    /// Consume the reservation only after the child and its fork edge have been staged in tx.
    pub fn consumeForkIntent(store: *const SqlTimeTravelStore, tx: *db.Transaction, child: journal.RunId) Error!bool {
        if (tx.writer != store.writer or !validId(child)) return error.Invalid;
        const deleted = tx.execute(sql(
            "DELETE FROM flows_time_travel_fork_intents WHERE child_run_id = ?1 AND reclaimed_at_ms IS NULL " ++
                "AND EXISTS (SELECT 1 FROM flows_time_travel_edges WHERE child_run_id = ?1 AND kind = 'fork' " ++
                "AND parent_run_id = flows_time_travel_fork_intents.parent_run_id " ++
                "AND parent_seq = flows_time_travel_fork_intents.parent_seq)",
            tx.writer.client.dialect,
        ), &.{.{ .text = child }}, null) catch |err| return fromDatabase(err);
        return deleted == 1;
    }

    fn currentTime(store: *const SqlTimeTravelStore) db.DatabaseError!i64 {
        const now = store.clock.now_ms(store.clock.context, store.writer.io);
        if (now < 0 or now > max_safe_integer) return error.InvalidStatement;
        return now;
    }

    fn reserve(context: *const anyopaque, allocator: Allocator, parent: journal.RunId, frame: travel.Frame) Error![]u8 {
        const store: *const SqlTimeTravelStore = @ptrCast(@alignCast(context));
        if (!validId(parent) or frame.lineage_id.len == 0 or !std.unicode.utf8ValidateSlice(frame.lineage_id) or frame.seq > max_safe_integer) return error.Invalid;
        var mint: Mint = .{ .store = store, .allocator = allocator, .parent = parent, .seq = frame.seq };
        errdefer if (mint.child) |child| allocator.free(child);
        store.writer.write(.{ .context = &mint, .run = Mint.execute }) catch |err| return fromDatabase(err);
        return mint.child orelse error.Unknown;
    }

    fn renew(context: *const anyopaque, child: journal.RunId) Error!void {
        const store: *const SqlTimeTravelStore = @ptrCast(@alignCast(context));
        if (!validId(child)) return error.Invalid;
        var operation: Touch = .{ .store = store, .child = child };
        store.writer.write(.{ .context = &operation, .run = Touch.renew }) catch |err| return fromDatabase(err);
        if (operation.lost) return error.FenceLost;
    }

    fn abandon(context: *const anyopaque, allocator: Allocator, cutoff: u64) Error!ForkIntents {
        const store: *const SqlTimeTravelStore = @ptrCast(@alignCast(context));
        if (cutoff > max_safe_integer) return error.Invalid;
        var sweep: Sweep = .{ .store = store, .cutoff = cutoff, .arena = .init(allocator) };
        errdefer sweep.arena.deinit();
        store.writer.write(.{ .context = &sweep, .run = Sweep.execute }) catch |err| return fromDatabase(err);
        return .{ .arena = sweep.arena, .items = sweep.items.items };
    }

    fn forget(context: *const anyopaque, child: journal.RunId, stamp: u64) Error!void {
        const store: *const SqlTimeTravelStore = @ptrCast(@alignCast(context));
        if (!validId(child) or stamp > max_safe_integer) return error.Invalid;
        var operation: Touch = .{ .store = store, .child = child, .stamp = stamp };
        store.writer.write(.{ .context = &operation, .run = Touch.forget }) catch |err| return fromDatabase(err);
    }
};

const advance_stamp = "reclaimed_at_ms = CASE WHEN reclaimed_at_ms >= ?1 THEN reclaimed_at_ms + 1 ELSE ?1 END";

const Mint = struct {
    store: *const SqlTimeTravelStore,
    allocator: Allocator,
    parent: journal.RunId,
    seq: journal.Seq,
    child: ?[]u8 = null,

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const mint: *Mint = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (mint.child) |child| mint.allocator.free(child);
        mint.child = null;
        try lockMints(tx);
        const now = try mint.store.currentTime();
        const dialect = tx.writer.client.dialect;
        var count: IntegerRow = .{};
        _ = try tx.execute(sql(
            "SELECT (SELECT COUNT(*) FROM flows_time_travel_edges WHERE parent_run_id = ?1 AND parent_seq = ?2 AND kind = 'fork') + " ++
                "(SELECT COUNT(*) FROM flows_time_travel_fork_intents WHERE parent_run_id = ?1 AND parent_seq = ?2)",
            dialect,
        ), &.{ .{ .text = mint.parent }, .{ .integer = @intCast(mint.seq) } }, count.sink());
        const ordinal = count.value orelse return error.InvalidStatement;
        if (ordinal == max_safe_integer) return error.Constraint;
        const child = try std.fmt.allocPrint(mint.allocator, "{s}:fork:{d}:{d}", .{ mint.parent, mint.seq, ordinal + 1 });
        errdefer mint.allocator.free(child);
        if (!validId(child)) return error.InvalidStatement;
        _ = try tx.execute(sql(
            "INSERT INTO flows_time_travel_fork_intents (child_run_id, parent_run_id, parent_seq, reserved_at_ms) VALUES (?1, ?2, ?3, ?4)",
            dialect,
        ), &.{ .{ .text = child }, .{ .text = mint.parent }, .{ .integer = @intCast(mint.seq) }, .{ .integer = now } }, null);
        mint.child = child;
    }
};

const Touch = struct {
    store: *const SqlTimeTravelStore,
    child: journal.RunId,
    stamp: u64 = 0,
    lost: bool = false,

    fn renew(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const touch: *Touch = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        touch.lost = false;
        try lockMints(tx);
        const dialect = tx.writer.client.dialect;
        var reclaimed: IntegerRow = .{};
        _ = try tx.execute(sql(
            "SELECT CASE WHEN reclaimed_at_ms IS NULL THEN 0 ELSE 1 END FROM flows_time_travel_fork_intents WHERE child_run_id = ?1",
            dialect,
        ), &.{.{ .text = touch.child }}, reclaimed.sink());
        if (reclaimed.value == null) return;
        if (reclaimed.value == 1) {
            touch.lost = true;
            return;
        }
        const now = try touch.store.currentTime();
        _ = try tx.execute(sql(
            "UPDATE flows_time_travel_fork_intents SET reserved_at_ms = ?1 WHERE child_run_id = ?2 AND reclaimed_at_ms IS NULL",
            dialect,
        ), &.{ .{ .integer = now }, .{ .text = touch.child } }, null);
    }

    fn forget(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const touch: *Touch = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        const now = try touch.store.currentTime();
        _ = try tx.execute(sql(
            "UPDATE flows_time_travel_fork_intents SET forgotten_at_ms = ?1 " ++
                "WHERE child_run_id = ?2 AND reclaimed_at_ms = ?3 AND forgotten_at_ms IS NULL",
            tx.writer.client.dialect,
        ), &.{ .{ .integer = now }, .{ .text = touch.child }, .{ .integer = @intCast(touch.stamp) } }, null);
    }
};

const Sweep = struct {
    store: *const SqlTimeTravelStore,
    cutoff: u64,
    arena: std.heap.ArenaAllocator,
    items: std.ArrayList(ForkIntent) = .empty,

    fn execute(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const sweep: *Sweep = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        _ = sweep.arena.reset(.retain_capacity);
        sweep.items = .empty;
        try lockMints(tx);
        const now = try sweep.store.currentTime();
        _ = try tx.execute(sql(
            "UPDATE flows_time_travel_fork_intents SET " ++ advance_stamp ++
                " WHERE forgotten_at_ms IS NULL AND (reclaimed_at_ms IS NOT NULL OR reserved_at_ms < ?2)",
            tx.writer.client.dialect,
        ), &.{ .{ .integer = now }, .{ .integer = @intCast(sweep.cutoff) } }, null);
        _ = try tx.execute(
            "SELECT child_run_id, parent_run_id, parent_seq, reserved_at_ms, reclaimed_at_ms FROM flows_time_travel_fork_intents " ++
                "WHERE reclaimed_at_ms IS NOT NULL AND forgotten_at_ms IS NULL ORDER BY reserved_at_ms, child_run_id",
            &.{},
            .{ .context = sweep, .row = read },
        );
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const sweep: *Sweep = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 5 or fields[0].value != .text or fields[1].value != .text) return error.InvalidStatement;
        const child = fields[0].value.text;
        const parent = fields[1].value.text;
        if (!validId(child) or !validId(parent)) return error.InvalidStatement;
        const arena = sweep.arena.allocator();
        try sweep.items.append(arena, .{
            .child_run_id = try arena.dupe(u8, child),
            .parent_run_id = try arena.dupe(u8, parent),
            .parent_seq = try coordinate(fields[2].value),
            .reserved_at_ms = try coordinate(fields[3].value),
            .reclaimed_at_ms = try coordinate(fields[4].value),
        });
    }
};

const IntegerRow = struct {
    value: ?u64 = null,

    fn sink(row: *IntegerRow) db.RowSink {
        return .{ .context = row, .row = read };
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const row: *IntegerRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 1 or row.value != null) return error.InvalidStatement;
        row.value = try coordinate(fields[0].value);
    }
};

fn coordinate(value: db.Value) db.DatabaseError!u64 {
    if (value != .integer or value.integer < 0 or value.integer > max_safe_integer) return error.InvalidStatement;
    return @intCast(value.integer);
}

fn validId(id: journal.RunId) bool {
    const options: journal.EntriesOptions = .{ .run_id = id, .limit = 1 };
    options.validate() catch return false;
    return true;
}

fn lockMints(tx: *db.Transaction) db.DatabaseError!void {
    if (tx.writer.client.dialect != .postgres) return;
    _ = try tx.execute("LOCK TABLE flows_time_travel_fork_intents IN SHARE ROW EXCLUSIVE MODE", &.{}, null);
}

fn fromDatabase(err: db.DatabaseError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.Busy => |failure| failure,
        else => error.Unknown,
    };
}

fn sql(comptime statement: []const u8, dialect: db.Dialect) []const u8 {
    const postgres = comptime blk: {
        var result: [statement.len]u8 = statement[0..statement.len].*;
        for (result[0 .. result.len - 1], 0..) |*char, i| {
            if (char.* == '?' and std.ascii.isDigit(result[i + 1])) char.* = '$';
        }
        break :blk result;
    };
    return switch (dialect) {
        .sqlite => statement,
        .postgres => &postgres,
    };
}

const bounds = " BETWEEN 0 AND 9007199254740991";

fn initializeTables(_: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
    _ = try tx.execute("CREATE TABLE IF NOT EXISTS flows_time_travel_fork_intents (" ++
        "child_run_id TEXT PRIMARY KEY NOT NULL CHECK (length(child_run_id) > 0), " ++
        "parent_run_id TEXT NOT NULL CHECK (length(parent_run_id) > 0), " ++
        "parent_seq BIGINT NOT NULL CHECK (parent_seq" ++ bounds ++ "), " ++
        "reserved_at_ms BIGINT NOT NULL CHECK (reserved_at_ms" ++ bounds ++ "), " ++
        "reclaimed_at_ms BIGINT CHECK (reclaimed_at_ms" ++ bounds ++ "), " ++
        "forgotten_at_ms BIGINT CHECK (forgotten_at_ms" ++ bounds ++ "))", &.{}, null);

    const Migration = struct {
        fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
            const found: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
            if (fields.len != 1 or fields[0].value != .text) return error.InvalidStatement;
            found.* = true;
        }
    };
    var has_forgotten = false;
    _ = try tx.execute(switch (tx.writer.client.dialect) {
        .sqlite => "SELECT name FROM pragma_table_info('flows_time_travel_fork_intents') WHERE name = 'forgotten_at_ms'",
        .postgres => "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() " ++
            "AND table_name = 'flows_time_travel_fork_intents' AND column_name = 'forgotten_at_ms'",
    }, &.{}, .{ .context = &has_forgotten, .row = Migration.read });
    if (!has_forgotten) {
        _ = try tx.execute("ALTER TABLE flows_time_travel_fork_intents ADD COLUMN forgotten_at_ms BIGINT " ++
            "CHECK (forgotten_at_ms" ++ bounds ++ ")", &.{}, null);
    }
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS flows_time_travel_fork_intents_parent_idx " ++
        "ON flows_time_travel_fork_intents (parent_run_id, parent_seq)", &.{}, null);
    _ = try tx.execute("CREATE TABLE IF NOT EXISTS flows_time_travel_edges (" ++
        "child_run_id TEXT PRIMARY KEY NOT NULL CHECK (length(child_run_id) > 0), " ++
        "parent_run_id TEXT NOT NULL CHECK (length(parent_run_id) > 0), " ++
        "parent_seq BIGINT NOT NULL CHECK (parent_seq" ++ bounds ++ "), " ++
        "kind TEXT NOT NULL CHECK (kind IN ('child', 'fork', 'continuation')), " ++
        "attached BIGINT NOT NULL CHECK (attached IN (0, 1)), CHECK (parent_run_id <> child_run_id))", &.{}, null);
    _ = try tx.execute("CREATE INDEX IF NOT EXISTS flows_time_travel_edges_parent_idx " ++
        "ON flows_time_travel_edges (parent_run_id, parent_seq)", &.{}, null);
}

test "fork intent SQL translates reused and out-of-order positional bindings" {
    const statement = "UPDATE intents SET reclaimed_at_ms = CASE WHEN reclaimed_at_ms >= ?1 THEN reclaimed_at_ms + 1 ELSE ?1 END WHERE id = ?2";
    try std.testing.expectEqualStrings(statement, sql(statement, .sqlite));
    try std.testing.expectEqualStrings(
        "UPDATE intents SET reclaimed_at_ms = CASE WHEN reclaimed_at_ms >= $1 THEN reclaimed_at_ms + 1 ELSE $1 END WHERE id = $2",
        sql(statement, .postgres),
    );
}
