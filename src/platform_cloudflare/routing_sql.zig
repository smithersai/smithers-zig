//! A routing snapshot over the migrated Smithers SQLite run schema.
const std = @import("std");
const db = @import("../database.zig");
const json = @import("../rpc/json.zig");
const runs = @import("../run_store.zig");
const execution = @import("execution_object.zig");
const routing = @import("routing.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = routing.Error;
const max_rows = routing.max_routes * 4;
const max_round_state_bytes = 8 * 1024 * 1024;

pub const CleanupObserver = struct {
    context: ?*anyopaque = null,
    rollback_failed: *const fn (?*anyopaque, db.DatabaseError) void,
};

/// The injected client is a dedicated, read-only SQLite connection. Callers
/// keep it open and do not use it directly while the adapter owns snapshots.
pub const SqliteStore = struct {
    client: db.SqlClient,
    clock: execution.Clock,
    max_snapshot_state_bytes: usize = 64 * 1024 * 1024,
    observer: CleanupObserver = .{ .rollback_failed = logRollback },
    gate: Io.Mutex = .init,
    poisoned: bool = false,

    pub fn service(store: *SqliteStore) routing.Service {
        return .{ .store = store.backend(), .clock = store.clock };
    }

    pub fn backend(store: *SqliteStore) routing.Store {
        return .{ .context = store, .open = open };
    }

    fn open(context: ?*anyopaque, allocator: Allocator, io: Io) Error!routing.Snapshot {
        const store: *SqliteStore = @ptrCast(@alignCast(context orelse return error.RouteFailed));
        if (store.client.dialect != .sqlite or !store.client.read_only) return error.RouteFailed;
        try store.gate.lock(io);
        errdefer store.gate.unlock(io);
        if (store.poisoned) return error.RouteFailed;

        const session = try allocator.create(Session);
        errdefer allocator.destroy(session);
        session.* = .{ .store = store, .allocator = allocator, .state_bytes_left = store.max_snapshot_state_bytes };
        store.client.control(io, .begin) catch |err| return sqlError(err);
        errdefer store.rollback(io);
        // SQLite's deferred BEGIN pins its view on the first read. Anchor it
        // even when the caller has not requested any of the snapshot rows yet.
        var generation: SourceRead = .{};
        try session.query(io, allocator, source_query, &.{}, generation.sink());
        const position = generation.position orelse return error.InvalidRouteState;
        return .{ .context = session, .position = position, .lineage = Session.lineage, .links = Session.links, .latest = Session.latest, .next_wake = Session.nextWake, .close = Session.close };
    }

    fn rollback(store: *SqliteStore, io: Io) void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        // Snapshot.close cannot report an error or distinguish a successful
        // projection. End the read-only transaction without committing writes.
        store.client.control(io, .rollback) catch |err| {
            store.poisoned = true;
            store.observer.rollback_failed(store.observer.context, err);
        };
    }

    fn logRollback(_: ?*anyopaque, err: db.DatabaseError) void {
        std.log.err("Cloudflare routing snapshot rollback failed: {t}", .{err});
    }
};

pub const source_query = "SELECT source, revision FROM flows_run_source WHERE singleton = 1";

pub const SourceRead = struct {
    position: ?routing.Position = null,

    pub fn sink(read_state: *SourceRead) db.RowSink {
        return .{ .context = read_state, .row = read };
    }

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const generation: *SourceRead = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (generation.position != null or fields.len != 2) return error.InvalidStatement;
        const source = try text(fields[0].value);
        if (!validSource(source)) return error.InvalidStatement;
        generation.position = .{ .source = source[0..32].*, .revision = @intCast(try stamp(fields[1].value)) };
    }
};

pub fn validSource(source: []const u8) bool {
    if (source.len != 32) return false;
    for (source) |byte| {
        if (!std.ascii.isDigit(byte) and (byte < 'a' or byte > 'f')) return false;
    }
    return true;
}

const Session = struct {
    store: *SqliteStore,
    allocator: Allocator,
    state_bytes_left: usize,

    fn close(context: ?*anyopaque, io: Io) void {
        const session: *Session = @ptrCast(@alignCast(context orelse return));
        const store = session.store;
        store.rollback(io);
        store.gate.unlock(io);
        session.allocator.destroy(session);
    }

    fn get(context: ?*anyopaque) Error!*Session {
        return @ptrCast(@alignCast(context orelse return error.RouteFailed));
    }

    fn query(session: *Session, io: Io, allocator: Allocator, sql: []const u8, args: []const db.Value, sink: db.RowSink) Error!void {
        _ = session.store.client.execute(allocator, io, sql, args, sink) catch |err| return sqlError(err);
    }

    fn lineage(context: ?*anyopaque, allocator: Allocator, io: Io, id: []const u8) Error![]const routing.Round {
        const session = try get(context);
        return session.readRounds(allocator, io,
            \\WITH binding(id) AS (SELECT COALESCE(lineage_id, run_id) FROM flows_runs WHERE run_id = ?1)
            \\SELECT f.run_id, f.status, f.state_json FROM flows_runs f, binding b
            \\WHERE f.lineage_id = b.id OR (f.run_id = b.id AND (f.lineage_id IS NULL OR f.lineage_id = b.id))
            \\ORDER BY COALESCE(f.round_ordinal, 0), f.run_id
            \\LIMIT ?2
        , &.{ .{ .text = id }, .{ .integer = max_rows + 1 } }, max_rows);
    }

    fn latest(context: ?*anyopaque, allocator: Allocator, io: Io, id: []const u8) Error!?routing.Round {
        const session = try get(context);
        const rows = try session.readRounds(allocator, io,
            \\WITH binding(id) AS (SELECT COALESCE(lineage_id, run_id) FROM flows_runs WHERE run_id = ?1)
            \\SELECT run_id, status, state_json FROM flows_runs
            \\WHERE run_id = COALESCE(
            \\    (SELECT f.run_id FROM flows_runs f, binding b WHERE f.lineage_id = b.id
            \\     ORDER BY f.round_ordinal DESC, f.run_id DESC LIMIT 1),
            \\    (SELECT run_id FROM flows_runs WHERE run_id = ?1)
            \\)
        , &.{.{ .text = id }}, 1);
        defer allocator.free(rows);
        return if (rows.len == 0) null else rows[0];
    }

    fn readRounds(session: *Session, allocator: Allocator, io: Io, sql: []const u8, args: []const db.Value, limit: usize) Error![]const routing.Round {
        var rows: Rounds = .{ .session = session, .allocator = allocator, .limit = limit };
        defer rows.items.deinit(allocator);
        errdefer for (rows.items.items) |row| {
            allocator.free(row.id);
            allocator.free(row.state_json);
        };
        session.query(io, allocator, sql, args, .{ .context = &rows, .row = Rounds.read }) catch |err|
            return if (rows.too_large) error.RouteLimit else err;
        return rows.items.toOwnedSlice(allocator);
    }

    fn links(context: ?*anyopaque, allocator: Allocator, io: Io, id: []const u8, direction: routing.Links) Error![]const []const u8 {
        const session = try get(context);
        const sql = switch (direction) {
            .children => "SELECT child_id, seq FROM flows_run_parents WHERE parent_id = ?1 ORDER BY seq, child_id LIMIT ?2",
            .parents => "SELECT parent_id, seq FROM flows_run_parents WHERE child_id = ?1 ORDER BY seq, parent_id LIMIT ?2",
        };
        var rows: Edges = .{ .allocator = allocator };
        defer rows.items.deinit(allocator);
        errdefer for (rows.items.items) |value| allocator.free(value);
        session.query(io, allocator, sql, &.{ .{ .text = id }, .{ .integer = max_rows + 1 } }, .{
            .context = &rows,
            .row = Edges.read,
        }) catch |err| return if (rows.too_many) error.RouteLimit else err;
        return rows.items.toOwnedSlice(allocator);
    }

    fn nextWake(context: ?*anyopaque, io: Io, id: []const u8) Error!?i64 {
        const session = try get(context);
        const clock = session.store.clock;
        const now = clock.now_ms(clock.context, io);
        if (now < 0 or now > json.max_safe_integer) return error.InvalidRouteState;
        var state: WakeState = .{};
        try session.query(io, session.allocator,
            \\SELECT status, claimed_at_ms, heartbeat_at_ms, cancel_requested_at_ms,
            \\       waiting_reason, waiting_wake_at_ms, waiting_token
            \\FROM flows_runs WHERE run_id = ?1
        , &.{.{ .text = id }}, .{ .context = &state, .row = WakeState.read });
        const run_status = state.status orelse return null;
        if (runs.terminal(run_status)) return null;
        const heartbeat = if (run_status == .running) state.heartbeat orelse return error.InvalidRouteState else null;
        if (state.claimed orelse heartbeat) |held| return @max(now, held + runs.ownership.heartbeat_stale_after_ms);
        if (run_status == .pending or state.cancellation_requested) return now;
        switch (state.waiting) {
            .quarantine => return null,
            .released => return now,
            .other => {},
        }

        var deadline: Deadline = .{};
        try session.query(io, session.allocator,
            \\SELECT CASE WHEN EXISTS (SELECT 1 FROM flows_deferred_completions
            \\                        WHERE execution_id = ?1 AND consumed_at_ms IS NULL)
            \\                   OR EXISTS (SELECT 1 FROM flows_clock_deadlines
            \\                              WHERE execution_id = ?1 AND completed_at_ms IS NULL AND due_at_ms <= ?2)
            \\            THEN ?2
            \\            ELSE (SELECT due_at_ms FROM flows_clock_deadlines
            \\                  WHERE execution_id = ?1 AND completed_at_ms IS NULL
            \\                    AND length(flow_name) > 0 AND length(clock_name) > 0 AND length(deferred_name) > 0
            \\                    AND typeof(due_at_ms) = 'integer' AND due_at_ms BETWEEN 0 AND 9007199254740991
            \\                  ORDER BY due_at_ms LIMIT 1)
            \\       END
        , &.{ .{ .text = id }, .{ .integer = now } }, .{ .context = &deadline, .row = Deadline.read });
        if (!deadline.found) return error.InvalidRouteState;
        return deadline.at;
    }
};

const Rounds = struct {
    session: *Session,
    allocator: Allocator,
    limit: usize,
    items: std.ArrayList(routing.Round) = .empty,
    too_large: bool = false,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const rows: *Rounds = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 3) return error.InvalidStatement;
        const id = try identifier(fields[0].value);
        const run_status = try status(fields[1].value);
        const state = try text(fields[2].value);
        if (rows.items.items.len >= rows.limit or state.len > max_round_state_bytes or state.len > rows.session.state_bytes_left) {
            rows.too_large = true;
            return error.InvalidStatement;
        }
        const saved_id = try rows.allocator.dupe(u8, id);
        errdefer rows.allocator.free(saved_id);
        const saved_state = try rows.allocator.dupe(u8, state);
        errdefer rows.allocator.free(saved_state);
        try rows.items.append(rows.allocator, .{ .id = saved_id, .status = run_status, .state_json = saved_state });
        rows.session.state_bytes_left -= state.len;
    }
};

const Edges = struct {
    allocator: Allocator,
    items: std.ArrayList([]const u8) = .empty,
    too_many: bool = false,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const rows: *Edges = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 2) return error.InvalidStatement;
        if (rows.items.items.len >= max_rows) {
            rows.too_many = true;
            return error.InvalidStatement;
        }
        const id = try identifier(fields[0].value);
        _ = try stamp(fields[1].value);
        const copy = try rows.allocator.dupe(u8, id);
        errdefer rows.allocator.free(copy);
        try rows.items.append(rows.allocator, copy);
    }
};

const WakeState = struct {
    status: ?runs.RunStatus = null,
    claimed: ?i64 = null,
    heartbeat: ?i64 = null,
    cancellation_requested: bool = false,
    waiting: enum { quarantine, released, other } = .other,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const state: *WakeState = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (state.status != null or fields.len != 7) return error.InvalidStatement;
        state.status = try status(fields[0].value);
        state.claimed = try optionalStamp(fields[1].value);
        state.heartbeat = try optionalStamp(fields[2].value);
        state.cancellation_requested = (try optionalStamp(fields[3].value)) != null;
        if (state.status != .running and state.heartbeat != null) return error.InvalidStatement;
        if (fields[4].value == .null) {
            if (fields[5].value != .null or fields[6].value != .null) return error.InvalidStatement;
            return;
        }
        const reason = try text(fields[4].value);
        if (reason.len == 0) return error.InvalidStatement;
        _ = try optionalStamp(fields[5].value);
        if (fields[6].value != .null and (try text(fields[6].value)).len == 0) return error.InvalidStatement;
        if (std.mem.eql(u8, reason, "quarantine")) state.waiting = .quarantine;
        if (std.mem.eql(u8, reason, "released")) state.waiting = .released;
    }
};

const Deadline = struct {
    found: bool = false,
    at: ?i64 = null,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const deadline: *Deadline = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (deadline.found or fields.len != 1) return error.InvalidStatement;
        deadline.at = try optionalStamp(fields[0].value);
        deadline.found = true;
    }
};

fn status(value: db.Value) db.DatabaseError!runs.RunStatus {
    return std.meta.stringToEnum(runs.RunStatus, try text(value)) orelse error.InvalidStatement;
}

fn text(value: db.Value) db.DatabaseError![]const u8 {
    if (value != .text) return error.InvalidStatement;
    return value.text;
}

fn identifier(value: db.Value) db.DatabaseError![]const u8 {
    const id = try text(value);
    const count = json.utf16Length(id) orelse return error.InvalidStatement;
    if (count == 0 or count > 1024 or std.mem.findScalar(u8, id, 0) != null) return error.InvalidStatement;
    return id;
}

fn optionalStamp(value: db.Value) db.DatabaseError!?i64 {
    return if (value == .null) null else try stamp(value);
}

fn stamp(value: db.Value) db.DatabaseError!i64 {
    if (value != .integer or value.integer < 0 or value.integer > json.max_safe_integer) return error.InvalidStatement;
    return value.integer;
}

fn sqlError(err: db.DatabaseError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.InvalidStatement => error.InvalidRouteState,
        else => error.RouteFailed,
    };
}

test "routing rollback failure reports the error and refuses another snapshot" {
    const Fake = struct {
        opened: usize = 0,
        cleanup: ?db.DatabaseError = null,

        fn control(raw: *anyopaque, _: Io, command: db.Command) db.DatabaseError!void {
            const fake: *@This() = @ptrCast(@alignCast(raw));
            switch (command) {
                .begin => fake.opened += 1,
                .rollback => return error.DatabaseIo,
                else => return error.InvalidTransaction,
            }
        }

        fn execute(_: *anyopaque, _: Allocator, _: Io, _: []const u8, _: []const db.Value, sink: ?db.RowSink) db.DatabaseError!u64 {
            const answer = sink orelse return error.InvalidStatement;
            try answer.row(answer.context, &.{
                .{ .name = "source", .value = .{ .text = "0123456789abcdef0123456789abcdef" } },
                .{ .name = "revision", .value = .{ .integer = 7 } },
            });
            return 0;
        }

        fn observed(raw: ?*anyopaque, err: db.DatabaseError) void {
            const fake: *@This() = @ptrCast(@alignCast(raw orelse return));
            fake.cleanup = err;
        }

        fn now(_: ?*anyopaque, _: Io) i64 {
            return 0;
        }
    };
    var fake: Fake = .{};
    var store: SqliteStore = .{
        .client = .{ .context = &fake, .dialect = .sqlite, .read_only = true, .vtable = &.{ .control = Fake.control, .execute = Fake.execute } },
        .clock = .{ .context = null, .now_ms = Fake.now },
        .observer = .{ .context = &fake, .rollback_failed = Fake.observed },
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const backend = store.backend();
    const snapshot = try backend.open(backend.context, allocator, io);
    snapshot.close(snapshot.context, io);
    const reported = fake.cleanup orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("DatabaseIo", @errorName(reported));
    try std.testing.expectError(error.RouteFailed, backend.open(backend.context, allocator, io));
    try std.testing.expectEqual(@as(usize, 1), fake.opened);
}
