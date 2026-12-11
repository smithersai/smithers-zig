//! Atomic source- and execution-fenced routing writes on SQLite.
const std = @import("std");
const db = @import("../database.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const routing = @import("routing.zig");
const reader = @import("routing_sql.zig");
const model = @import("routing_sql_write_model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = model.Error;
pub const Scope = model.Scope;
pub const Batch = model.Batch;
pub const Mutation = model.Mutation;
pub const Admission = model.Admission;
pub const Transition = model.Transition;
pub const Link = model.Link;
pub const Completion = model.Completion;
pub const Deadline = model.Deadline;
pub const Outcome = union(enum) { committed: routing.Position, duplicate: routing.Position };

/// The migrated routing schema is supplied by the caller. A writer borrows
/// the same source and authority for its lifetime, across connection restarts.
pub const SqliteWriter = struct {
    writer: *db.DurableWriter,
    digest: crypto.Digest,
    scope: Scope,

    /// Installs the routing receipt table in the migrated database, fenced by
    /// the source identity so an old writer cannot adopt a rebuilt database.
    pub fn initialize(store: SqliteWriter) Error!void {
        if (store.writer.client.dialect != .sqlite) return error.RouteFailed;
        if (!reader.validSource(&store.scope.source) or !routing.identifier(store.scope.execution_id))
            return error.InvalidRouteState;
        const Init = struct {
            expected: [32]u8,
            same: bool = false,

            fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
                const request: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                request.same = false;
                const position = try sourcePosition(tx);
                if (!std.mem.eql(u8, &position.source, &request.expected)) return error.Constraint;
                request.same = true;
                _ = try tx.execute(
                    \\CREATE TABLE IF NOT EXISTS flows_routing_receipts (
                    \\  source TEXT NOT NULL,
                    \\  scope_id TEXT NOT NULL,
                    \\  operation_id TEXT NOT NULL,
                    \\  fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
                    \\  revision INTEGER NOT NULL CHECK(revision BETWEEN 0 AND 9007199254740991),
                    \\  PRIMARY KEY(source, scope_id, operation_id)
                    \\)
                , &.{}, null);
            }
        };
        var request: Init = .{ .expected = store.scope.source };
        store.writer.write(.{ .context = &request, .run = Init.run }) catch |err| {
            if (err == error.Constraint and !request.same) return error.SourceChanged;
            return sqlError(err);
        };
    }

    /// Identical requests with the same operation ID return their original
    /// receipt after a restart, even if the source has since advanced.
    pub fn publish(store: SqliteWriter, allocator: Allocator, io: Io, batch: Batch) Error!Outcome {
        try io.checkCancel();
        if (store.writer.client.dialect != .sqlite) return error.RouteFailed;
        const fingerprint = block: {
            var authority = try store.scope.validate(allocator);
            defer authority.deinit(allocator);
            try batch.validate(allocator, io, authority);
            // The receipt fingerprints the observed position and ordered
            // mutation body. Its key carries the separate scope.
            const encoded = try std.json.Stringify.valueAlloc(allocator, .{ .v = @as(u8, 1), .expected = batch.expected, .mutations = batch.mutations }, .{});
            defer allocator.free(encoded);
            break :block store.digest.hash(encoded) catch return error.RouteFailed;
        };
        try io.checkCancel();
        var operation: Operation = .{ .scope = store.scope, .batch = batch, .fingerprint = fingerprint };
        store.writer.write(.{ .context = &operation, .run = Operation.run }) catch |err| {
            if (operation.outcome != null and
                (err == error.DatabaseIo or err == error.RollbackFailed or err == error.UnknownDatabaseFailure))
                return error.CommitUncertain;
            if (err != error.RollbackFailed) if (operation.failure) |failure| return failure;
            return sqlError(err);
        };
        return operation.outcome orelse error.RouteFailed;
    }
};

const Operation = struct {
    scope: Scope,
    batch: Batch,
    fingerprint: [32]u8,
    outcome: ?Outcome = null,
    failure: ?Error = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const operation: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        operation.outcome = null;
        operation.failure = null;
        const initial = try sourcePosition(tx);
        if (!std.mem.eql(u8, &initial.source, &operation.scope.source)) return operation.refuse(error.SourceChanged);
        const receipt_key: [3]db.Value = .{ model.text(&initial.source), model.text(operation.scope.execution_id), model.text(operation.batch.operation_id) };
        var receipt: Receipt = .{};
        _ = try tx.execute(
            "SELECT fingerprint, revision FROM flows_routing_receipts WHERE source=? AND scope_id=? AND operation_id=?",
            &receipt_key,
            .{ .context = &receipt, .row = Receipt.read },
        );
        if (receipt.revision) |revision| {
            if (revision > initial.revision) return error.InvalidStatement;
            if (!std.mem.eql(u8, &operation.fingerprint, &receipt.fingerprint)) return operation.refuse(error.IntentConflict);
            operation.outcome = .{ .duplicate = .{ .source = initial.source, .revision = revision } };
            return;
        }
        if (initial.revision != operation.batch.expected.revision) return operation.refuse(error.SnapshotChanged);

        var session: Session = .{ .tx = tx, .scope = operation.scope };
        if (operation.scope.owner != null) session.guardOwner(operation.scope.execution_id) catch |err| return operation.project(err, &session);
        var changed = false;
        for (operation.batch.mutations) |mutation| {
            const applied = session.apply(mutation) catch |err| return operation.project(err, &session);
            changed = changed or applied;
        }
        var final = try sourcePosition(tx);
        if (!std.mem.eql(u8, &initial.source, &final.source) or final.revision < initial.revision)
            return error.InvalidStatement;
        if (changed and final.revision == initial.revision) {
            // Evidence-only writes can change routes without updating a run
            // row. Advance the routing fence in the same transaction.
            if (initial.revision == json.max_safe_integer) return operation.refuse(error.RouteLimit);
            const count = try tx.execute("UPDATE flows_run_source SET revision=revision+1 WHERE singleton=1 AND source=? AND revision=?", &.{
                model.text(&initial.source), .{ .integer = @intCast(initial.revision) },
            }, null);
            if (count != 1) return operation.refuse(error.SnapshotChanged);
            final.revision += 1;
        }
        const count = try tx.execute(
            "INSERT INTO flows_routing_receipts (source,scope_id,operation_id,fingerprint,revision) VALUES (?,?,?,?,?)",
            &(receipt_key ++ [_]db.Value{ .{ .blob = &operation.fingerprint }, .{ .integer = @intCast(final.revision) } }),
            null,
        );
        if (count != 1) return error.InvalidStatement;
        operation.outcome = .{ .committed = final };
    }

    fn project(operation: *Operation, err: Error, session: *const Session) db.DatabaseError {
        if (session.db_error) |driver| return driver;
        return operation.refuse(err);
    }

    fn refuse(operation: *Operation, err: Error) db.DatabaseError {
        operation.failure = err;
        return error.Constraint;
    }
};

const Receipt = struct {
    revision: ?u64 = null,
    fingerprint: [32]u8 = undefined,

    fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
        const receipt: *Receipt = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (receipt.revision != null or fields.len != 2 or fields[0].value != .blob or fields[0].value.blob.len != 32 or
            fields[1].value != .integer or fields[1].value.integer < 0 or fields[1].value.integer > json.max_safe_integer)
            return error.InvalidStatement;
        receipt.fingerprint = fields[0].value.blob[0..32].*;
        receipt.revision = @intCast(fields[1].value.integer);
    }
};

fn sourcePosition(tx: *db.Transaction) db.DatabaseError!routing.Position {
    var read: reader.SourceRead = .{};
    _ = try tx.execute(reader.source_query, &.{}, read.sink());
    return read.position orelse error.InvalidStatement;
}

const Session = struct {
    tx: *db.Transaction,
    scope: Scope,
    db_error: ?db.DatabaseError = null,

    fn apply(session: *Session, mutation: Mutation) Error!bool {
        return switch (mutation) {
            .admit => |entry| session.admit(entry),
            .transition => |change| session.transition(change),
            .link => |edge| session.link(edge),
            .complete_deferred => |change| session.completeDeferred(change),
            .consume_deferred => |change| session.consumeDeferred(change.address, change.consumed_at_ms),
            .schedule_clock => |deadline| session.scheduleClock(deadline),
            .complete_clock => |change| session.completeClock(change.address, change.completed_at_ms),
        };
    }

    fn execute(session: *Session, sql: []const u8, args: []const db.Value) Error!bool {
        const count = session.tx.execute(sql, args, null) catch |err| return session.driverError(err);
        if (count > 1) return error.InvalidRouteState;
        return count == 1;
    }

    fn exists(session: *Session, sql: []const u8, args: []const db.Value) Error!bool {
        const Found = struct {
            fn read(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const found: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                if (found.* or fields.len != 1 or fields[0].value != .integer) return error.InvalidStatement;
                found.* = true;
            }
        };
        var found = false;
        _ = session.tx.execute(sql, args, .{ .context = &found, .row = Found.read }) catch |err| return session.driverError(err);
        return found;
    }

    fn driverError(session: *Session, err: db.DatabaseError) Error {
        session.db_error = err;
        return sqlError(err);
    }

    fn runExists(session: *Session, id: []const u8) Error!void {
        if (!try session.exists("SELECT 1 FROM flows_runs WHERE run_id=?", &.{model.text(id)}))
            return error.ExecutionNotFound;
    }

    fn guardOwner(session: *Session, id: []const u8) Error!void {
        const owner = session.scope.owner orelse return error.FenceLost;
        if (!try session.exists(
            "SELECT 1 FROM flows_runs WHERE run_id=? AND status='running' " ++
                "AND owner_host_id=? AND owner_pid=? AND owner_nonce=? AND claim_host_id IS NULL",
            &.{ model.text(id), model.text(owner.host_id), .{ .integer = @intCast(owner.pid) }, model.text(owner.nonce) },
        )) return error.FenceLost;
    }

    fn admit(session: *Session, entry: Admission) Error!bool {
        const params: [6]db.Value = .{
            model.text(entry.id),
            model.time(entry.created_at_ms),
            model.text(entry.parent_run_id),
            model.text(if (entry.lineage) |lineage| lineage.id else null),
            model.time(if (entry.lineage) |lineage| @intCast(lineage.ordinal) else null),
            model.text(entry.state_json),
        };
        if (try session.exists("SELECT 1 FROM flows_runs WHERE run_id=?", params[0..1])) {
            if (try session.exists(
                "SELECT 1 FROM flows_runs WHERE run_id=?1 AND status='pending' AND created_at_ms=?2 " ++
                    "AND parent_run_id IS ?3 AND lineage_id IS ?4 AND round_ordinal IS ?5 AND state_json=?6",
                &params,
            )) return false;
            return error.IntentConflict;
        }
        if (entry.parent_run_id) |parent| try session.runExists(parent);
        if (entry.lineage) |lineage| {
            const membership = "(lineage_id = ?1 OR (run_id = ?1 AND lineage_id IS NULL))";
            if (!try session.exists(
                "SELECT 1 FROM flows_runs WHERE run_id = ?1 AND " ++ membership ++
                    " AND EXISTS (SELECT 1 FROM flows_runs WHERE run_id = ?2 AND " ++ membership ++ ")" ++
                    " AND ?3 > (SELECT MAX(COALESCE(round_ordinal,0)) FROM flows_runs WHERE " ++ membership ++ ")",
                &.{ model.text(lineage.id), model.text(entry.parent_run_id), .{ .integer = @intCast(lineage.ordinal) } },
            )) return error.InvalidRouteState;
        }
        return session.execute(
            "INSERT INTO flows_runs (run_id,status,created_at_ms,parent_run_id,lineage_id,round_ordinal,state_json) VALUES (?1,'pending',?2,?3,?4,?5,?6)",
            &params,
        );
    }

    fn transition(session: *Session, change: Transition) Error!bool {
        try session.guardOwner(change.id);
        const waiting = change.waiting;
        const guard_sql: []const u8 = switch (change.cancel_guard) {
            .any => transition_sql,
            .cancel_absent => transition_sql ++ " AND cancel_requested_at_ms IS NULL",
            .cancel_present => transition_sql ++ " AND cancel_requested_at_ms IS NOT NULL",
        };
        const updated = try session.execute(guard_sql, &.{
            model.text(change.id),                                   model.text(@tagName(change.status)),                     model.text(change.state_json),                          model.time(change.finished_at_ms),
            model.text(if (waiting) |value| value.reason else null), model.time(if (waiting) |value| value.wakeAt else null), model.text(if (waiting) |value| value.token else null), model.text(if (waiting) |value| value.request else null),
        });
        if (!updated) return error.GuardFailed;
        return true;
    }

    const transition_sql =
        \\UPDATE flows_runs SET status=?2, state_json=?3, finished_at_ms=?4,
        \\  waiting_reason=?5, waiting_wake_at_ms=?6, waiting_token=?7, waiting_request=?8,
        \\  owner_host_id=CASE WHEN ?2='running' THEN owner_host_id END,
        \\  owner_pid=CASE WHEN ?2='running' THEN owner_pid END,
        \\  owner_nonce=CASE WHEN ?2='running' THEN owner_nonce END,
        \\  heartbeat_at_ms=CASE WHEN ?2='running' THEN heartbeat_at_ms END
        \\WHERE run_id=?1
    ;

    fn link(session: *Session, edge: Link) Error!bool {
        try session.runExists(edge.child);
        try session.runExists(edge.parent);
        const params: []const db.Value = &.{ model.text(edge.child), model.text(edge.parent) };
        if (try session.exists("SELECT 1 FROM flows_run_parents WHERE child_id=?1 AND parent_id=?2", params)) return false;
        if (try session.exists("SELECT 1 FROM flows_run_parents WHERE parent_id=? LIMIT 1", params[0..1]))
            try session.guardCycle(edge);

        if (!try session.execute(
            "INSERT INTO flows_run_parents(child_id,parent_id,seq) " ++
                "SELECT ?1,?2,previous+1 FROM (SELECT COALESCE(MAX(seq),0) AS previous FROM flows_run_parents) WHERE previous < 9007199254740991",
            params,
        )) return error.RouteLimit;
        return true;
    }

    fn guardCycle(session: *Session, edge: Link) Error!void {
        const cap = routing.max_routes * 4;
        const Walk = struct {
            visited: ?i64 = null,
            cycle: bool = false,

            fn row(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
                const walk: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
                if (walk.visited != null or fields.len != 2 or fields[0].value != .integer or fields[1].value != .integer)
                    return error.InvalidStatement;
                walk.visited = fields[0].value.integer;
                const hit = fields[1].value.integer;
                if (hit != 0 and hit != 1) return error.InvalidStatement;
                walk.cycle = hit == 1;
            }
        };
        var walk: Walk = .{};
        _ = session.tx.execute(
            "WITH RECURSIVE ancestors(id) AS (" ++
                "SELECT ?2 UNION SELECT edges.parent_id FROM flows_run_parents edges JOIN ancestors ON edges.child_id=ancestors.id LIMIT ?3" ++
                ") SELECT count(*), EXISTS (SELECT 1 FROM ancestors WHERE id=?1) FROM ancestors",
            &.{ model.text(edge.child), model.text(edge.parent), .{ .integer = cap + 1 } },
            .{ .context = &walk, .row = Walk.row },
        ) catch |err| return session.driverError(err);
        if (walk.cycle) return error.RunParentCycleError;
        const visited = walk.visited orelse return error.InvalidRouteState;
        if (visited <= 0) return error.InvalidRouteState;
        if (visited > cap) return error.RouteLimit;
    }

    fn completeDeferred(session: *Session, change: Completion) Error!bool {
        try session.runExists(change.address.execution_id);
        return session.execute(
            "INSERT INTO flows_deferred_completions (flow_name,execution_id,deferred_name,exit_json,metadata_json,completed_at_ms) " ++
                "VALUES (?,?,?,?,?,?) ON CONFLICT (flow_name,execution_id,deferred_name) DO NOTHING",
            &(address(change.address) ++ [_]db.Value{ model.text(change.exit_json), model.text(change.metadata_json), model.time(change.completed_at_ms) }),
        );
    }

    fn consumeDeferred(session: *Session, key: model.DeferredAddress, consumed_at: i64) Error!bool {
        return session.execute(
            "UPDATE flows_deferred_completions SET consumed_at_ms=?4 WHERE flow_name=?1 AND execution_id=?2 AND deferred_name=?3 AND consumed_at_ms IS NULL",
            &(address(key) ++ [_]db.Value{model.time(consumed_at)}),
        );
    }

    fn scheduleClock(session: *Session, deadline: Deadline) Error!bool {
        try session.guardOwner(deadline.address.execution_id);
        return session.execute(
            "INSERT INTO flows_clock_deadlines (flow_name,execution_id,clock_name,deferred_name,due_at_ms) " ++
                "VALUES (?,?,?,?,?) ON CONFLICT (flow_name,execution_id,clock_name) DO NOTHING",
            &(address(deadline.address) ++ [_]db.Value{ model.text(deadline.deferred_name), model.time(deadline.due_at_ms) }),
        );
    }

    fn completeClock(session: *Session, key: model.ClockAddress, completed_at: i64) Error!bool {
        if (try session.execute(
            "UPDATE flows_clock_deadlines SET completed_at_ms=?4 WHERE flow_name=?1 AND execution_id=?2 AND clock_name=?3 AND completed_at_ms IS NULL",
            &(address(key) ++ [_]db.Value{model.time(completed_at)}),
        )) return true;
        if (!try session.exists(
            "SELECT 1 FROM flows_clock_deadlines WHERE flow_name=?1 AND execution_id=?2 AND clock_name=?3",
            &address(key),
        )) return error.ExecutionNotFound;
        return false;
    }

    fn address(key: anytype) [3]db.Value {
        return .{ model.text(key.flow), model.text(key.execution_id), model.text(key.name) };
    }
};

fn sqlError(err: db.DatabaseError) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.InvalidStatement, error.Schema => error.InvalidRouteState,
        else => error.RouteFailed,
    };
}
