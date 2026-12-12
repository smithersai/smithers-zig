//! SQL-backed timer port for the authored Sleep action.
const std = @import("std");
const db = @import("database.zig");
const runs = @import("run_store_upstream.zig");
const sleep = @import("flow_sleep.zig");
const waits = @import("engine_store_upstream/waits.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const EngineError = waits.Error || sleep.Timer.Error;

pub const Store = struct {
    waits: waits.Store,
    owner: runs.OwnerId,

    pub fn timer(store: *Store) sleep.Timer {
        return .{ .context = store, .wait = wait };
    }

    fn wait(context: ?*anyopaque, allocator: Allocator, io: Io, deadline: sleep.Deadline) sleep.Timer.Error!sleep.Timer.Status {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.InvalidTimerState));
        try io.checkCancel();
        if (store.waits.events == null) return error.InvalidTimerState;
        const limit = store.waits.limits.max_address_bytes;
        for ([_][]const u8{ deadline.execution, deadline.flow, deadline.clock_name, deadline.deferred_name, store.owner.host_id, store.owner.nonce }) |part| {
            if (part.len == 0 or part.len > limit or std.mem.indexOfScalar(u8, part, 0) != null or !std.unicode.utf8ValidateSlice(part))
                return error.InvalidTimerState;
        }
        var operation: Operation = .{ .store = store, .allocator = allocator, .deadline = deadline };
        const body: db.Body = .{ .context = &operation, .run = Operation.run };
        const result = if (store.waits.scope) |tx| tx.savepoint(body) else store.waits.writer.write(body);
        result catch |err| return mapError(if (err == error.InvalidStatement) operation.refusal orelse err else err);
        return operation.status orelse error.InvalidTimerState;
    }
};

const Operation = struct {
    store: *const Store,
    allocator: Allocator,
    deadline: sleep.Deadline,
    status: ?sleep.Timer.Status = null,
    refusal: ?EngineError = null,

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const op: *Operation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        op.refusal = null;
        op.status = op.apply(tx) catch |err| switch (err) {
            error.OutOfMemory,
            error.Canceled,
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |cause| return cause,
            else => |cause| {
                op.refusal = cause;
                return error.InvalidStatement;
            },
        };
    }

    fn apply(op: *Operation, tx: *db.Transaction) EngineError!sleep.Timer.Status {
        const store = try op.store.waits.inTransaction(tx);
        const deadline = op.deadline;
        const owner = op.store.owner;
        const lock = switch (tx.writer.client.dialect) {
            .sqlite => owner_sqlite,
            .postgres => owner_postgres,
        };
        if (owner.pid == 0 or owner.pid > std.math.maxInt(i64)) return error.InvalidTimerState;
        var matched = false;
        _ = try tx.execute(lock, &.{
            .{ .text = deadline.execution },
            .{ .text = deadline.flow },
            .{ .text = owner.host_id },
            .{ .integer = @intCast(owner.pid) },
            .{ .text = owner.nonce },
        }, .{ .context = &matched, .row = matchedRow });
        if (!matched) return error.FenceLost;

        const address: waits.ClockAddress = .{
            .execution_id = deadline.execution,
            .flow_name = deadline.flow,
            .clock_name = deadline.clock_name,
        };
        var registration = try store.apply(op.allocator, .{ .schedule_clock = .{
            .owner = owner,
            .row = .{ .address = address, .deferred_name = deadline.deferred_name, .due_at_ms = deadline.wake_at_ms },
        } });
        defer registration.deinit();
        const row = switch (registration.value.schedule_clock) {
            .scheduled, .existing => |saved| saved,
        };
        if (!std.mem.eql(u8, row.deferred_name, deadline.deferred_name)) return error.InvalidTimerState;
        const target: waits.DeferredAddress = .{
            .flow_name = deadline.flow,
            .execution_id = deadline.execution,
            .deferred_name = deadline.deferred_name,
        };
        var existing = try store.deferred(op.allocator, target);
        defer existing.deinit();
        if (existing.value) |ready| return op.consume(store, ready);

        const now = try readTime(store);
        if (now < row.due_at_ms) return .{ .waiting_at = row.due_at_ms };
        var fire = try store.apply(op.allocator, .{ .fire_due_clock = address });
        defer fire.deinit();
        return switch (fire.value.fire_due_clock) {
            .not_due => .{ .waiting_at = row.due_at_ms },
            .not_found => error.InvalidTimerState,
            .fired => |report| switch (report.ready) {
                .completed, .existing => |ready| op.consume(store, ready.row),
                .not_found => error.InvalidTimerState,
            },
        };
    }

    fn consume(op: *Operation, store: waits.Store, row: waits.DeferredRow) EngineError!sleep.Timer.Status {
        var exit = try row.decodeExit(op.allocator);
        defer exit.deinit();
        if (exit.value != .success or exit.value.success != null) return error.InvalidTimerState;
        if (row.consumed_at_ms == null) {
            var consumed = try store.apply(op.allocator, .{ .consume_deferred = .{ .address = row.address, .at_ms = try readTime(store) } });
            defer consumed.deinit();
        }
        return .fired;
    }
};

fn readTime(store: waits.Store) EngineError!i64 {
    const now = store.clock.now_ms(store.clock.context, store.writer.io) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        else => return error.InvalidTimerState,
    };
    if (now < 0 or now > sleep.latest_deadline) return error.InvalidTimerState;
    return now;
}

fn matchedRow(context: ?*anyopaque, fields: []const db.Field) db.DatabaseError!void {
    const matched: *bool = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
    if (matched.* or fields.len != 1 or fields[0].value != .integer or fields[0].value.integer != 1) return error.Schema;
    matched.* = true;
}

fn mapError(err: EngineError) sleep.Timer.Error {
    return switch (err) {
        error.OutOfMemory,
        error.Canceled,
        error.FenceLost,
        error.InvalidTimerState,
        error.CommitUncertain,
        error.StoreUnavailable,
        => |cause| cause,
        error.PublicationFailed, error.RollbackFailed => error.CommitUncertain,
        error.InvalidWait, error.DecodeFailed, error.EngineStateFault, error.InvalidTransaction => error.InvalidTimerState,
        else => error.StoreUnavailable,
    };
}

const owner_sqlite =
    "SELECT 1 FROM flows_runs WHERE run_id=?1 AND status='running' AND owner_pid=?4" ++
    " AND CAST(run_id AS BLOB)=CAST(?1 AS BLOB) AND json_type(state_json,'$.flowName')='text'" ++
    " AND CAST(execution_flow AS BLOB)=CAST(?2 AS BLOB)" ++
    " AND CAST(owner_host_id AS BLOB)=CAST(?3 AS BLOB) AND CAST(owner_nonce AS BLOB)=CAST(?5 AS BLOB)";
const owner_postgres =
    "SELECT 1 FROM flows_runs WHERE run_id=$1 AND status='running' AND owner_pid=$4" ++
    " AND pg_catalog.convert_to(run_id,'UTF8')=pg_catalog.convert_to($1,'UTF8')" ++
    " AND pg_catalog.jsonb_typeof(state_json::jsonb #> '{flowName}')='string'" ++
    " AND pg_catalog.convert_to(execution_flow,'UTF8')=pg_catalog.convert_to($2,'UTF8')" ++
    " AND pg_catalog.convert_to(owner_host_id,'UTF8')=pg_catalog.convert_to($3,'UTF8')" ++
    " AND pg_catalog.convert_to(owner_nonce,'UTF8')=pg_catalog.convert_to($5,'UTF8') FOR UPDATE";
