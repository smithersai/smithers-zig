//! SQL-backed timer port for the authored Sleep action.
const std = @import("std");
const db = @import("database.zig");
const owner_lock = @import("owned_flow_wait.zig");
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
            if (!owner_lock.validAddressPart(part, limit)) return error.InvalidTimerState;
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
        const scope: owner_lock.Scope = .{ .execution = deadline.execution, .flow = deadline.flow, .owner = owner };
        if (!try scope.matches(tx)) return error.FenceLost;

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
