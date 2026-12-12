//! SQL-backed deferred replay for the authored WaitFor action.
const std = @import("std");
const db = @import("database.zig");
const effect = @import("effect_exit.zig");
const owner_lock = @import("owned_flow_wait.zig");
const runs = @import("run_store_upstream.zig");
const wait_for = @import("flow_wait_for.zig");
const waits = @import("engine_store_upstream/waits.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Port = wait_for.Port;
const Error = waits.Error || Port.Error;

pub const Store = struct {
    waits: waits.Store,
    owner: runs.OwnerId,

    pub fn port(store: *Store) Port {
        return .{ .context = store, .await_result = awaitResult };
    }

    fn awaitResult(context: ?*anyopaque, allocator: Allocator, io: Io, attempt: wait_for.Attempt) Port.Error!?effect.OwnedExit {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.InvalidWaitState));
        try io.checkCancel();
        if (store.waits.events == null) return error.InvalidWaitState;
        const address = attempt.address;
        const maximum = store.waits.limits.max_address_bytes;
        for ([_][]const u8{ address.flow_name, address.execution_id, address.deferred_name, store.owner.host_id, store.owner.nonce }) |part| {
            if (!owner_lock.validAddressPart(part, maximum)) return error.InvalidWaitState;
        }
        var observation: Observation = .{ .store = store, .allocator = allocator, .address = address };
        errdefer observation.clear();
        const body: db.Body = .{ .context = &observation, .run = Observation.run };
        const transaction = if (store.waits.scope) |tx| tx.savepoint(body) else store.waits.writer.write(body);
        transaction catch |err| return translate(if (err == error.InvalidStatement) observation.refusal orelse err else err);
        return observation.exit;
    }
};

const Observation = struct {
    store: *const Store,
    allocator: Allocator,
    address: waits.DeferredAddress,
    exit: ?effect.OwnedExit = null,
    refusal: ?Error = null,

    fn clear(observation: *Observation) void {
        if (observation.exit) |*exit| exit.deinit();
        observation.exit = null;
    }

    fn run(context: ?*anyopaque, tx: *db.Transaction) db.DatabaseError!void {
        const observation: *Observation = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        observation.clear();
        observation.refusal = null;
        observation.exit = observation.read(tx) catch |err| switch (err) {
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
                observation.refusal = cause;
                return error.InvalidStatement;
            },
        };
    }

    fn read(observation: *Observation, tx: *db.Transaction) Error!?effect.OwnedExit {
        const store = try observation.store.waits.inTransaction(tx);
        const scope: owner_lock.Scope = .{
            .execution = observation.address.execution_id,
            .flow = observation.address.flow_name,
            .owner = observation.store.owner,
        };
        if (!try scope.matches(tx)) return error.FenceLost;
        var received = try store.deferred(observation.allocator, observation.address);
        defer received.deinit();
        const row = received.value orelse return null;
        var exit = try row.decodeExit(observation.allocator);
        errdefer exit.deinit();
        try wait_for.validateExit(exit.value);
        if (row.consumed_at_ms == null) {
            const now = store.clock.now_ms(store.clock.context, tx.writer.io) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |cause| return cause,
                else => return error.InvalidWaitState,
            };
            var consumed = try store.apply(observation.allocator, .{ .consume_deferred = .{ .address = row.address, .at_ms = now } });
            defer consumed.deinit();
        }
        return exit;
    }
};

fn translate(err: Error) Port.Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.CommitUncertain, error.FenceLost, error.InvalidWaitState => |cause| cause,
        error.PublicationFailed, error.RollbackFailed => error.CommitUncertain,
        error.InvalidWait, error.DecodeFailed, error.EngineStateFault, error.InvalidTransaction => error.InvalidWaitState,
        else => error.StoreUnavailable,
    };
}
