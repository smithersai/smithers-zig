//! One durable worker turn for an authored queue.
const std = @import("std");
const db_queue = @import("effect_queue.zig");
const deferred = @import("durable_deferred.zig");
const effect = @import("effect_exit.zig");
const queue = @import("flow_queue.zig");
const retry = @import("retry_policy.zig");
const trace = @import("observability/trace.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = queue.Error || Runtime.Error;
pub const completion_policy: retry.RetryPolicy = .{
    .initial_ms = 500,
    .factor = 1.5,
    .max_ms = 60_000,
    .expiration_ms = 86_400_000,
};
const redelivery_policy: retry.RetryPolicy = .{ .initial_ms = 1_000, .factor = 2, .max_ms = 300_000 };

pub const Item = struct {
    flow: []const u8,
    execution: []const u8,
    handle_action: []const u8,
    complete_action: []const u8,
    token: []const u8,
    payload: Json,
    parent: ?trace.Context,
    lease: Lease,
};

pub const Lease = struct {
    store: db_queue.Store,
    claim: db_queue.Claim,

    /// Renews this acquisition while the injected runtime holds the item.
    /// A false result means another worker can now own the delivery.
    pub fn renew(lease: Lease, allocator: Allocator) db_queue.Error!bool {
        var receipt = try lease.store.apply(allocator, .{ .renew = lease.claim });
        defer receipt.deinit();
        return receipt.outcome.renewed;
    }
};

pub const Runtime = struct {
    context: ?*anyopaque,
    /// Starts or joins the durable item execution. It records the handler
    /// before running completion, so a replay never dispatches a settled handler.
    execute: *const fn (?*anyopaque, Allocator, Io, Item) Runtime.Error!Execution,
    /// Delivers an original stored Exit to its first-writer deferred.
    complete: *const fn (?*anyopaque, Allocator, Io, deferred.Address, []const u8) Runtime.Error!void,

    pub const Execution = union(enum) { delivered, undelivered: []const u8 };
    pub const Error = Allocator.Error || Io.Cancelable || error{ ExecutionUnavailable, CompletionUnavailable, ProgrammingError };
};

pub const Outcome = enum { idle, completed, redelivered, failed, invalid_token, dead_lettered, stale_claim };

pub const Worker = struct {
    name: []const u8,
    store: db_queue.Store,
    runtime: Runtime,
    lease_ms: u64 = 120_000,
    retry_policy: retry.RetryPolicy = redelivery_policy,

    pub fn turn(worker: Worker, allocator: Allocator) Error!Outcome {
        const declaration = try std.mem.concat(allocator, u8, &.{ queue.namespace, worker.name });
        defer allocator.free(declaration);
        try validateRetry(worker.retry_policy);
        var result = try worker.store.apply(allocator, .{ .take = .{
            .queue = declaration,
            .max_attempts = std.math.maxInt(u31),
            .lease_ms = worker.lease_ms,
        } });
        defer result.deinit();
        const batch = result.outcome.taken;
        if (batch.items.len == 0) return if (batch.dead_lettered != 0) .dead_lettered else .idle;
        const item = batch.items[0];
        return worker.deliver(allocator, declaration, item);
    }

    fn deliver(worker: Worker, allocator: Allocator, declaration: []const u8, item: db_queue.Item) Error!Outcome {
        const io = worker.store.writer.io;
        var admitted = queue.openDelivery(allocator, worker.name, item) catch |err| switch (err) {
            error.MalformedToken, error.DeferredMismatch => return worker.finish(allocator, item.claim, .completed, .invalid_token),
            error.InvalidQueuePayload => return worker.finish(allocator, item.claim, .{ .failed = "Queue item schema did not decode" }, .dead_lettered),
            else => |cause| return cause,
        };
        defer admitted.deinit();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const token = admitted.parsed.value.object.get("token") orelse return error.InvalidQueuePayload;
        const address = admitted.token.address;
        const invocation: Item = .{
            .flow = try std.mem.concat(arena, u8, &.{ declaration, "/item" }),
            .execution = address.deferred_name,
            .handle_action = try std.mem.concat(arena, u8, &.{ declaration, "/handle" }),
            .complete_action = try std.mem.concat(arena, u8, &.{ declaration, "/complete" }),
            .token = token.string,
            .payload = admitted.payload,
            .parent = admitted.parent,
            .lease = .{ .store = worker.store, .claim = item.claim },
        };
        const execution = worker.runtime.execute(worker.runtime.context, arena, io, invocation) catch |err|
            return worker.handleFailure(allocator, item.claim, err);
        if (execution == .undelivered) {
            const bytes = execution.undelivered;
            var exit = effect.OwnedExit.parse(arena, bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.DecodeFailed => return worker.finish(allocator, item.claim, .completed, .failed),
            };
            defer exit.deinit();
            switch (exit.value) {
                .value => return worker.finish(allocator, item.claim, .completed, .failed),
                .success => {},
                .failure => |causes| {
                    for (causes) |cause| {
                        if (cause != .interrupt) break;
                    } else return worker.finish(allocator, item.claim, .interrupted, .redelivered);
                    for (causes) |cause| {
                        if (cause == .interrupt) return worker.finish(allocator, item.claim, .completed, .failed);
                    }
                },
            }
            worker.runtime.complete(worker.runtime.context, arena, io, address, bytes) catch |err|
                return worker.handleFailure(allocator, item.claim, err);
        }
        return worker.finish(allocator, item.claim, .completed, .completed);
    }

    fn handleFailure(worker: Worker, allocator: Allocator, claim: db_queue.Claim, err: Runtime.Error) Error!Outcome {
        switch (err) {
            error.Canceled => {
                _ = try worker.finish(allocator, claim, .interrupted, .redelivered);
                return error.Canceled;
            },
            error.OutOfMemory => return error.OutOfMemory,
            error.ProgrammingError => return worker.finish(allocator, claim, .completed, .failed),
            error.ExecutionUnavailable, error.CompletionUnavailable => {
                const delay = worker.retry_policy.nextDelay(claim.attempt, .{}) orelse
                    return worker.finish(allocator, claim, .{ .failed = @errorName(err) }, .failed);
                return worker.finish(allocator, claim, .{
                    .retry = .{ .reason = @errorName(err), .delay_ms = @intFromFloat(@ceil(delay)) },
                }, .redelivered);
            },
        }
    }

    fn finish(worker: Worker, allocator: Allocator, claim: db_queue.Claim, disposition: db_queue.Settlement, outcome: Outcome) Error!Outcome {
        const io = worker.store.writer.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const maximum = worker.store.limits.failure_bytes;
        const bounded = switch (disposition) {
            .failed => |reason| db_queue.Settlement{ .failed = reason[0..@min(reason.len, maximum)] },
            .retry => |data| db_queue.Settlement{ .retry = .{ .reason = data.reason[0..@min(data.reason.len, maximum)], .delay_ms = data.delay_ms } },
            else => disposition,
        };
        var result = try worker.store.apply(allocator, .{ .settle = .{ .claim = claim, .disposition = bounded } });
        defer result.deinit();
        return if (result.outcome.settled) outcome else .stale_claim;
    }
};

fn validateRetry(policy: retry.RetryPolicy) Error!void {
    policy.validate() catch return error.InvalidQueuePayload;
    if (policy.max_ms > std.math.maxInt(u53)) return error.InvalidQueuePayload;
}
