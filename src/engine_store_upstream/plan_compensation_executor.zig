//! Optional compensable-action adapter for the native plan scheduler.
const std = @import("std");
const admission = @import("attempt_admission.zig");
const attempts = @import("action_attempt.zig");
const compensation = @import("action_compensation.zig");
const history = @import("plan_boundary_executor_history.zig");
const publisher = @import("step_cache_publish.zig");
const scheduler = @import("plan_scheduler.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = scheduler.Error;
const StorageError = compensation.Error || publisher.Error;

pub const Work = struct {
    scheduled: scheduler.Invocation,
    durable: compensation.ReplayRequest,
};

pub const Handler = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, Io, Work, bool) compensation.Error!attempts.Settlement,
};

pub const Binding = struct {
    action_kind: []const u8,
    idempotency_key: ?[]const u8 = null,
    host: compensation.Host,
    /// Holds the trusted workspace authority separately from the scheduler's
    /// per-key gate. Its quiescence check also covers an earlier incarnation.
    permit: compensation.Permit,
    /// A definition can survive in a plan after its executable body is erased.
    handler: ?Handler,
};

pub const Selection = struct {
    context: ?*anyopaque,
    /// Selects authorized workspace and body services without mutating the
    /// workspace. Called only when the durable records do not answer.
    bind: *const fn (?*anyopaque, Allocator, Io, Work) Error!?Binding,
};

pub const Executor = struct {
    fallback: scheduler.Executor,
    store: attempts.Store,
    gate: *admission.Gate,
    selection: Selection,
    replay_only: bool = false,

    pub fn service(executor: *const Executor) scheduler.Executor {
        return .{ .context = @constCast(executor), .run = dispatch };
    }

    fn dispatch(context: ?*anyopaque, arena: Allocator, io: Io, request: scheduler.Invocation) Error!scheduler.Outcome {
        const self: *const Executor = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        if (request.node.material.kind != .compensable)
            return self.fallback.run(self.fallback.context, arena, io, request);

        var lease = self.gate.acquire(arena, request.run.run_id, request.dispatch.key) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |problem| return problem,
            error.AttemptAdmissionBusy => return error.AttemptAdmissionRejected,
        };
        defer lease.release();
        try io.checkCancel();

        var store = self.store;
        store.history.source = try std.fmt.allocPrint(arena, "{s}/node/{s}", .{ request.run.source_id, request.node.id });
        const fences: publisher.Publisher = .{
            .journal_store = store.history.store,
            .journal_services = store.history.services,
            .clock = store.clock,
            .consensus = store.consensus,
        };
        const fence = fences.capture(.{ .execution = request.run.run_id, .flow = request.run.flow, .owner = request.run.owner }) catch |err| return storageError(err);
        var scheduled = request;
        scheduled.action_context = .{};
        const work: Work = .{
            .scheduled = scheduled,
            .durable = .{
                .invocation = .{
                    .run = request.run.run_id,
                    .flow = request.run.flow,
                    .key = request.dispatch.key,
                    .number = request.attempt,
                    .tier = .compensable,
                    .nondeterministic = request.node.material.nondeterministic,
                },
                .owner = request.run.owner,
                .generation = fence.generation,
            },
        };
        var replayed = compensation.replay(store, arena, work.durable) catch |err| return storageError(err);
        defer replayed.deinit();
        try io.checkCancel();
        if (replayed.value) |result| return project(arena, result, true);
        if (self.replay_only) return error.ReplayRequired;

        const selected = (try self.selection.bind(self.selection.context, arena, io, work)) orelse return error.BoundaryUnavailable;
        const handler = selected.handler orelse return error.DispatchFailed;
        const compensable: compensation.Store = .{ .attempts = store, .host = selected.host, .permit = selected.permit };
        var body: Body = .{ .handler = handler, .work = work };
        const command: compensation.Request = .{
            .invocation = work.durable.invocation,
            .owner = work.durable.owner,
            .generation = work.durable.generation,
            .action_kind = selected.action_kind,
            .idempotency_key = selected.idempotency_key,
        };
        var outcome = compensable.drive(arena, command, .{ .context = &body, .run = Body.run }) catch |err| return storageError(err);
        defer outcome.deinit();
        try io.checkCancel();
        return switch (outcome.value) {
            .replayed => |result| project(arena, result, true),
            .settled => |result| project(arena, result, false),
            .preserved => |disposition| switch (disposition) {
                .parked => error.AttemptSuspended,
                .released => error.Canceled,
                .cancelled => error.InvalidSettlement,
            },
        };
    }
};

const Body = struct {
    handler: Handler,
    work: Work,

    fn run(context: ?*anyopaque, allocator: Allocator, io: Io, request: compensation.Request, redispatch: bool) compensation.Error!attempts.Settlement {
        const body: *Body = @ptrCast(@alignCast(context orelse return error.InvalidAttempt));
        var work = body.work;
        work.scheduled.action_context = request.action_context;
        return body.handler.run(body.handler.context, allocator, io, work, redispatch);
    }
};

fn project(arena: Allocator, result: compensation.Result, replayed: bool) Error!scheduler.Outcome {
    switch (result) {
        .succeeded => |value| {
            const parsed = if (value) |raw| std.json.parseFromSliceLeaky(std.json.Value, arena, raw, .{ .allocate = .alloc_always }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidSettlement,
            } else null;
            return if (replayed) .{ .clean = parsed } else .{ .built = parsed };
        },
        .failed => |cause| return switch (try history.classifyFailure(arena, cause)) {
            .failed => .failed,
            .conflicted => .conflicted,
        },
        .suspended => return error.AttemptSuspended,
    }
}

fn storageError(err: StorageError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled, error.FenceLost, error.GenerationChanged => error.Canceled,
        error.AttemptAdmissionRejected => error.AttemptAdmissionRejected,
        error.InvalidAttempt, error.DecodeFailed, error.AttemptConflict => error.InvalidSettlement,
        error.SnapshotBoundaryRequired, error.SnapshotUnavailable, error.SnapshotLimitExceeded => error.BoundaryUnavailable,
        error.DigestFailed => error.DigestFailed,
        else => error.DispatchFailed,
    };
}
