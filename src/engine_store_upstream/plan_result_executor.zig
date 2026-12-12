//! Durable scalar result execution for keyed sealed and irreversible plan nodes.
const std = @import("std");
const canonical = @import("../canonical.zig");
const attempts = @import("action_attempt.zig");
const admission = @import("attempt_admission.zig");
const provenance = @import("provenance.zig");
const scheduler = @import("plan_scheduler.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const AdmissionGate = admission.Gate;

pub const Result = union(enum) {
    succeeded: ?Json,
    failed: Json,
};

pub const Handler = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, Io, scheduler.Invocation) scheduler.Error!Result,
};

pub const Executor = struct {
    store: attempts.Store,
    admission_gate: *AdmissionGate,
    handler: Handler,
    recover_sealed: ?attempts.RecoveryPermit = null,
    replay_only: bool = false,

    pub fn service(executor: *const Executor) scheduler.Executor {
        return .{ .context = @constCast(executor), .run = drive };
    }

    fn drive(context: ?*anyopaque, arena: Allocator, io: Io, request: scheduler.Invocation) scheduler.Error!scheduler.Outcome {
        const executor: *const Executor = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        const boundary = request.dispatch.boundary;
        // Result-only attempts have no persisted filesystem postimage.
        const removed: []const []const u8 = boundary.removes orelse &.{};
        if (boundary.write_set.len != 0 or removed.len != 0) return error.BoundaryUnavailable;
        const tier: attempts.Tier = switch (request.node.material.kind) {
            .sealed => .sealed,
            .irreversible => .irreversible,
            .compensable => return error.BoundaryUnavailable,
        };
        if (tier == .irreversible and request.attempt != 1) return error.IrreversibleRetryRequiresIdempotencyKey;
        var lease = executor.admission_gate.acquire(arena, request.run.run_id, request.dispatch.key) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |cause| return cause,
            error.AttemptAdmissionBusy => return error.AttemptAdmissionRejected,
        };
        defer lease.release();
        try io.checkCancel();

        var store = executor.store;
        store.history.source = try std.fmt.allocPrint(arena, "{s}/node/{s}", .{ request.run.source_id, request.node.id });
        const invocation: attempts.Invocation = .{
            .flow = request.run.flow,
            .run = request.run.run_id,
            .key = request.dispatch.key,
            .number = request.attempt,
            .tier = tier,
            .nondeterministic = request.node.material.nondeterministic,
        };
        if (executor.replay_only) return replayCommitted(store, arena, invocation, request, true);
        var begun = store.apply(arena, invocation, .{ .begin = request.run.owner }) catch |err| return storageError(err);
        defer begun.deinit();
        switch (begun.value) {
            .started => {},
            .observed => |previous| switch (previous.state) {
                .succeeded, .failed => return replayCommitted(store, arena, invocation, request, false),
                .suspended => return error.AttemptSuspended,
                .running => {
                    if (tier == .irreversible) return error.IrreversibleRetryRequiresIdempotencyKey;
                    const permit = executor.recover_sealed orelse return error.AttemptAdmissionRejected;
                    var recovered = store.apply(arena, invocation, .{ .recover = .{ .owner = request.run.owner, .permit = permit } }) catch |err| return storageError(err);
                    defer recovered.deinit();
                    switch (recovered.value) {
                        .adopted => {},
                        .observed, .finished => return replayCommitted(store, arena, invocation, request, false),
                        else => return error.AttemptAdmissionRejected,
                    }
                },
            },
            else => return error.AttemptAdmissionRejected,
        }
        try io.checkCancel();
        const result = try executor.handler.run(executor.handler.context, arena, io, request);
        const settlement: attempts.Settlement = switch (result) {
            .succeeded => |value| .{ .succeeded = if (value) |json| try encode(arena, json) else null },
            .failed => |failure| .{ .failed = try failureBytes(arena, request, failure) },
        };
        {
            // Once the handler returns, complete the durable finish before
            // acknowledging cancellation to the scheduler.
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            var written = store.apply(arena, invocation, .{ .finish = .{ .owner = request.run.owner, .result = settlement } }) catch |err| return storageError(err);
            defer written.deinit();
            if (written.value != .finished and written.value != .observed) return error.InvalidSettlement;
        }
        try io.checkCancel();
        return switch (result) {
            .succeeded => |value| .{ .built = value },
            .failed => .failed,
        };
    }
};

fn replayCommitted(store: attempts.Store, arena: Allocator, invocation: attempts.Invocation, request: scheduler.Invocation, only: bool) scheduler.Error!scheduler.Outcome {
    var resumed = store.apply(arena, invocation, .{ .converge = request.run.owner }) catch |err| return storageError(err);
    defer resumed.deinit();
    if (resumed.value == .missing) return if (only) error.ReplayRequired else error.InvalidSettlement;
    if (resumed.value != .observed) return error.InvalidSettlement;
    return switch (resumed.value.observed.state) {
        .succeeded => |raw| .{ .clean = if (raw) |bytes| std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidSettlement,
        } else null },
        .failed => |raw| failed: {
            var cause = attempts.cause.Owned.parse(arena, raw, .recorded) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidSettlement,
            };
            defer cause.deinit();
            break :failed .failed;
        },
        .running => if (only) error.ReplayRequired else error.AttemptAdmissionRejected,
        .suspended => error.AttemptSuspended,
    };
}

fn failureBytes(arena: Allocator, request: scheduler.Invocation, failure: Json) scheduler.Error![]u8 {
    const site = try provenance.object(arena, &.{
        .{ "executionId", .{ .string = request.run.run_id } },
        .{ "attempts", .{ .integer = request.attempt } },
        .{ "nodeId", .{ .string = request.node.id } },
    });
    const reason = try provenance.object(arena, &.{
        .{ "_tag", .{ .string = "Fail" } },
        .{ "error", failure },
        .{ "failureSite", site },
    });
    var list: std.json.Array = .init(arena);
    try list.append(reason);
    const cause = try provenance.object(arena, &.{.{ "reasons", .{ .array = list } }});
    return encode(arena, cause);
}

fn encode(arena: Allocator, value: Json) scheduler.Error![]u8 {
    return canonical.serialize(arena, value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidSettlement,
    };
}

fn storageError(err: attempts.Error) scheduler.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled, error.FenceLost => error.Canceled,
        error.AttemptAdmissionRejected => error.AttemptAdmissionRejected,
        error.DecodeFailed, error.AttemptConflict => error.InvalidSettlement,
        error.UnsupportedBoundary => error.BoundaryUnavailable,
        else => error.DispatchFailed,
    };
}
