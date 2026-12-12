//! Durable scalar result execution for keyed sealed and irreversible plan nodes.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const attempts = @import("action_attempt.zig");
const admission = @import("attempt_admission.zig");
const provenance = @import("provenance.zig");
const scheduler = @import("plan_scheduler.zig");
const cache_replay = @import("step_cache_replay.zig");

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

pub const CachePolicy = struct {
    scope: enum { shared, run, flow } = .shared,
    ttl_ms: ?u53 = null,
};

pub const Cache = struct {
    store: cache_replay.Store,
    context: ?*anyopaque,
    policy: *const fn (?*anyopaque, Allocator, Io, scheduler.Invocation) scheduler.Error!?CachePolicy,

    fn lookup(cache: Cache, arena: Allocator, io: Io, request: scheduler.Invocation, invocation: *attempts.Invocation, source: []const u8) scheduler.Error!?scheduler.Outcome {
        const boundary = request.dispatch.boundary;
        if (invocation.tier != .sealed or invocation.nondeterministic or boundary.boundary_mode != .hard) return null;
        const policy = (try cache.policy(cache.context, arena, io, request)) orelse return null;
        const publisher = cache.store.publisher;
        invocation.cache_key = try scopedCacheKey(arena, publisher.journal_services.digest, request, policy.scope);
        const fence = publisher.capture(.{ .execution = invocation.run, .flow = invocation.flow, .owner = request.run.owner }) catch |err| return cacheError(err);
        const reads = try arena.alloc(cache_replay.Read, boundary.read_set.len);
        for (reads, boundary.read_set) |*read, observed| read.* = .{ .path = observed.path, .digest = observed.digest };
        const acquired = cache.store.lookup(arena, .{
            .fence = fence,
            .invocation = invocation.*,
            .source_id = source,
            .declaration = .{ .reads = reads, .mode = boundary.boundary_mode },
            .ttl_ms = policy.ttl_ms,
        }) catch |err| return cacheError(err);
        return switch (acquired) {
            .miss => null,
            .hit => |saved| hit: {
                var entry = saved;
                defer entry.deinit();
                break :hit .{ .clean = try decode(arena, entry.result_json) };
            },
        };
    }
};

/// Unscoped dispatches leave the attempt and cache on the same address.
pub fn scopedCacheKey(arena: Allocator, digest: crypto.Digest, request: scheduler.Invocation, scope: @FieldType(CachePolicy, "scope")) scheduler.Error!?[64]u8 {
    const address = switch (scope) {
        .shared => return null,
        .flow => request.run.flow,
        .run => request.run.run_id,
    };
    const key = request.dispatch.key.text();
    const material = try std.fmt.allocPrint(arena, "{s}\x00scope:{t}:{s}", .{ &key, scope, address });
    defer arena.free(material);
    return try digest.digest(material);
}

pub const Executor = struct {
    store: attempts.Store,
    admission_gate: *AdmissionGate,
    handler: Handler,
    recover_sealed: ?attempts.RecoveryPermit = null,
    replay_only: bool = false,
    cache: ?Cache = null,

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
        var invocation: attempts.Invocation = .{
            .flow = request.run.flow,
            .run = request.run.run_id,
            .key = request.dispatch.key,
            .number = request.attempt,
            .tier = tier,
            .nondeterministic = request.node.material.nondeterministic,
        };
        if (executor.cache) |cache| {
            if (try cache.lookup(arena, io, request, &invocation, store.history.source)) |hit| return hit;
        }
        if (executor.replay_only) return replayCommitted(store, arena, invocation, request, true);
        var begun = store.apply(arena, invocation, .{ .begin = request.run.owner }) catch |err| return storageError(err);
        defer begun.deinit();
        const admitted = switch (begun.value) {
            .started => |row| request.withAttemptFence(row.step_key_digest, false),
            .observed => |previous| switch (previous.state) {
                .succeeded, .failed => return replayCommitted(store, arena, invocation, request, false),
                .suspended => return error.AttemptSuspended,
                .running => resumed: {
                    if (tier == .irreversible) return error.IrreversibleRetryRequiresIdempotencyKey;
                    const permit = executor.recover_sealed orelse return error.AttemptAdmissionRejected;
                    var recovered = store.apply(arena, invocation, .{ .recover = .{ .owner = request.run.owner, .permit = permit } }) catch |err| return storageError(err);
                    defer recovered.deinit();
                    break :resumed switch (recovered.value) {
                        .adopted => |row| request.withAttemptFence(row.step_key_digest, true),
                        .observed, .finished => return replayCommitted(store, arena, invocation, request, false),
                        else => return error.AttemptAdmissionRejected,
                    };
                },
            },
            else => return error.AttemptAdmissionRejected,
        };
        try io.checkCancel();
        const result = try executor.handler.run(executor.handler.context, arena, io, admitted);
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
        .succeeded => |raw| .{ .clean = if (raw) |bytes| try decode(arena, bytes) else null },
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

fn decode(arena: Allocator, bytes: []const u8) scheduler.Error!Json {
    return std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidSettlement,
    };
}

fn cacheError(err: cache_replay.Error) scheduler.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled, error.FenceLost, error.GenerationChanged => error.Canceled,
        error.CacheCorruptionDetected => error.CacheCorruptionDetected,
        error.DigestFailed => error.DigestFailed,
        else => error.DispatchFailed,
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
