//! Opt-in measured filesystem dispatch for the native plan scheduler.
const std = @import("std");
const rpc = @import("../rpc/json.zig");
const admission = @import("attempt_admission.zig");
const attempts = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const publisher = @import("step_cache_publish.zig");
const replay = @import("step_cache_replay.zig");
const evidence = @import("step_cache_replay_evidence.zig");
const scalar = @import("plan_result_executor.zig");
const scheduler = @import("plan_scheduler.zig");
const history = @import("plan_boundary_executor_history.zig");
const receipts = @import("step_boundary_tree_receipt_wire.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const JSON = std.json.Value;
const Error = scheduler.Error;

pub const Work = struct {
    scheduled: scheduler.Invocation,
    boundary_request: boundary.Request,
};

pub const Receipt = struct {
    destination: snapshot.Identity,
    dispatch: receipts.Stamp,
    manifest: receipts.Stamp,
    result: ?receipts.Stamp,
};

pub const ReceiptedRun = union(enum) {
    /// Declined before executing anything, leaving the ordinary host in charge.
    delegate,
    /// The selected host has established that no physical commit is pending.
    ordinary: attempts.Settlement,
    completed: Receipt,
};

pub const Recovery = struct {
    record: attempts.Record,
    lease: *const admission.Lease,
};

pub const Host = struct {
    context: ?*anyopaque,
    /// Binds trusted measurement and capture to this invocation's authority.
    /// Binding itself does not start the body or mutate the workspace.
    boundary_host: *const fn (?*anyopaque, Allocator, Work) Error!boundary.Host,
    /// Executes within the prepared capability and completes any copy-back.
    /// A diagnosed MaterializationConflict is a typed failed Cause here.
    /// The boundary host then captures evidence from an accepted post-state.
    run: *const fn (?*anyopaque, Allocator, Io, Work, boundary.Prepared) Error!attempts.Settlement,
    /// Reconciles an orphan's workspace by (run, key, attempt). The old
    /// handle, when present, is advisory. Retrying reconciliation must be
    /// safe after a crash between durable adoption and host reconciliation.
    adopt: ?*const fn (?*anyopaque, Allocator, Io, Work, attempts.Record) Error!void = null,
    /// Restores only missing files or tree members. A surviving file or
    /// directory entry is never overwritten, pruned, or removed here.
    restore_missing: ?*const fn (?*anyopaque, Allocator, Io, Work, evidence.Approved) Error!replay.Materialization = null,
    /// A second settlement path for a verified private workspace. A receipt
    /// is returned only after the independently fenced durable finish.
    run_receipted: ?*const fn (?*anyopaque, Allocator, Io, Work, boundary.Store, boundary.Prepared) Error!ReceiptedRun = null,
    /// Configures this lane for recovery of a live bound attempt. The held
    /// lease stays with the scheduler. Absent or unbound attempts cannot run.
    recover_receipted: ?*const fn (?*anyopaque, Allocator, Io, Work, boundary.Store, Recovery) Error!Receipt = null,
};

pub const CacheSelection = struct {
    policy: scalar.CachePolicy = .{},
    host: replay.Host,
    artifacts: publisher.ArtifactEvidence,
};

pub const Cache = struct {
    gate: *scalar.AdmissionGate,
    context: ?*anyopaque,
    select: *const fn (?*anyopaque, Allocator, scheduler.Invocation) Error!?CacheSelection,
};

pub const ExpectedPolicy = struct {
    context: ?*anyopaque,
    admit: *const fn (?*anyopaque, Allocator, Io, scheduler.Invocation) Error!bool,
};

pub const Executor = struct {
    scalars: scheduler.Executor,
    store: attempts.Store,
    publisher: publisher.Publisher,
    attempt_gate: *scalar.AdmissionGate,
    host: Host,
    cache: ?Cache = null,
    expected: ?ExpectedPolicy = null,
    recover: ?attempts.RecoveryPermit = null,
    canonical_path: evidence.CanonicalPath = .ascii,
    replay_only: bool = false,

    pub fn service(executor: *const Executor) scheduler.Executor {
        return .{ .context = @constCast(executor), .run = dispatch };
    }

    fn dispatch(context: ?*anyopaque, arena: Allocator, io: Io, request: scheduler.Invocation) Error!scheduler.Outcome {
        const self: *const Executor = @ptrCast(@alignCast(context orelse return error.DispatchFailed));
        const measured = request.dispatch.boundary;
        const removals: []const []const u8 = measured.removes orelse &.{};
        if (request.node.material.kind != .sealed or
            (measured.boundary_mode == .hard and request.node.effects.reads.len == 0 and
                measured.read_set.len == 0 and measured.write_set.len == 0 and removals.len == 0))
        {
            return self.scalars.run(self.scalars.context, arena, io, request);
        }
        if (self.store.history.store.writer != self.publisher.journal_store.writer) return error.DispatchFailed;
        if (measured.boundary_mode == .expected) {
            const policy = self.expected orelse return error.BoundaryUnavailable;
            if (!try policy.admit(policy.context, arena, io, request)) return error.BoundaryUnavailable;
        }
        var attempt_lock = self.attempt_gate.acquire(arena, request.run.run_id, request.dispatch.key) catch |err| return admissionError(err);
        defer attempt_lock.release();

        const reads = try arena.alloc(boundary.Read, measured.read_set.len);
        for (reads, measured.read_set) |*read, pin| read.* = .{ .path = pin.path, .digest = pin.digest };
        const descriptor: boundary.Descriptor = .{ .mode = measured.boundary_mode, .reads = reads, .writes = measured.write_set, .removes = removals };
        if (!boundary.validDescriptor(descriptor, self.canonical_path) or !try exactPinsPresent(arena, request, reads)) return error.InvalidBoundary;
        var invocation: attempts.Invocation = .{
            .run = request.run.run_id,
            .flow = request.run.flow,
            .tier = .sealed,
            .key = request.dispatch.key,
            .number = request.attempt,
            .nondeterministic = request.node.material.nondeterministic,
        };
        var shared_lock: ?admission.Lease = null;
        defer if (shared_lock) |*lease| lease.release();
        var selected: ?CacheSelection = null;
        if (descriptor.mode == .hard) {
            if (self.cache) |cache| {
                if (cache.gate == self.attempt_gate) return error.InvalidBoundary;
                selected = try cache.select(cache.context, arena, request);
                if (selected) |settings| {
                    invocation.cache_key = try scalar.scopedCacheKey(arena, self.publisher.journal_services.digest, request, settings.policy.scope);
                    const key = try cacheDigest(self.publisher, invocation);
                    shared_lock = cache.gate.acquire(arena, "engine-cache", .{ .hash = key }) catch |err| return admissionError(err);
                }
            }
        }
        try io.checkCancel();
        const fence = self.publisher.capture(.{ .execution = invocation.run, .flow = invocation.flow, .owner = request.run.owner }) catch |err| return map(err);
        var scheduled = request;
        scheduled.action_context = .{};
        const work: Work = .{ .scheduled = scheduled, .boundary_request = .{ .fence = fence, .invocation = invocation, .descriptor = descriptor } };
        var store = self.store;
        store.history.source = try std.fmt.allocPrint(arena, "{s}/node/{s}", .{ request.run.source_id, request.node.id });
        return self.drive(arena, io, store, work, selected, &attempt_lock);
    }

    fn drive(self: *const Executor, arena: Allocator, io: Io, store: attempts.Store, work: Work, selected: ?CacheSelection, lease: *const admission.Lease) Error!scheduler.Outcome {
        const request = work.boundary_request;
        var redispatch = false;
        var saved = store.apply(arena, request.invocation, .observe) catch |err| return map(err);
        defer saved.deinit();
        if (boundary.recordOf(saved.value)) |previous| {
            switch (previous.state) {
                .succeeded, .failed => return self.replayAttempt(arena, io, store, work, previous, selected),
                .suspended => return error.AttemptSuspended,
                .running => {
                    if (self.replay_only) return error.ReplayRequired;
                    if (self.host.recover_receipted) |recover| {
                        if (previous.copy_back == null) return error.AttemptAdmissionRejected;
                        const prepared = previous.preparation orelse return error.InvalidSettlement;
                        const measured = try self.bind(arena, store, work);
                        const receipt = try recover(self.host.context, arena, io, work, measured, .{ .record = previous, .lease = lease });
                        var committed = try readReceipt(arena, measured, request, prepared, receipt);
                        defer committed.deinit();
                        const completed = boundary.recordOf(committed.value) orelse return error.InvalidSettlement;
                        if (selected) |settings| {
                            if (!try self.publish(arena, measured, work, completed, settings.artifacts)) return .failed;
                        }
                        try io.checkCancel();
                        return .{ .clean = try decodeOptional(arena, completed.state.succeeded) };
                    }
                    if (previous.copy_back != null) return error.AttemptAdmissionRejected;
                    const permit = self.recover orelse return error.AttemptAdmissionRejected;
                    const adopt_host = self.host.adopt orelse return error.AttemptAdmissionRejected;
                    var adopted = store.apply(arena, request.invocation, .{ .recover = .{
                        .owner = request.fence.scope.owner,
                        .permit = permit,
                    } }) catch |err| return map(err);
                    defer adopted.deinit();
                    switch (adopted.value) {
                        .adopted => {
                            try self.checkFence(work);
                            try adopt_host(self.host.context, arena, io, work, previous);
                            try self.checkFence(work);
                            redispatch = true;
                        },
                        .observed, .finished => |observed| return self.replayAttempt(arena, io, store, work, observed, selected),
                        else => return error.AttemptAdmissionRejected,
                    }
                },
            }
        } else if (self.host.recover_receipted != null) {
            return if (self.replay_only) error.ReplayRequired else error.AttemptAdmissionRejected;
        } else if (selected) |settings| {
            const shared: replay.Store = .{
                .publisher = self.publisher,
                .host = settings.host,
                .canonical_path = self.canonical_path,
            };
            var cached = shared.lookup(arena, .{
                .fence = request.fence,
                .invocation = request.invocation,
                .source_id = store.history.source,
                .declaration = request.descriptor,
                .ttl_ms = settings.policy.ttl_ms,
            }) catch |err| return map(err);
            if (cached == .hit) {
                defer cached.hit.deinit();
                return .{ .clean = try decode(arena, cached.hit.result_json) };
            }
            if (cached.miss == .attempt_present) {
                var raced = store.apply(arena, request.invocation, .observe) catch |err| return map(err);
                defer raced.deinit();
                return self.replayAttempt(arena, io, store, work, boundary.recordOf(raced.value) orelse return error.AttemptAdmissionRejected, selected);
            }
        }
        if (self.replay_only) return error.ReplayRequired;

        const measured = try self.bind(arena, store, work);
        var opened = measured.prepare(arena, request) catch |err| return map(err);
        defer opened.deinit();
        const running = boundary.recordOf(opened.value) orelse return error.AttemptAdmissionRejected;
        if (running.state != .running) return self.replayAttempt(arena, io, store, work, running, selected);
        const prepared = running.preparation orelse return error.InvalidSettlement;
        try io.checkCancel();
        try self.checkFence(work);

        var admitted = work;
        admitted.scheduled = work.scheduled.withAttemptFence(running.step_key_digest, redispatch);
        const receipted = if (self.host.run_receipted) |run|
            try run(self.host.context, arena, io, admitted, measured, prepared)
        else
            .delegate;
        const raw: ?attempts.Settlement = switch (receipted) {
            .delegate => try self.host.run(self.host.context, arena, io, admitted, prepared),
            .ordinary => |ordinary| switch (ordinary) {
                .failed, .interrupted => ordinary,
                .succeeded => return error.InvalidSettlement,
            },
            .completed => null,
        };
        var committed = if (raw) |ordinary|
            measured.settle(arena, request, prepared, ordinary) catch |err| return map(err)
        else
            try readReceipt(arena, measured, request, prepared, receipted.completed);
        defer committed.deinit();
        const completed = boundary.recordOf(committed.value) orelse return error.InvalidSettlement;
        if (raw != null and raw.? == .interrupted) return switch (raw.?.interrupted.disposition) {
            .parked => error.AttemptSuspended,
            .released, .cancelled => error.Canceled,
        };
        if (completed.state == .failed) return failedOutcome(arena, completed.state.failed);
        if (completed.state != .succeeded) return error.InvalidSettlement;
        if (selected) |settings| {
            if (!try self.publish(arena, measured, work, completed, settings.artifacts)) return .failed;
        }
        try io.checkCancel();
        return .{ .built = try decodeOptional(arena, completed.state.succeeded) };
    }

    fn replayAttempt(self: *const Executor, arena: Allocator, io: Io, store: attempts.Store, work: Work, previous: attempts.Record, selected: ?CacheSelection) Error!scheduler.Outcome {
        switch (previous.state) {
            .running => return if (self.replay_only) error.ReplayRequired else error.AttemptAdmissionRejected,
            .suspended => return error.AttemptSuspended,
            .failed => |raw| return failedOutcome(arena, raw),
            .succeeded => |raw| {
                const input = work.boundary_request;
                if (input.descriptor.mode == .expected) {
                    var converged = store.apply(arena, input.invocation, .{ .boundary_converge = .{
                        .owner = input.fence.scope.owner,
                        .generation = input.fence.generation,
                    } }) catch |err| return map(err);
                    defer converged.deinit();
                    if (converged.value != .observed or converged.value.observed.state != .succeeded) return error.InvalidSettlement;
                }
                var meta = attempts.cause.parseJson(arena, previous.metadata_json, false) catch |err| return map(err);
                defer meta.deinit();
                const decision = try evidence.admit(arena, work.boundary_request.descriptor, self.canonical_path, meta.value);
                if (decision == .approved) {
                    if (self.host.restore_missing) |restore| {
                        try self.checkFence(work);
                        const restored = try restore(self.host.context, arena, io, work, decision.approved);
                        try self.checkFence(work);
                        if (restored == .corrupt) {
                            const bad = restored.corrupt;
                            if (!decision.approved.names(bad.path, bad.recorded_digest)) return error.InvalidBoundary;
                            return error.CacheCorruptionDetected;
                        }
                    }
                    if (selected) |settings| {
                        const measured = try self.bind(arena, store, work);
                        if (!try self.publish(arena, measured, work, previous, settings.artifacts)) return .failed;
                    }
                }
                return .{ .clean = try decodeOptional(arena, raw) };
            },
        }
    }

    fn checkFence(self: *const Executor, work: Work) Error!void {
        const expected = work.boundary_request.fence;
        const current = self.publisher.capture(expected.scope) catch |err| return map(err);
        if (current.generation != expected.generation) return error.Canceled;
    }

    fn bind(self: *const Executor, arena: Allocator, store: attempts.Store, work: Work) Error!boundary.Store {
        return .{
            .attempts = store,
            .publisher = self.publisher,
            .host = try self.host.boundary_host(self.host.context, arena, work),
            .canonical_path = self.canonical_path,
            .allow_expected = work.boundary_request.descriptor.mode == .expected,
        };
    }

    fn publish(self: *const Executor, arena: Allocator, measured: boundary.Store, work: Work, record: attempts.Record, artifacts: publisher.ArtifactEvidence) Error!bool {
        const recorded = measured.publishCompletion(arena, work.boundary_request, artifacts) catch |err| switch (err) {
            error.CacheLeaseBusy => return true,
            else => return map(err),
        } orelse return true;
        if (recorded.outcome != .conflict) return true;
        const request = work.boundary_request;
        const key = try cacheDigest(self.publisher, request.invocation);
        try history.recordConflict(self.publisher, arena, .{
            .fence = request.fence,
            .key = key,
            .attempted_seq = recorded.recorded_event_seq,
            .finished_at_ms = record.finished_at_ms orelse return error.InvalidSettlement,
            .nondeterministic = request.invocation.nondeterministic,
        });
        return request.invocation.nondeterministic;
    }
};

fn readReceipt(arena: Allocator, store: boundary.Store, request: boundary.Request, prepared: boundary.Prepared, receipt: Receipt) Error!boundary.Owned {
    if (request.descriptor.mode != .hard or !prepared.read_set_verified or receipt.destination.inode == 0)
        return error.InvalidSettlement;
    var committed = store.attempts.apply(arena, request.invocation, .{
        .boundary_check = .{
            .authority = .{ .owner = request.fence.scope.owner, .generation = request.fence.generation },
            .prepared = prepared,
        },
    }) catch |err| return map(err);
    errdefer committed.deinit();
    const record = boundary.recordOf(committed.value) orelse return error.InvalidSettlement;
    if (record.state != .succeeded or record.number != request.invocation.number or record.finished_at_ms == null or record.preparation != null or record.copy_back != null)
        return error.InvalidSettlement;
    const descriptor = store.descriptorDigest(arena, request.descriptor) catch |err| return map(err);
    const hash = store.attempts.history.services.digest;
    const key = request.invocation.key.encode() catch return error.InvalidSettlement;
    const step = try hash.digest(&key);
    if (!std.mem.eql(u8, &descriptor, &prepared.descriptor_digest) or !std.mem.eql(u8, &step, &record.step_key_digest))
        return error.InvalidSettlement;
    const dispatch = receipts.dispatch(arena, hash, request, prepared, store.attempts.history.source, step, receipt.destination) catch |err| return map(err);
    const result: ?receipts.Stamp = if (record.state.succeeded) |bytes| try hash.digest(bytes) else null;
    if (!std.mem.eql(u8, &dispatch, &receipt.dispatch) or !std.meta.eql(result, receipt.result)) return error.InvalidSettlement;
    var metadata = attempts.cause.parseJson(arena, record.metadata_json, false) catch |err| return map(err);
    defer metadata.deinit();
    if (metadata.value != .object) return error.InvalidSettlement;
    const verified = metadata.value.object.get("readSetVerified") orelse return error.InvalidSettlement;
    if (verified != .bool or !verified.bool) return error.InvalidSettlement;
    const admitted = try evidence.admit(arena, request.descriptor, store.canonical_path, metadata.value);
    if (admitted != .approved or admitted.approved.abstract or admitted.approved.trees.len != 0) return error.InvalidSettlement;
    const fields = admitted.approved.boundary.object;
    const identity = fields.get("diffIdentity") orelse return error.InvalidSettlement;
    const declared_outputs = fields.get("declaredOutputs") orelse return error.InvalidSettlement;
    const stamp = receipts.manifest(arena, hash, .{
        .declared_outputs = declared_outputs,
        .diff_identity = identity.string,
        .proof = .complete,
    }) catch |err| return map(err);
    if (!std.mem.eql(u8, &receipt.manifest, &stamp)) return error.InvalidSettlement;
    return committed;
}

fn exactPinsPresent(arena: Allocator, request: scheduler.Invocation, reads: []const boundary.Read) Allocator.Error!bool {
    var measured: std.StringHashMapUnmanaged(void) = .empty;
    defer measured.deinit(arena);
    for (reads) |read| {
        const key = try measured.getOrPut(arena, read.path);
        if (key.found_existing) return false;
    }
    for (request.node.effects.reads) |declaration| {
        var leaf: [1]@import("../plan/file_set.zig").Entry = undefined;
        for (declaration.expand(&leaf)) |entry| switch (entry) {
            .path => |path| if (!measured.contains(path)) return false,
            .glob => {},
            .tree_artifact => return false,
        };
    }
    return true;
}

fn failedOutcome(arena: Allocator, raw: []const u8) Error!scheduler.Outcome {
    return switch (try history.classifyFailure(arena, raw)) {
        .failed => .failed,
        .conflicted => .conflicted,
    };
}

fn cacheDigest(store: publisher.Publisher, invocation: attempts.Invocation) Error![64]u8 {
    if (invocation.cache_key) |key| return key;
    const encoded = invocation.key.encode() catch return error.KeyUncomputable;
    return store.journal_services.digest.digest(&encoded);
}

fn decodeOptional(arena: Allocator, raw: ?[]const u8) Error!?JSON {
    return if (raw) |bytes| try decode(arena, bytes) else null;
}

fn decode(arena: Allocator, bytes: []const u8) Error!JSON {
    rpc.preflight(arena, bytes, .{ .max_frame = attempts.cause.max_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSettlement,
    };
    return std.json.parseFromSliceLeaky(JSON, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSettlement,
    };
}

fn admissionError(err: @import("attempt_admission.zig").Error) Error {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |failure| failure,
        error.AttemptAdmissionBusy => error.AttemptAdmissionRejected,
    };
}

fn map(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled, error.FenceLost, error.GenerationChanged => error.Canceled,
        error.DecodeFailed, error.AttemptConflict => error.InvalidSettlement,
        error.InvalidBoundaryEvidence => error.InvalidBoundary,
        error.AttemptAdmissionRejected, error.BoundaryPreparationChanged => error.AttemptAdmissionRejected,
        error.UnsupportedBoundary => error.BoundaryUnavailable,
        error.CacheCorruptionDetected => error.CacheCorruptionDetected,
        error.DigestFailed => error.DigestFailed,
        else => error.DispatchFailed,
    };
}
