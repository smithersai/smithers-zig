//! Persisted plan generations with a verified, append-only history.
const std = @import("std");
const plan = @import("plan.zig");
const keys = @import("keys.zig");
const crypto = @import("crypto.zig");
const storage = @import("engine_store.zig");
const admission = @import("plan_store/admission.zig");
const failures = @import("plan_store/failure.zig");
const model = @import("plan_store/model.zig");
const snapshot = @import("plan_store/snapshot.zig");

pub const sql = @import("plan_store/sql.zig");
pub const migrations = @import("plan_store/migrations.zig").set;
pub const testing = @import("plan_store/sql_conformance.zig");

const Allocator = std.mem.Allocator;
pub const PlanStoreError = model.PlanStoreError;
pub const PlanStoreErrorCode = model.PlanStoreErrorCode;
pub const PlanStoreFailure = failures.PlanStoreFailure;
pub const Diagnostics = failures.Diagnostics;
pub const RecordResult = model.RecordResult;
pub const Service = model.Service;
pub const BuildIdentity = model.BuildIdentity;
pub const Decision = model.Decision;
pub const DecisionRequest = model.DecisionRequest;
pub const Principal = model.Principal;
pub const Scope = model.Scope;
pub const ApprovalAuthority = model.ApprovalAuthority;
pub const ApprovalError = model.ApprovalError;
pub const LaunchError = model.LaunchError;
pub const ApprovalReceipt = model.ApprovalReceipt;
pub const Metadata = model.Metadata;

pub const PlanStore = struct {
    storage: storage.Store,
    digest: crypto.Digest,
    max_transaction_retries: u8 = 16,
    /// Receives the pinned error value when record, append or get is refused.
    diagnostics: ?*Diagnostics = null,

    pub fn service(store: *const PlanStore) Service {
        return .{ .context = store, .vtable = &vtable };
    }

    const vtable: Service.VTable = .{ .record = recordService, .append = appendService, .get = getService };

    fn recordService(ctx: *const anyopaque, allocator: Allocator, io: std.Io, value: plan.Plan, at: u64) PlanStoreError!RecordResult {
        const store: *const PlanStore = @ptrCast(@alignCast(ctx));
        return store.record(allocator, io, value, at);
    }

    fn appendService(ctx: *const anyopaque, allocator: Allocator, io: std.Io, value: plan.Plan) PlanStoreError!void {
        const store: *const PlanStore = @ptrCast(@alignCast(ctx));
        return store.append(allocator, io, value);
    }

    fn getService(ctx: *const anyopaque, allocator: Allocator, io: std.Io, id: []const u8) PlanStoreError!?plan.Plan {
        const store: *const PlanStore = @ptrCast(@alignCast(ctx));
        return store.get(allocator, io, id);
    }

    pub fn record(store: *const PlanStore, allocator: Allocator, io: std.Io, value: plan.Plan, at: u64) PlanStoreError!RecordResult {
        return store.recordWithBuild(allocator, io, value, at, null);
    }

    pub fn recordWithBuild(
        store: *const PlanStore,
        allocator: Allocator,
        io: std.Io,
        value: plan.Plan,
        at: u64,
        build: ?BuildIdentity,
    ) PlanStoreError!RecordResult {
        var diagnostics: Diagnostics = .{};
        defer diagnostics.report(store.diagnostics);
        return store.recordVerified(allocator, io, value, at, build, &diagnostics) catch |err| return diagnostics.settle(err);
    }

    fn recordVerified(
        store: *const PlanStore,
        allocator: Allocator,
        io: std.Io,
        value: plan.Plan,
        at: u64,
        build: ?BuildIdentity,
        diagnostics: *Diagnostics,
    ) PlanStoreError!RecordResult {
        if (admission.record(value)) |broken| return diagnostics.refuse(broken);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var verified = plan.verify(value, scratch, store.digest) catch |err| return diagnostics.unverified(err, .invalid_plan);
        defer verified.deinit();
        if (at > model.max_timestamp) return error.Constraint;
        if (build) |pin| _ = try BuildIdentity.parse(&pin.source_revision, &pin.execution_digest);
        const key = try snapshot.storageId(scratch, store.digest, verified.plan_id);
        var wire: snapshot.Wire = .{
            .created_at_ms = at,
            .build = build,
            .plan_json = try snapshot.encodePlan(scratch, verified, error.InvalidPlan),
            .frames = &.{},
            .terminal = null,
        };
        const frame = try snapshot.makeFrame(scratch, store.digest, verified, wire, 0);
        wire.frames = &.{frame};
        const bytes = try std.json.Stringify.valueAlloc(scratch, wire, .{});
        for (0..@as(usize, store.max_transaction_retries) + 1) |_| {
            var attempt: std.heap.ArenaAllocator = .init(allocator);
            defer attempt.deinit();
            const temp = attempt.allocator();
            if (try store.read(temp, temp, io, key, verified.plan_id)) |existing| {
                var found = existing.value;
                defer found.deinit();
                const base_matches = std.mem.eql(u8, &found.base_digest.hash, &verified.digest.hash);
                if (base_matches and (build == null or model.sameBuild(existing.wire.build, build))) return .existing_same;
                return .{ .conflict = .{ .digest = found.digest } };
            }
            _ = store.storage.commit(temp, io, key, null, bytes) catch |err| switch (err) {
                error.RevisionConflict => continue,
                else => return model.fromStore(err),
            };
            return .recorded;
        }
        return error.Constraint;
    }

    pub fn append(store: *const PlanStore, allocator: Allocator, io: std.Io, value: plan.Plan) PlanStoreError!void {
        var diagnostics: Diagnostics = .{};
        defer diagnostics.report(store.diagnostics);
        return store.appendVerified(allocator, io, value, &diagnostics) catch |err| return diagnostics.settle(err);
    }

    fn appendVerified(store: *const PlanStore, allocator: Allocator, io: std.Io, value: plan.Plan, diagnostics: *Diagnostics) PlanStoreError!void {
        if (admission.append(value)) |broken| return diagnostics.refuse(broken);
        const moved: PlanStoreFailure = .{
            .code = .constraint,
            .message = .{ .append_moved = .{ .plan_id = value.plan_id, .generation = value.generation } },
        };
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var verified = plan.verify(value, scratch, store.digest) catch |err| return diagnostics.unverified(err, .invalid_plan);
        defer verified.deinit();
        const key = try snapshot.storageId(scratch, store.digest, verified.plan_id);
        const encoded = try snapshot.encodePlan(scratch, verified, error.InvalidPlan);
        for (0..@as(usize, store.max_transaction_retries) + 1) |_| {
            var attempt: std.heap.ArenaAllocator = .init(allocator);
            defer attempt.deinit();
            const temp = attempt.allocator();
            var existing = (try store.read(temp, temp, io, key, verified.plan_id)) orelse return diagnostics.refuse(moved);
            defer existing.value.deinit();
            if (!model.follows(existing.value, verified)) return diagnostics.refuse(moved);
            if (!try extends(temp, existing.value, verified)) {
                return diagnostics.refuse(.{ .code = .constraint, .message = .{ .append_diverged = value.plan_id } });
            }
            const previous = existing.wire.frames;
            existing.wire.plan_json = encoded;
            const frame = try snapshot.makeFrame(temp, store.digest, verified, existing.wire, existing.value.nodes.len);
            const frames = try temp.alloc(snapshot.Frame, previous.len + 1);
            @memcpy(frames[0..previous.len], previous);
            frames[previous.len] = frame;
            existing.wire.frames = frames;
            const bytes = try std.json.Stringify.valueAlloc(temp, existing.wire, .{});
            _ = store.storage.commit(temp, io, key, existing.revision, bytes) catch |err| switch (err) {
                error.RevisionConflict => continue,
                else => return model.fromStore(err),
            };
            return;
        }
        return error.Constraint;
    }

    /// The caller owns the returned verified plan.
    pub fn get(store: *const PlanStore, allocator: Allocator, io: std.Io, id: []const u8) PlanStoreError!?plan.Plan {
        var diagnostics: Diagnostics = .{};
        defer diagnostics.report(store.diagnostics);
        return store.getVerified(allocator, io, id) catch |err| return diagnostics.settle(err);
    }

    fn getVerified(store: *const PlanStore, allocator: Allocator, io: std.Io, id: []const u8) PlanStoreError!?plan.Plan {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const key = try snapshot.storageId(scratch, store.digest, id);
        const current = (try store.read(scratch, allocator, io, key, id)) orelse return null;
        return current.value;
    }

    /// Retrieves a historical generation and verifies its original approval digest.
    pub fn getGeneration(
        store: *const PlanStore,
        allocator: Allocator,
        io: std.Io,
        id: []const u8,
        generation: u32,
    ) PlanStoreError!?plan.Plan {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const key = try snapshot.storageId(scratch, store.digest, id);
        var current = (try store.read(scratch, scratch, io, key, id)) orelse return null;
        defer current.value.deinit();
        if (generation >= current.wire.frames.len) return null;
        const frame = current.wire.frames[generation];
        var past = current.value;
        past.generation = frame.generation;
        past.digest = keys.StoredKey.parse(&frame.digest) catch return error.DecodeFailed;
        past.nodes = past.nodes[0..frame.through_nodes];
        const bytes = try snapshot.encodePlan(scratch, past, error.DecodeFailed);
        return plan.decode(allocator, store.digest, bytes) catch |err| return model.fromPlan(err, error.DecodeFailed);
    }

    pub fn metadata(store: *const PlanStore, allocator: Allocator, io: std.Io, id: []const u8) PlanStoreError!?Metadata {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const key = try snapshot.storageId(scratch, store.digest, id);
        var current = (try store.read(scratch, scratch, io, key, id)) orelse return null;
        defer current.value.deinit();
        return .{
            .created_at_ms = current.wire.created_at_ms,
            .build = current.wire.build,
            .decision = if (current.wire.terminal) |terminal| terminal.decision else .pending,
        };
    }

    /// A decision binds a trusted principal to the original digest and executable build.
    pub fn decide(
        store: *const PlanStore,
        allocator: Allocator,
        io: std.Io,
        authority: ApprovalAuthority,
        request: DecisionRequest,
    ) ApprovalError!void {
        if (!model.validIdentity(request.principal.id) or !model.validIdentity(request.principal.kind) or
            std.mem.eql(u8, request.principal.kind, "agent")) return error.Unauthorized;
        if (request.decided_at_ms > model.max_timestamp) return error.Constraint;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var captured = request;
        captured.plan_id = try scratch.dupe(u8, request.plan_id);
        captured.principal.id = try scratch.dupe(u8, request.principal.id);
        captured.principal.kind = try scratch.dupe(u8, request.principal.kind);
        const key = try snapshot.storageId(scratch, store.digest, captured.plan_id);
        const decision: Decision = if (captured.decision == .approved) .approved else .denied;
        const receipt: ApprovalReceipt = .{
            .principal = captured.principal,
            .decided_at_ms = captured.decided_at_ms,
            .scope = if (decision == .approved) captured.scope else null,
        };
        for (0..@as(usize, store.max_transaction_retries) + 1) |_| {
            var attempt: std.heap.ArenaAllocator = .init(allocator);
            defer attempt.deinit();
            const temp = attempt.allocator();
            var current = (try store.read(temp, temp, io, key, captured.plan_id)) orelse return error.Constraint;
            defer current.value.deinit();
            try requireIdentity(current, captured.base_digest, captured.build);
            try authority.authorize_fn(authority.context, io, captured);
            if (current.wire.terminal != null) return error.AlreadyResolved;
            const seed = try snapshot.headerSeal(temp, store.digest, current.value, current.wire);
            current.wire.terminal = .{
                .decision = decision,
                .receipt = receipt,
                .seal = try snapshot.terminalSeal(temp, store.digest, seed, decision, receipt),
            };
            const bytes = try std.json.Stringify.valueAlloc(temp, current.wire, .{});
            _ = store.storage.commit(temp, io, key, current.revision, bytes) catch |err| switch (err) {
                error.RevisionConflict => continue,
                else => return model.fromStore(err),
            };
            return;
        }
        return error.Constraint;
    }

    /// Returns an owned plan only if the caller's launch still matches its approval.
    pub fn requireApproved(
        store: *const PlanStore,
        allocator: Allocator,
        io: std.Io,
        id: []const u8,
        base: keys.StoredKey,
        build: ?BuildIdentity,
    ) LaunchError!plan.Plan {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const key = try snapshot.storageId(scratch, store.digest, id);
        var current = (try store.read(scratch, allocator, io, key, id)) orelse return error.Constraint;
        errdefer current.value.deinit();
        try requireIdentity(current, base, build);
        const decision = current.wire.terminal orelse return error.ApprovalRequired;
        if (decision.decision == .denied) return error.PlanDenied;
        return current.value;
    }

    fn read(store: *const PlanStore, arena: Allocator, allocator: Allocator, io: std.Io, key: []const u8, id: []const u8) PlanStoreError!?View {
        const raw = (store.storage.load(arena, io, key) catch |err| return model.fromStore(err)) orelse return null;
        const wire = try snapshot.readWire(arena, raw.bytes);
        return .{
            .revision = raw.revision,
            .wire = wire,
            .value = try snapshot.inspect(arena, allocator, store.digest, id, wire),
        };
    }
};

const View = struct { revision: u64, wire: snapshot.Wire, value: plan.Plan };

fn requireIdentity(current: View, base: keys.StoredKey, build: ?BuildIdentity) ApprovalError!void {
    if (!std.mem.eql(u8, &current.value.base_digest.hash, &base.hash)) return error.PlanDigestMismatch;
    if (!model.sameBuild(current.wire.build, build)) return error.BuildIdentityMismatch;
}

/// The candidate repeats every stored node ahead of its newest generation.
fn extends(allocator: Allocator, current: plan.Plan, candidate: plan.Plan) PlanStoreError!bool {
    if (current.nodes.len >= candidate.nodes.len or
        candidate.nodes[current.nodes.len].generation != candidate.generation) return false;
    var prefix = candidate;
    prefix.generation = current.generation;
    prefix.digest = current.digest;
    prefix.nodes = candidate.nodes[0..current.nodes.len];
    const expected = try snapshot.encodePlan(allocator, current, error.DecodeFailed);
    defer allocator.free(expected);
    const supplied = try snapshot.encodePlan(allocator, prefix, error.InvalidPlan);
    defer allocator.free(supplied);
    return std.mem.eql(u8, expected, supplied);
}

test {
    _ = @import("plan_store/conformance.zig");
}
