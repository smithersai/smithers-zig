const std = @import("std");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const storage = @import("../engine_store.zig");

pub const max_timestamp = (1 << 53) - 1;
pub const max_nodes = @import("../plan/model.zig").maximum_nodes;
pub const PlanStoreError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    InvalidPlan,
    Constraint,
    DecodeFailed,
    PersistenceFailed,
};

pub const PlanStoreErrorCode = enum {
    invalid_plan,
    constraint,
    decode_failed,
    persistence_failed,

    pub const tag = "@smthrs/plan-store/PlanStoreError";

    pub fn fromError(err: PlanStoreError) ?PlanStoreErrorCode {
        return switch (err) {
            error.InvalidPlan => .invalid_plan,
            error.Constraint => .constraint,
            error.DecodeFailed => .decode_failed,
            error.PersistenceFailed => .persistence_failed,
            error.OutOfMemory, error.Canceled => null,
        };
    }
};

pub const RecordResult = union(enum) {
    recorded,
    existing_same,
    conflict: struct { digest: keys.StoredKey },
};

/// Discovery emits a source revision and a separate executable fingerprint.
/// Both coordinates are supplied by the trusted build host.
pub const BuildIdentity = struct {
    source_revision: [40]u8,
    execution_digest: [64]u8,

    pub fn parse(revision: []const u8, digest: []const u8) PlanStoreError!BuildIdentity {
        if (revision.len != 40) return error.Constraint;
        for (revision) |char| switch (char) {
            '0'...'9', 'a'...'f' => {},
            else => return error.Constraint,
        };
        return .{
            .source_revision = revision[0..40].*,
            .execution_digest = crypto.parseDigest(digest) catch return error.Constraint,
        };
    }

    pub fn eql(a: BuildIdentity, b: BuildIdentity) bool {
        return std.mem.eql(u8, &a.source_revision, &b.source_revision) and
            std.mem.eql(u8, &a.execution_digest, &b.execution_digest);
    }
};

pub const Principal = struct { id: []const u8, kind: []const u8 };
pub const Decision = enum { pending, approved, denied };
pub const Scope = enum { once, run, remembered };
pub const ApprovalError = PlanStoreError || error{ Unauthorized, AlreadyResolved, PlanDigestMismatch, BuildIdentityMismatch };
pub const LaunchError = ApprovalError || error{ PlanDenied, ApprovalRequired };

pub const DecisionRequest = struct {
    plan_id: []const u8,
    base_digest: keys.StoredKey,
    build: ?BuildIdentity = null,
    principal: Principal,
    decision: enum { approved, denied },
    scope: Scope = .once,
    decided_at_ms: u64,
};

pub const ApprovalAuthority = struct {
    context: ?*const anyopaque,
    authorize_fn: *const fn (?*const anyopaque, std.Io, DecisionRequest) ApprovalError!void,
};

pub const ApprovalReceipt = struct {
    principal: Principal,
    decided_at_ms: u64,
    scope: ?Scope,
};

pub const Metadata = struct {
    created_at_ms: u64,
    build: ?BuildIdentity,
    decision: Decision,
};

pub const Service = struct {
    context: *const anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        record: *const fn (*const anyopaque, std.mem.Allocator, std.Io, plan.Plan, u64) PlanStoreError!RecordResult,
        append: *const fn (*const anyopaque, std.mem.Allocator, std.Io, plan.Plan) PlanStoreError!void,
        get: *const fn (*const anyopaque, std.mem.Allocator, std.Io, []const u8) PlanStoreError!?plan.Plan,
    };

    pub fn record(service: Service, allocator: std.mem.Allocator, io: std.Io, value: plan.Plan, created_at_ms: u64) PlanStoreError!RecordResult {
        return service.vtable.record(service.context, allocator, io, value, created_at_ms);
    }

    pub fn append(service: Service, allocator: std.mem.Allocator, io: std.Io, value: plan.Plan) PlanStoreError!void {
        return service.vtable.append(service.context, allocator, io, value);
    }

    pub fn get(service: Service, allocator: std.mem.Allocator, io: std.Io, id: []const u8) PlanStoreError!?plan.Plan {
        return service.vtable.get(service.context, allocator, io, id);
    }
};

pub fn fromStore(err: storage.StoreError) PlanStoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.IntegrityMismatch => error.DecodeFailed,
        error.InvalidExecutionId, error.RevisionConflict, error.RevisionOverflow, error.StateTooLarge => error.Constraint,
        else => error.PersistenceFailed,
    };
}

/// The candidate is the next generation of the envelope `current` describes.
pub fn follows(current: plan.Plan, candidate: plan.Plan) bool {
    return current.generation + 1 == candidate.generation and std.mem.eql(u8, current.flow, candidate.flow) and
        std.mem.eql(u8, &current.base_digest.hash, &candidate.base_digest.hash);
}

pub fn fromPlan(err: plan.Error, invalid: PlanStoreError) PlanStoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => invalid,
    };
}

pub fn sameBuild(a: ?BuildIdentity, b: ?BuildIdentity) bool {
    if (a) |left| return if (b) |right| left.eql(right) else false;
    return b == null;
}

pub fn validIdentity(text: []const u8) bool {
    return text.len != 0 and text.len <= 1024 and std.mem.indexOfScalar(u8, text, 0) == null and
        std.unicode.utf8ValidateSlice(text);
}
