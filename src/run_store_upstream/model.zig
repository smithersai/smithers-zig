//! Owned run projections and the pinned lease compare-and-swap vocabulary.
const std = @import("std");
const run_store = @import("../run_store.zig");
const journal = @import("../journal/model.zig");
const canonical = @import("../canonical.zig");
const bounded_json = @import("../bounded_json.zig");

pub const ownership = run_store.ownership;
pub const OwnerId = run_store.OwnerId;
pub const RunStatus = run_store.RunStatus;
pub const Snapshot = run_store.RunSnapshot;
pub const Error = run_store.RunStoreError;
pub const max_safe = (1 << 53) - 1;
pub const default_state_bytes = 16 * 1024 * 1024;

pub const ClaimOutcome = union(enum) { claimed: i64, not_found, already_claimed, heartbeat_fresh, snapshot_changed };
pub const TakeoverOutcome = union(enum) { claimed: i64, not_found, already_claimed, heartbeat_fresh, snapshot_changed, liveness_unconfirmed };
pub const ClaimAndOwnOutcome = enum { activated, not_found, already_claimed, heartbeat_fresh, snapshot_changed, evidence_required };
pub const ActivateOutcome = enum { activated, claim_lost, snapshot_changed };
pub const AbandonOutcome = enum { abandoned, claim_lost };
pub const RecoverClaimOutcome = enum { recovered, not_found, claim_fresh, claim_changed, liveness_unconfirmed };
pub const HeartbeatOutcome = run_store.HeartbeatOutcome;
pub const RequestCancelOutcome = run_store.RequestCancelOutcome;
pub const TransitionOutcome = run_store.TransitionOutcome;
pub const ReleaseOutcome = enum { transitioned, fence_lost, not_found };
pub const ReleaseStatus = enum { suspended, completed, failed, cancelled };
pub const Fact = enum { claimed, activated, released, stolen, expired };

pub const Claim = struct { owner: OwnerId, granted_at_ms: i64 };
pub const CancellationAcknowledgment = struct { owner: OwnerId, observed_at_ms: i64 };
pub const Position = struct { source: [32]u8, revision: i64, high_water: i64 };

pub const CreateOptions = struct {
    parent_run_id: ?[]const u8 = null,
    lineage_id: ?[]const u8 = null,
    round_ordinal: ?i64 = null,
};

pub const CreateRequest = struct {
    state_json: []const u8,
    options: CreateOptions = .{},
    /// A later engine round must carry the opening round's RunState.maxRounds.
    /// Opaque RunStore payloads use the default.
    inherit_round_limit: bool = false,
};

pub const Row = struct {
    run_id: []const u8,
    snapshot: Snapshot,
    claim: ?Claim,
    created_at_ms: i64,
    started_at_ms: ?i64,
    finished_at_ms: ?i64,
    parent_run_id: ?[]const u8,
    cancel_requested_at_ms: ?i64,
    cancel_acknowledgment: ?CancellationAcknowledgment = null,
    lineage_id: ?[]const u8,
    round_ordinal: ?i64,
    state_json: []const u8,
    position: Position,
};

pub const Read = struct {
    arena: std.heap.ArenaAllocator,
    row: Row,

    pub fn deinit(read: *Read) void {
        read.arena.deinit();
        read.* = undefined;
    }
};

pub const LineageRow = struct {
    run_id: []const u8,
    snapshot: Snapshot,
    claim: ?Claim,
    created_at_ms: i64,
    started_at_ms: ?i64,
    finished_at_ms: ?i64,
    parent_run_id: ?[]const u8,
    cancel_requested_at_ms: ?i64,
    cancel_acknowledgment: ?CancellationAcknowledgment,
    lineage_id: ?[]const u8,
    round_ordinal: ?i64,
    state_json: ?[]const u8,
    position: Position,
};

pub const LineageRead = struct {
    arena: std.heap.ArenaAllocator,
    rows: []const LineageRow,

    pub fn deinit(read: *LineageRead) void {
        read.arena.deinit();
        read.* = undefined;
    }
};

pub fn validTime(ms: i64) bool {
    return ms >= 0 and ms <= max_safe;
}

pub fn terminal(status: RunStatus) bool {
    return run_store.terminal(status);
}

pub fn identifier(value: []const u8) bool {
    _ = journal.identifierLength(value) catch return false;
    return true;
}

pub fn validOwner(owner: OwnerId) bool {
    return owner.pid <= max_safe and identifier(owner.host_id) and identifier(owner.nonce);
}

pub fn sameSnapshot(a: Snapshot, b: Snapshot) bool {
    if (a.status != b.status or a.heartbeatAtMs != b.heartbeatAtMs) return false;
    if (a.owner) |owner| return if (b.owner) |other| owner.eql(other) else false;
    return b.owner == null;
}

pub fn validSnapshot(snapshot: Snapshot) bool {
    if (snapshot.status != .running) return snapshot.owner == null and snapshot.heartbeatAtMs == null;
    return validOwner(snapshot.owner orelse return false) and validTime(snapshot.heartbeatAtMs orelse return false);
}

pub fn validState(allocator: std.mem.Allocator, text: []const u8, max_bytes: usize) std.mem.Allocator.Error!bool {
    if (text.len == 0 or text.len > max_bytes) return false;
    var parsed = canonical.parseLegacyDocument(allocator, text, .{ .max_bytes = max_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer parsed.deinit();
    var admitted = try bounded_json.admit(allocator, parsed.value, .{
        .max_depth = 128,
        .max_members = 100_000,
        .max_total_members = 100_000,
        .max_nodes = 100_000,
    }, .{});
    defer admitted.deinit();
    return admitted == .ok;
}
