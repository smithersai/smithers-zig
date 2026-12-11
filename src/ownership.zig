//! Ownership lease and liveness evidence shared by the run store and journal.
const std = @import("std");
const journal = @import("journal.zig");

pub const OwnerId = journal.OwnerId;
pub const heartbeat_interval_ms = 1000;
pub const heartbeat_stale_after_ms = 30_000;
pub const heartbeat_skew_allowance_ms = 10_000;
pub const heartbeat_write_tolerance_ms = heartbeat_stale_after_ms - heartbeat_skew_allowance_ms - heartbeat_interval_ms;

pub const EvidenceKind = enum { @"same-host-pid-dead", @"cross-host-unreachable-stale", @"lease-expired" };

pub const LivenessEvidence = struct {
    expected_owner: OwnerId,
    checked_at_ms: i64,
    kind: EvidenceKind,

    pub fn matches(evidence: LivenessEvidence, owner: OwnerId, claimant: OwnerId, now_ms: i64) bool {
        if (!evidence.expected_owner.eql(owner) or evidence.checked_at_ms != now_ms) return false;
        return switch (evidence.kind) {
            .@"same-host-pid-dead" => sameHostIncarnation(owner, claimant),
            .@"cross-host-unreachable-stale" => !sameHostIncarnation(owner, claimant),
            .@"lease-expired" => true,
        };
    }

    pub fn provesDeath(evidence: LivenessEvidence, claimant: OwnerId) bool {
        return evidence.kind == .@"same-host-pid-dead" and evidence.expected_owner.pid != claimant.pid;
    }
};

pub const LivenessContext = struct {
    claimant: OwnerId,
    heartbeat_at_ms: ?i64,
    now_ms: i64,
};

pub const LivenessCheck = struct {
    context: ?*anyopaque,
    probe: *const fn (?*anyopaque, std.Io, OwnerId, LivenessContext) std.Io.Cancelable!bool,

    pub const lease: LivenessCheck = .{ .context = null, .probe = leaseLiveness };
    pub const single_incarnation: LivenessCheck = .{ .context = null, .probe = singleIncarnationLiveness };
};

pub fn sameHostIncarnation(owner: OwnerId, claimant: OwnerId) bool {
    return std.mem.eql(u8, owner.host_id, claimant.host_id);
}

pub fn leaseFresh(heartbeat_at_ms: ?i64, now_ms: i64) bool {
    const stamp = heartbeat_at_ms orelse return false;
    return stamp >= now_ms -| heartbeat_stale_after_ms;
}

fn leaseLiveness(_: ?*anyopaque, _: std.Io, _: OwnerId, input: LivenessContext) std.Io.Cancelable!bool {
    return leaseFresh(input.heartbeat_at_ms, input.now_ms);
}

fn singleIncarnationLiveness(_: ?*anyopaque, _: std.Io, owner: OwnerId, input: LivenessContext) std.Io.Cancelable!bool {
    if (sameHostIncarnation(owner, input.claimant) and !owner.eql(input.claimant)) return false;
    return leaseFresh(input.heartbeat_at_ms, input.now_ms);
}

test "evidence is bound to owner, host and exact observation time" {
    const dead: OwnerId = .{ .host_id = "host", .pid = 42, .nonce = "old" };
    const next: OwnerId = .{ .host_id = "host", .pid = 43, .nonce = "next" };
    const remote: OwnerId = .{ .host_id = "remote", .pid = 43, .nonce = "next" };
    const evidence: LivenessEvidence = .{ .expected_owner = dead, .checked_at_ms = 10_000, .kind = .@"same-host-pid-dead" };
    try std.testing.expect(evidence.matches(dead, next, 10_000));
    try std.testing.expect(!evidence.matches(dead, next, 10_001));
    try std.testing.expect(!evidence.matches(dead, remote, 10_000));
    try std.testing.expect(evidence.provesDeath(next));
    try std.testing.expect(!evidence.provesDeath(dead));
    try std.testing.expect(leaseFresh(10_000, 40_000));
    try std.testing.expect(!leaseFresh(10_000, 40_001));
}
