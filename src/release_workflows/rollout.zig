//! Classify recorded rollout evidence without invoking a deployment host.
const std = @import("std");
const common = @import("common.zig");
const text = @import("../scorers/text.zig");
const Text = []const u8;
const limit = 512;

pub const Error = std.Io.Cancelable || error{ InvalidRolloutPolicy, RolloutReceiptUnavailable, InvalidRolloutReceipt, InvalidCheckEvidence, WorkerQualificationRefused };
pub const Release = struct { version: Text, revision: Text };
pub const Status = enum { captured, prepared, publishing, checking, restoring, passed, failed, refused, @"rolled-back", @"rollback-failed" };
pub const Check = struct { name: Text, status: enum { passed, failed } };
pub const Rollback = enum { @"not-needed", succeeded, failed };
pub const Receipt = struct {
    startedAt: Text,
    updatedAt: Text,
    status: Status,
    previous: ?Release = null,
    candidate: ?Release = null,
    baseline: []const Check = &.{},
    checks: []const Check = &.{},
    failedChecks: []const Text = &.{},
    skippedChecks: []const Text = &.{},
    rollback: Rollback = .@"not-needed",
    reverification: []const Check = &.{},
};

pub const Policy = struct {
    checks: []const Text,
    rollback_checks: []const Text,
    previous_checks: ?[]const Text = null,

    pub fn validate(policy: Policy) Error!void {
        if (!validNames(policy.checks) or !validNames(policy.rollback_checks)) return error.InvalidRolloutPolicy;
        if (policy.previous_checks) |names| if (!validNames(names)) return error.InvalidRolloutPolicy;
        for (policy.rollback_checks) |name| if (!contains(policy.checks, name)) return error.InvalidRolloutPolicy;
    }
};

pub const ReceiptSource = struct {
    context: ?*anyopaque,
    /// Read the latest trusted receipt from a coherent, immutable snapshot.
    last: *const fn (?*anyopaque, std.Io) Error!?Receipt,
};

pub const Recovery = union(enum) { no_interruption, record_refused, restore_baseline: Release, record_rollback_failed };

pub fn isInterrupted(receipt: Receipt) bool {
    return switch (receipt.status) {
        .captured, .prepared, .publishing, .checking, .restoring => true,
        .passed, .failed, .refused, .@"rolled-back", .@"rollback-failed" => false,
    };
}

pub fn checkRecovery(io: std.Io, source: ReceiptSource) Error!Recovery {
    try io.checkCancel();
    return if (try source.last(source.context, io)) |receipt| reconcile(receipt) else .no_interruption;
}

/// Before publication, an interruption can be refused without restoration.
/// Once publication starts, uncertain execution requires the captured baseline.
pub fn reconcile(receipt: Receipt) Error!Recovery {
    if (!common.text(receipt.startedAt, 64) or !common.text(receipt.updatedAt, 64)) return error.InvalidRolloutReceipt;
    if (!isInterrupted(receipt)) return .no_interruption;
    if (receipt.status == .captured or receipt.status == .prepared) return .record_refused;
    const previous = receipt.previous orelse return .record_rollback_failed;
    if (!validRelease(previous)) return .record_rollback_failed;
    return .{ .restore_baseline = previous };
}

pub const CandidateOutcome = enum { passed, failed, rollback_required };

/// Only failure of a check affected by this deployment requests restoration.
pub fn assessCandidate(policy: Policy, receipt: Receipt) Error!CandidateOutcome {
    try policy.validate();
    if (receipt.status != .checking and receipt.status != .publishing) return error.InvalidRolloutReceipt;
    if (receipt.previous == null or !validRelease(receipt.previous.?)) return error.InvalidRolloutReceipt;
    if (receipt.candidate == null or !validRelease(receipt.candidate.?)) return .rollback_required;
    try matches(policy.checks, receipt.checks);
    var failed = false;
    for (receipt.checks) |check| {
        if (check.status == .passed) continue;
        if (contains(policy.rollback_checks, check.name)) return .rollback_required;
        failed = true;
    }
    return if (failed) .failed else .passed;
}

/// A baseline check already red before release cannot turn a successful
/// rollback into a regression. All configured old checks must be reported.
pub fn assessRestored(policy: Policy, receipt: Receipt) Error!Status {
    try policy.validate();
    if (receipt.status != .restoring or receipt.previous == null or !validRelease(receipt.previous.?)) return error.InvalidRolloutReceipt;
    if (receipt.rollback != .succeeded) return .@"rollback-failed";
    const names = policy.previous_checks orelse policy.checks;
    try matches(names, receipt.reverification);
    if (receipt.baseline.len != 0) try matches(names, receipt.baseline);
    const required = policy.previous_checks orelse policy.rollback_checks;
    for (receipt.reverification, 0..) |check, index| {
        if (check.status == .passed or !contains(required, check.name)) continue;
        if (receipt.baseline.len == 0 or receipt.baseline[index].status != .failed) return .@"rollback-failed";
    }
    return .@"rolled-back";
}

fn validRelease(release: Release) bool {
    return common.text(release.version, 256) and common.text(release.revision, 256);
}

fn matches(names: []const Text, checks: []const Check) Error!void {
    if (names.len != checks.len) return error.InvalidCheckEvidence;
    for (names, checks) |name, check| if (!common.equal(name, check.name)) return error.InvalidCheckEvidence;
}

fn validNames(names: []const Text) bool {
    if (names.len == 0 or names.len > limit) return false;
    for (names, 0..) |name, index| if (!common.text(name, 256) or contains(names[0..index], name)) return false;
    return true;
}

fn contains(names: []const Text, name: Text) bool {
    for (names) |one| if (common.equal(one, name)) return true;
    return false;
}

pub const WorkerApp = enum { @"bug-worker" };
pub const WorkerArtifact = struct { revision: Text, sha256: Text };
pub const WorkerQualification = struct {
    app: WorkerApp,
    mainRevision: Text,
    gate: struct { revision: Text, status: enum { passed, failed } },
    artifact: WorkerArtifact,
    adoption: struct {
        artifact: WorkerArtifact,
        status: enum { retained, @"replacement-required" },
        receipt: Text,
    },
};

pub const WorkerEvidence = struct {
    context: ?*anyopaque,
    /// A trusted reader supplies the gate, immutable artifact and adoption
    /// receipts from the same source observation.
    qualification: *const fn (?*anyopaque, std.Io) Error!WorkerQualification,
};

/// Verify the exact qualified Worker bytes against retained adoption and main.
pub fn qualifyWorker(io: std.Io, source: WorkerEvidence, app: WorkerApp, planned: WorkerArtifact) Error!void {
    try io.checkCancel();
    if (planned.revision.len != 40 or !common.lowerHex(planned.revision) or
        planned.sha256.len != 64 or !common.lowerHex(planned.sha256)) return error.WorkerQualificationRefused;
    const evidence = try source.qualification(source.context, io);
    if (evidence.adoption.receipt.len > 4096) return error.WorkerQualificationRefused;
    const receipt = text.trim(evidence.adoption.receipt) orelse return error.WorkerQualificationRefused;
    if (evidence.app != app or !common.equal(planned.revision, evidence.mainRevision) or
        evidence.gate.status != .passed or !common.equal(planned.revision, evidence.gate.revision) or
        !sameWorker(planned, evidence.artifact) or !sameWorker(planned, evidence.adoption.artifact) or
        evidence.adoption.status != .retained or receipt.len == 0) return error.WorkerQualificationRefused;
}

fn sameWorker(left: WorkerArtifact, right: WorkerArtifact) bool {
    return common.equal(left.revision, right.revision) and common.equal(left.sha256, right.sha256);
}
