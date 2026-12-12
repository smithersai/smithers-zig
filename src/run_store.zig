//! Revision-fenced run lifecycle state over the injected storage service.
const std = @import("std");
const bounded = @import("bounded_json.zig");
const crypto = @import("crypto.zig");
const storage = @import("engine_store.zig");

pub const ownership = @import("ownership.zig");
pub const OwnerId = ownership.OwnerId;
pub const RunStatus = enum { pending, running, suspended, completed, failed, cancelled };
pub const RunStoreError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    InvalidRun,
    NotFoundRow,
    Constraint,
    DecodeFailed,
    PersistenceFailed,
    CommitUncertain,
};

pub const RunSnapshot = struct {
    status: RunStatus = .pending,
    owner: ?OwnerId = null,
    heartbeatAtMs: ?i64 = null,

    fn eql(left: RunSnapshot, right: RunSnapshot) bool {
        return left.status == right.status and left.heartbeatAtMs == right.heartbeatAtMs and sameOwner(left.owner, right.owner);
    }
};

pub const Waiting = struct {
    reason: []const u8,
    wakeAt: ?i64 = null,
    token: ?[]const u8 = null,
    request: ?[]const u8 = null,
};

pub const LaunchActor = struct {
    id: []const u8,
    kind: []const u8,

    pub fn valid(actor: LaunchActor) bool {
        return validText(actor.id, 4096) and validText(actor.kind, 4096);
    }
};

pub const LaunchReview = struct {
    planId: []const u8,
    planDigest: []const u8,
    executionDigest: ?[]const u8 = null,

    fn valid(review: LaunchReview) bool {
        return validText(review.planId, 4096) and validText(review.planDigest, 4096) and
            (if (review.executionDigest) |pin| validText(pin, 4096) else true);
    }

    pub fn eql(left: LaunchReview, right: LaunchReview) bool {
        if (!std.mem.eql(u8, left.planId, right.planId) or !std.mem.eql(u8, left.planDigest, right.planDigest)) return false;
        const pin = left.executionDigest orelse return right.executionDigest == null;
        return std.mem.eql(u8, pin, right.executionDigest orelse return false);
    }
};

pub const Launch = struct {
    sequence: u64,
    actor: ?LaunchActor = null,
    review: ?LaunchReview = null,

    pub fn valid(launch: Launch) bool {
        if (launch.sequence > (1 << 53) - 1) return false;
        if (launch.actor) |actor| if (!actor.valid()) return false;
        return if (launch.review) |review| review.valid() else true;
    }

    pub fn eql(left: Launch, right: Launch) bool {
        if (left.sequence != right.sequence) return false;
        if (left.actor) |actor| {
            const other = right.actor orelse return false;
            if (!std.mem.eql(u8, actor.id, other.id) or !std.mem.eql(u8, actor.kind, other.kind)) return false;
        } else if (right.actor != null) return false;
        const review = left.review orelse return right.review == null;
        return review.eql(right.review orelse return false);
    }
};

pub const RunRow = struct {
    runId: []const u8,
    createdAtMs: i64,
    startedAtMs: ?i64 = null,
    finishedAtMs: ?i64 = null,
    snapshot: RunSnapshot = .{},
    claim: ?OwnerId = null,
    claimedAtMs: ?i64 = null,
    cancelRequestedAtMs: ?i64 = null,
    cancelAcknowledgedAtMs: ?i64 = null,
    stateJson: []const u8,
    waiting: ?Waiting = null,
    launch: ?Launch = null,
    controlPaused: bool = false,
    controlChangedAtMs: ?i64 = null,
    // A rewind suspends normal claims while retaining the prior wait for rollback.
    rewindAuditId: ?[]const u8 = null,
};

pub const Read = struct {
    revision: u64,
    parsed: std.json.Parsed(RunRow),

    pub fn row(read: *Read) *RunRow {
        return &read.parsed.value;
    }

    pub fn deinit(read: *Read) void {
        read.parsed.deinit();
        read.* = undefined;
    }
};

pub const ClaimOutcome = union(enum) {
    claimed: i64,
    activated,
    not_found,
    already_claimed,
    heartbeat_fresh,
    snapshot_changed,
    evidence_required,
    quarantined,
};

pub const ActivateOutcome = enum { activated, claim_lost, snapshot_changed, quarantined };
pub const HeartbeatOutcome = enum { updated, fence_lost, not_found };
pub const TransitionOutcome = enum { transitioned, fence_lost, guard_failed, not_found };
pub const RequestCancelOutcome = union(enum) { requested: i64, already_requested: i64, not_found, terminal: RunStatus };

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, std.Io) i64,
};

pub const RunStore = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    backend: storage.Store,
    digest: crypto.Digest,
    clock: Clock,

    pub fn create(store: RunStore, id: []const u8, state_json: []const u8) RunStoreError!void {
        return store.createRow(id, state_json, null);
    }

    /// The Control admission service supplies its authenticated actor and sequence.
    /// Mutable executor state is stored separately from this write-once evidence.
    pub fn createLaunched(store: RunStore, id: []const u8, state_json: []const u8, launch: Launch) RunStoreError!void {
        if (!launch.valid() or std.mem.startsWith(u8, id, "plan:")) return error.InvalidRun;
        return store.createRow(id, state_json, launch);
    }

    fn createRow(store: RunStore, id: []const u8, state_json: []const u8, launch: ?Launch) RunStoreError!void {
        try validateState(store.allocator, state_json);
        const created = try store.now();
        const row: RunRow = .{ .runId = id, .createdAtMs = created, .stateJson = state_json, .launch = launch };
        if (!try store.replace(null, row)) return error.Constraint;
    }

    pub fn get(store: RunStore, id: []const u8) RunStoreError!Read {
        const address = try store.key(id);
        var data = (store.backend.load(store.allocator, store.io, &address) catch |err| return normalize(err)) orelse return error.NotFoundRow;
        defer data.deinit(store.allocator);
        const parsed = std.json.parseFromSlice(RunRow, store.allocator, data.bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DecodeFailed,
        };
        if (!std.mem.eql(u8, parsed.value.runId, id)) {
            parsed.deinit();
            return error.DecodeFailed;
        }
        if (parsed.value.launch) |launch| {
            if (!launch.valid() or std.mem.startsWith(u8, id, "plan:")) {
                parsed.deinit();
                return error.DecodeFailed;
            }
        }
        return .{ .revision = data.revision, .parsed = parsed };
    }

    pub fn claim(store: RunStore, id: []const u8, expected: RunSnapshot, claimant: OwnerId, now_ms: i64) RunStoreError!ClaimOutcome {
        try store.validateLease(now_ms, claimant);
        var record = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return .not_found,
            else => |other| return other,
        };
        defer record.deinit();
        const row = record.row();
        if (row.rewindAuditId != null or (row.controlPaused and row.cancelRequestedAtMs == null)) return .quarantined;
        if (row.claim != null) return .already_claimed;
        if (!row.snapshot.eql(expected) or (row.snapshot.status != .pending and row.snapshot.status != .suspended)) {
            return .snapshot_changed;
        }
        row.claim = claimant;
        row.claimedAtMs = now_ms;
        return if (try store.replace(record.revision, row.*)) .{ .claimed = now_ms } else .snapshot_changed;
    }

    pub fn activate(store: RunStore, id: []const u8, claimant: OwnerId, stamp: i64, expected: RunSnapshot) RunStoreError!ActivateOutcome {
        try store.validateLease(stamp, claimant);
        var record = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return .claim_lost,
            else => |other| return other,
        };
        defer record.deinit();
        const row = record.row();
        if (row.rewindAuditId != null or (row.controlPaused and row.cancelRequestedAtMs == null)) return .quarantined;
        if (!sameOwner(row.claim, claimant) or row.claimedAtMs != stamp) return .claim_lost;
        if (!row.snapshot.eql(expected) or terminal(row.snapshot.status)) return .snapshot_changed;
        installOwner(row, claimant, try store.now());
        return if (try store.replace(record.revision, row.*)) .activated else .snapshot_changed;
    }

    pub fn claimAndOwn(
        store: RunStore,
        id: []const u8,
        expected: RunSnapshot,
        owner: OwnerId,
        now_ms: i64,
        evidence: ?ownership.LivenessEvidence,
    ) RunStoreError!ClaimOutcome {
        return store.claimOwned(id, expected, owner, now_ms, evidence, null);
    }

    /// Rewind recovery can acquire the run only under its exact open audit.
    pub fn claimAndOwnForRewind(
        store: RunStore,
        id: []const u8,
        expected: RunSnapshot,
        owner: OwnerId,
        now_ms: i64,
        evidence: ?ownership.LivenessEvidence,
        audit_id: []const u8,
    ) RunStoreError!ClaimOutcome {
        if (!validText(audit_id, 4096)) return error.InvalidRun;
        return store.claimOwned(id, expected, owner, now_ms, evidence, audit_id);
    }

    fn claimOwned(
        store: RunStore,
        id: []const u8,
        expected: RunSnapshot,
        owner: OwnerId,
        now_ms: i64,
        evidence: ?ownership.LivenessEvidence,
        audit_id: ?[]const u8,
    ) RunStoreError!ClaimOutcome {
        try store.validateLease(now_ms, owner);
        var record = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return .not_found,
            else => |other| return other,
        };
        defer record.deinit();
        const row = record.row();
        if (!permittedAudit(row.rewindAuditId, audit_id)) return .quarantined;
        if (row.controlPaused and row.cancelRequestedAtMs == null and audit_id == null) return .quarantined;
        if (row.claim != null) return .already_claimed;
        if (!row.snapshot.eql(expected) or terminal(row.snapshot.status)) return .snapshot_changed;
        if (row.snapshot.owner) |current| {
            if (!current.eql(owner)) {
                const proof = if (evidence) |candidate| candidate.matches(current, owner, now_ms) else false;
                if (ownership.leaseFresh(row.snapshot.heartbeatAtMs, now_ms) and !(proof and evidence.?.provesDeath(owner))) {
                    return .heartbeat_fresh;
                }
                if (!proof) return .evidence_required;
            }
        }
        installOwner(row, owner, @max(row.snapshot.heartbeatAtMs orelse 0, now_ms));
        return if (try store.replace(record.revision, row.*)) .activated else .snapshot_changed;
    }

    pub fn heartbeat(store: RunStore, id: []const u8, owner: OwnerId, now_ms: i64, reconfirm: bool) RunStoreError!HeartbeatOutcome {
        try store.validateLease(now_ms, owner);
        for (0..16) |_| {
            var record = store.get(id) catch |err| switch (err) {
                error.NotFoundRow => return .not_found,
                else => |other| return other,
            };
            defer record.deinit();
            const row = record.row();
            if (row.snapshot.status != .running or !sameOwner(row.snapshot.owner, owner) or (reconfirm and row.claim != null)) {
                return .fence_lost;
            }
            if (now_ms <= (row.snapshot.heartbeatAtMs orelse -1)) return .updated;
            row.snapshot.heartbeatAtMs = now_ms;
            if (try store.replace(record.revision, row.*)) return .updated;
        }
        return error.PersistenceFailed;
    }

    pub fn requestCancel(store: RunStore, id: []const u8, now_ms: i64) RunStoreError!RequestCancelOutcome {
        if (now_ms < 0) return error.InvalidRun;
        for (0..16) |_| {
            var record = store.get(id) catch |err| switch (err) {
                error.NotFoundRow => return .not_found,
                else => |other| return other,
            };
            defer record.deinit();
            const row = record.row();
            if (terminal(row.snapshot.status)) return .{ .terminal = row.snapshot.status };
            if (row.cancelRequestedAtMs) |stamp| return .{ .already_requested = stamp };
            row.cancelRequestedAtMs = now_ms;
            if (try store.replace(record.revision, row.*)) return .{ .requested = now_ms };
        }
        return error.PersistenceFailed;
    }

    pub const control_pause_reason = "paused";

    /// Changes only an unclaimed execution boundary and the state encoded for it.
    pub fn setControlPause(store: RunStore, id: []const u8, revision: u64, state: []const u8, paused: bool, at: i64) RunStoreError!bool {
        if (at < 0 or at > (1 << 53) - 1) return error.InvalidRun;
        try validateState(store.allocator, state);
        var current = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return false,
            else => return err,
        };
        defer current.deinit();
        const row = current.row();
        if (current.revision != revision or row.launch == null or row.controlPaused == paused or
            row.claim != null or row.snapshot.owner != null or row.rewindAuditId != null or row.cancelRequestedAtMs != null)
            return false;
        if (paused) {
            if (row.snapshot.status != .pending or row.waiting != null) return false;
            row.snapshot = .{ .status = .suspended };
            row.waiting = .{ .reason = control_pause_reason };
        } else {
            const waiting = row.waiting orelse return false;
            if (row.snapshot.status != .suspended or waiting.token != null or waiting.wakeAt != null or
                waiting.request != null or !std.mem.eql(u8, waiting.reason, control_pause_reason)) return false;
            row.snapshot = .{ .status = .pending };
            row.waiting = null;
        }
        row.controlPaused = paused;
        row.controlChangedAtMs = at;
        row.stateJson = state;
        return store.replace(revision, row.*);
    }

    pub const TransitionGuard = enum { any, cancel_absent, cancel_present };
    pub const OwnedState = union(enum) { written: u64, conflict, fence_lost, guard_failed, not_found };

    /// Commits application state and its scheduler status with one owner-fenced CAS.
    pub fn commitOwnedState(
        store: RunStore,
        id: []const u8,
        owner: OwnerId,
        expected: u64,
        status: RunStatus,
        state_json: []const u8,
        waiting: ?Waiting,
    ) RunStoreError!OwnedState {
        if (status == .pending or status == .cancelled or (status == .suspended) != (waiting != null)) return error.InvalidRun;
        if (waiting) |item| try validateWaiting(item);
        try validateState(store.allocator, state_json);
        var record = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return .not_found,
            else => |other| return other,
        };
        defer record.deinit();
        const row = record.row();
        if (row.snapshot.status != .running or !sameOwner(row.snapshot.owner, owner) or row.claim != null) return .fence_lost;
        if (row.rewindAuditId != null or row.cancelRequestedAtMs != null) return .guard_failed;
        if (record.revision != expected) return .conflict;
        row.stateJson = state_json;
        row.waiting = waiting;
        if (status != .running) row.snapshot = .{ .status = status };
        if (terminal(status)) row.finishedAtMs = try store.now();
        const revision = (try store.commitRow(expected, row.*)) orelse return .conflict;
        return .{ .written = revision };
    }

    pub fn transitionOwned(
        store: RunStore,
        id: []const u8,
        owner: OwnerId,
        status: RunStatus,
        state_json: ?[]const u8,
        guard: TransitionGuard,
    ) RunStoreError!TransitionOutcome {
        return store.transition(id, owner, status, state_json, guard, null);
    }

    /// Suspends an owned run and records the waiting state used by the scheduler.
    pub fn parkOwned(
        store: RunStore,
        id: []const u8,
        owner: OwnerId,
        state_json: ?[]const u8,
        guard: TransitionGuard,
        waiting: Waiting,
    ) RunStoreError!TransitionOutcome {
        try validateWaiting(waiting);
        return store.transition(id, owner, .suspended, state_json, guard, waiting);
    }

    fn transition(
        store: RunStore,
        id: []const u8,
        owner: OwnerId,
        status: RunStatus,
        state_json: ?[]const u8,
        guard: TransitionGuard,
        waiting: ?Waiting,
    ) RunStoreError!TransitionOutcome {
        if (status == .running or status == .pending) return error.InvalidRun;
        if (state_json) |state| try validateState(store.allocator, state);
        var record = store.get(id) catch |err| switch (err) {
            error.NotFoundRow => return .not_found,
            else => |other| return other,
        };
        defer record.deinit();
        const row = record.row();
        if (row.snapshot.status != .running or !sameOwner(row.snapshot.owner, owner)) return .fence_lost;
        if ((guard == .cancel_absent and row.cancelRequestedAtMs != null) or
            (guard == .cancel_present and row.cancelRequestedAtMs == null)) return .guard_failed;
        if (waiting) |item| {
            if (row.rewindAuditId != null) return .guard_failed;
            row.waiting = item;
        }
        row.snapshot = .{ .status = status };
        if (terminal(status)) {
            row.controlPaused = false;
            row.finishedAtMs = try store.now();
            if (row.rewindAuditId == null) row.waiting = null;
        }
        if (state_json) |state| row.stateJson = state;
        return if (try store.replace(record.revision, row.*)) .transitioned else .fence_lost;
    }

    fn replace(store: RunStore, revision: ?u64, row: RunRow) RunStoreError!bool {
        return (try store.commitRow(revision, row)) != null;
    }

    fn commitRow(store: RunStore, revision: ?u64, row: RunRow) RunStoreError!?u64 {
        const address = try store.key(row.runId);
        const bytes = try std.json.Stringify.valueAlloc(store.allocator, row, .{});
        defer store.allocator.free(bytes);
        return store.backend.commit(store.allocator, store.io, &address, revision, bytes) catch |err| switch (err) {
            error.RevisionConflict => return null,
            else => return normalize(err),
        };
    }

    pub fn key(store: RunStore, id: []const u8) RunStoreError![74]u8 {
        return storageKey(store.digest, id);
    }

    fn now(store: RunStore) RunStoreError!i64 {
        const ms = store.clock.now_ms(store.clock.context, store.io);
        if (ms < 0) return error.InvalidRun;
        return ms;
    }

    fn validateLease(store: RunStore, stamp: i64, owner: OwnerId) RunStoreError!void {
        if (stamp < 0 or stamp > (try store.now()) +| ownership.heartbeat_skew_allowance_ms) return error.InvalidRun;
        if (owner.pid > (1 << 53) - 1 or !std.unicode.utf8ValidateSlice(owner.host_id) or
            !std.unicode.utf8ValidateSlice(owner.nonce)) return error.InvalidRun;
    }
};

fn validateWaiting(waiting: Waiting) RunStoreError!void {
    if (!validText(waiting.reason, 4096)) return error.InvalidRun;
    if (waiting.wakeAt) |stamp| if (stamp < 0 or stamp > (1 << 53) - 1) return error.InvalidRun;
    if (waiting.token) |token| if (!validText(token, 4096)) return error.InvalidRun;
    if (waiting.request) |request| if (request.len > 8 * 1024 * 1024 or !std.unicode.utf8ValidateSlice(request)) return error.InvalidRun;
}

fn permittedAudit(active: ?[]const u8, requested: ?[]const u8) bool {
    const id = active orelse return requested == null;
    return std.mem.eql(u8, id, requested orelse return false);
}

fn validText(value: []const u8, limit: usize) bool {
    return value.len != 0 and value.len <= limit and std.mem.indexOfScalar(u8, value, 0) == null and std.unicode.utf8ValidateSlice(value);
}

pub fn storageKey(digest: crypto.Digest, id: []const u8) RunStoreError![74]u8 {
    if (id.len == 0 or id.len > 4096 or !std.unicode.utf8ValidateSlice(id)) return error.InvalidRun;
    return "run-store/".* ++ (digest.digest(id) catch return error.PersistenceFailed);
}

fn installOwner(row: *RunRow, owner: OwnerId, at_ms: i64) void {
    row.snapshot = .{ .status = .running, .owner = owner, .heartbeatAtMs = at_ms };
    row.startedAtMs = row.startedAtMs orelse at_ms;
    row.claim = null;
    row.claimedAtMs = null;
}

fn validateState(allocator: std.mem.Allocator, text: []const u8) RunStoreError!void {
    const max_bytes = 8 * 1024 * 1024;
    if (text.len > max_bytes) return error.InvalidRun;
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRun,
    };
    defer parsed.deinit();
    var admitted = try bounded.admit(allocator, parsed.value, .{
        .max_bytes = max_bytes,
        .max_depth = 128,
        .max_nodes = 100_000,
        .max_members = 100_000,
    }, .{});
    defer admitted.deinit();
    if (admitted == .refused) return error.InvalidRun;
}

fn normalize(err: storage.StoreError) RunStoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.CommitUncertain => error.CommitUncertain,
        else => error.PersistenceFailed,
    };
}

fn sameOwner(left: ?OwnerId, right: ?OwnerId) bool {
    const a = left orelse return right == null;
    const b = right orelse return false;
    return a.eql(b);
}

pub fn terminal(status: RunStatus) bool {
    return switch (status) {
        .pending, .running, .suspended => false,
        .completed, .failed, .cancelled => true,
    };
}

test "run ownership honors the claim fence, evidence, monotonic stamps and cancellation guard" {
    const Harness = struct {
        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 12_000;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const backend: storage.FileStore = .{ .directory = tmp.dir, .digest = .standard };
    const store: RunStore = .{
        .allocator = allocator,
        .io = io,
        .backend = backend.service(),
        .digest = .standard,
        .clock = .{ .context = null, .now_ms = Harness.now },
    };
    const first: OwnerId = .{ .host_id = "host", .pid = 40, .nonce = "first" };
    const next: OwnerId = .{ .host_id = "host", .pid = 80, .nonce = "second" };
    try store.create("run", "{\"value\":0}");
    try std.testing.expectError(error.Constraint, store.create("run", "{}"));
    const grant = try store.claim("run", .{}, first, 12_000);
    try std.testing.expectEqual(@as(i64, 12_000), grant.claimed);
    try std.testing.expectEqual(.claim_lost, try store.activate("run", next, grant.claimed, .{}));
    try std.testing.expectEqual(.activated, try store.activate("run", first, grant.claimed, .{}));
    try std.testing.expectEqual(.updated, try store.heartbeat("run", first, 11_000, false));
    var record = try store.get("run");
    defer record.deinit();
    try std.testing.expectEqual(@as(?i64, 12_000), record.row().snapshot.heartbeatAtMs);
    const snapshot = record.row().snapshot;
    try std.testing.expectEqual(.heartbeat_fresh, try store.claimAndOwn("run", snapshot, next, 12_000, null));
    const proof: ownership.LivenessEvidence = .{ .expected_owner = first, .kind = .@"same-host-pid-dead", .checked_at_ms = 12_000 };
    try std.testing.expectEqual(.activated, try store.claimAndOwn("run", snapshot, next, 12_000, proof));
    try std.testing.expectEqual(.fence_lost, try store.heartbeat("run", first, 12_000, false));
    const cancelled = try store.requestCancel("run", 12_001);
    try std.testing.expectEqual(@as(i64, 12_001), cancelled.requested);
    const duplicate = try store.requestCancel("run", 12_002);
    try std.testing.expectEqual(@as(i64, 12_001), duplicate.already_requested);
    try std.testing.expectEqual(.guard_failed, try store.transitionOwned("run", next, .completed, null, .cancel_absent));
    try std.testing.expectEqual(.transitioned, try store.transitionOwned("run", next, .cancelled, null, .cancel_present));
    const terminal_result = try store.requestCancel("run", 12_003);
    try std.testing.expectEqual(.cancelled, terminal_result.terminal);
}
