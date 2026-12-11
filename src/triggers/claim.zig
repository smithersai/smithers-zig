//! Pure rules used by storage adapters while holding the trigger's transaction.
const std = @import("std");
const common = @import("common.zig");
const schedule = @import("schedule.zig");

pub const reservation_lease_ms = 5 * 60 * 1_000;
pub const reservation_prefix = "trigger-reservation:";
pub const Outcome = enum { launched, completed, skipped, buffered, superseded, failed };
pub const Fire = struct { outcome: ?Outcome = null, run_id: ?[]const u8 = null };

pub const ClaimFire = struct {
    trigger_id: []const u8,
    occurrence: i64,
    expected_revision: u64,
    resume_buffered: bool = false,
};

pub const Snapshot = struct {
    revision: u64,
    enabled: bool,
    overlap: schedule.Overlap,
    active_run_id: ?[]const u8 = null,
    active_claimed_at: ?i64 = null,
    pending: ?i64 = null,
    existing_fire: ?Fire = null,
    active_fire: ?Fire = null,
};

pub const Reserve = struct {
    reservation_id: []const u8,
    active_run_id: ?[]const u8 = null,
};

pub const Claim = union(enum) { unclaimed, skip, buffer, fire: Reserve, supersede: Reserve };

pub const Write = union(enum) {
    set_outcome: struct { occurrence: i64, outcome: Outcome, while_open: bool },
    set_run_id: struct { occurrence: i64, run_id: []const u8 },
    release_reservation: struct { expected: []const u8, active_run_id: ?[]const u8, pending: ?i64 },
    advance_cursor: i64,
    set_pending: i64,
    reserve: struct { reservation_id: []const u8, claimed_at: i64 },
};

pub const Decision = struct {
    claim: Claim = .unclaimed,
    edits: [6]Write = undefined,
    len: usize = 0,

    /// Apply the result in order, atomically, with the occurrence insertion and declaration fences.
    pub fn writes(decision: *const Decision) []const Write {
        return decision.edits[0..decision.len];
    }

    fn add(decision: *Decision, write: Write) void {
        // Expiry contributes at most two writes. Buffering contributes at most four.
        decision.edits[decision.len] = write;
        decision.len += 1;
    }
};

pub const Input = struct { fire: ClaimFire, snapshot: Snapshot, reservation_id: []const u8, claimed_at: i64 };

/// Actual stores check the fence before even inserting the proposed fire row.
pub fn fence(snapshot: Snapshot, fire: ClaimFire) common.Error!void {
    if (snapshot.revision != fire.expected_revision) return error.RevisionMismatch;
    if (!snapshot.enabled) return error.TriggerDisabled;
}

pub fn decide(input: Input) common.Error!Decision {
    try fence(input.snapshot, input.fire);
    const fire = input.fire;
    const snapshot = input.snapshot;
    var active = snapshot.active_run_id;
    var pending = snapshot.pending;
    const expired = if (isReservation(active) and expiredAt(snapshot.active_claimed_at, input.claimed_at))
        active
    else
        null;
    if (snapshot.existing_fire) |row| {
        const resume_buffer = fire.resume_buffered and row.outcome == .buffered;
        const resume_reservation = row.outcome == null and (active == null or
            (expired != null and reservationOccurrence(expired.?) == fire.occurrence));
        const resume_supersede = fire.resume_buffered and row.outcome == null and snapshot.overlap == .supersede and
            active != null and sameId(row.run_id, active);
        if (!resume_buffer and !resume_reservation and !resume_supersede) return .{};
    }
    var decision: Decision = .{};
    if (expired) |owner| {
        active = null;
        if (reservationOccurrence(owner)) |instant| if (snapshot.active_fire) |row| {
            if (open(row)) {
                if (snapshot.overlap == .supersede) {
                    active = realRun(row.run_id);
                    if (instant != fire.occurrence) decision.add(outcomeWrite(instant, .superseded, false));
                } else if (instant != fire.occurrence) {
                    if (displaced(pending, instant)) |dropped| {
                        if (dropped != fire.occurrence) decision.add(outcomeWrite(dropped, .skipped, true));
                    }
                    pending = @max(pending orelse instant, instant);
                }
            }
        };
        decision.add(.{ .release_reservation = .{ .expected = owner, .active_run_id = active, .pending = pending } });
    }
    const state: schedule.OverlapState = .{ .running = active != null, .pending = pending, .due = fire.occurrence };
    const action = schedule.decideOverlap(snapshot.overlap, state);
    switch (action) {
        .skip, .buffer => {
            decision.claim = if (action == .skip) .skip else .buffer;
            decision.add(outcomeWrite(fire.occurrence, if (action == .skip) .skipped else .buffered, false));
            decision.add(.{ .advance_cursor = fire.occurrence });
            if (action == .buffer) {
                decision.add(.{ .set_pending = schedule.pendingAfter(state) });
                if (displaced(pending, fire.occurrence)) |dropped| decision.add(outcomeWrite(dropped, .skipped, true));
            }
        },
        .fire, .supersede => {
            var before = active;
            if (action == .supersede and active != null) {
                if (reservationOccurrence(active.?)) |instant| {
                    if (snapshot.active_fire) |row| before = realRun(row.run_id) orelse before;
                    decision.add(outcomeWrite(instant, .superseded, true));
                }
                if (realRun(before)) |run| {
                    decision.add(.{ .set_run_id = .{ .occurrence = fire.occurrence, .run_id = run } });
                }
            }
            const claim: Reserve = .{ .reservation_id = input.reservation_id, .active_run_id = before };
            decision.claim = if (action == .fire) .{ .fire = claim } else .{ .supersede = claim };
            decision.add(.{ .reserve = .{ .reservation_id = input.reservation_id, .claimed_at = input.claimed_at } });
        },
    }
    return decision;
}

fn outcomeWrite(instant: i64, outcome: Outcome, while_open: bool) Write {
    return .{ .set_outcome = .{ .occurrence = instant, .outcome = outcome, .while_open = while_open } };
}

pub fn reservationId(allocator: std.mem.Allocator, id: []const u8, occurrence: i64, attempt: ?[]const u8) ![]u8 {
    if (attempt) |token| {
        return std.fmt.allocPrint(allocator, reservation_prefix ++ "{s}:{s}:{d}", .{ id, token, occurrence });
    }
    return std.fmt.allocPrint(allocator, reservation_prefix ++ "{s}:{d}", .{ id, occurrence });
}

pub fn isReservation(run: ?[]const u8) bool {
    return if (run) |id| std.mem.startsWith(u8, id, reservation_prefix) else false;
}

pub fn reservationOccurrence(run: []const u8) ?i64 {
    if (!isReservation(run)) return null;
    const split = std.mem.findScalarLast(u8, run, ':') orelse return null;
    const tail = run[split + 1 ..];
    if (tail.len == 0 or std.mem.findScalar(u8, tail, '_') != null) return null;
    const occurrence = std.fmt.parseInt(i64, tail, 10) catch return null;
    return occurrence;
}

fn realRun(run: ?[]const u8) ?[]const u8 {
    return if (isReservation(run)) null else run;
}

fn expiredAt(claimed: ?i64, now: i64) bool {
    return if (claimed) |at| @as(i128, now) - at >= reservation_lease_ms else true;
}

pub fn displaced(pending: ?i64, due: i64) ?i64 {
    const earlier = pending orelse return null;
    return if (earlier == due) null else @min(earlier, due);
}

pub const Lease = union(enum) {
    idle,
    held: []const u8,
    expired: Expired,

    pub const Expired = struct {
        expected: []const u8,
        recovered: ?[]const u8 = null,
        pending: ?i64 = null,
        dropped: ?i64 = null,
    };
};

pub fn lease(snapshot: Snapshot, now: i64) Lease {
    const active = snapshot.active_run_id orelse return .idle;
    if (!isReservation(active) or !expiredAt(snapshot.active_claimed_at, now)) return .{ .held = active };
    var released: Lease.Expired = .{ .expected = active };
    if (reservationOccurrence(active)) |instant| if (snapshot.active_fire) |row| {
        if (open(row)) {
            released.recovered = realRun(row.run_id);
            released.dropped = displaced(snapshot.pending, instant);
            released.pending = @max(snapshot.pending orelse instant, instant);
        }
    };
    return .{ .expired = released };
}

pub const Result = struct {
    occurrence: i64,
    outcome: Outcome,
    run_id: ?[]const u8 = null,
    reservation_id: ?[]const u8 = null,
};

pub fn checkResult(result: Result, row: ?Fire, active: ?[]const u8) common.Error!void {
    const reserved = if (active) |id| reservationOccurrence(id) == result.occurrence else false;
    if (result.outcome == .launched) {
        const id = result.run_id orelse return error.InvalidOptions;
        if (std.mem.trim(u8, id, " \t\r\n").len == 0) return error.InvalidOptions;
        const fire = row orelse return error.StaleOwner;
        if (open(fire) and reserved and sameId(result.reservation_id, active)) return;
        return error.StaleOwner;
    }
    const fire = row orelse return error.StaleOwner;
    const same_run = result.run_id == null or sameId(result.run_id, fire.run_id);
    if (fire.outcome == result.outcome and (same_run or (fire.run_id == null and result.run_id != null and
        reservationOccurrence(result.run_id.?) == result.occurrence))) return;
    if (fire.outcome == .launched and result.outcome != .skipped and result.outcome != .buffered and
        result.reservation_id == null and same_run) return;
    const owner = result.reservation_id orelse result.run_id orelse (if (reserved) active else null);
    if (open(fire) and reserved and sameId(owner, active)) return;
    return error.StaleOwner;
}

fn sameId(first: ?[]const u8, second: ?[]const u8) bool {
    if (first) |id| return if (second) |other| std.mem.eql(u8, id, other) else false;
    return second == null;
}

fn open(fire: Fire) bool {
    return fire.outcome == null or fire.outcome == .buffered;
}

test "a stale declaration fence and a settled duplicate leave the ledger untouched" {
    var input: Input = .{
        .fire = .{ .trigger_id = "fixture", .occurrence = 120_000, .expected_revision = 1 },
        .snapshot = .{ .revision = 2, .enabled = false, .overlap = .skip },
        .reservation_id = "trigger-reservation:fixture:new:120000",
        .claimed_at = 120_000,
    };
    try std.testing.expectError(error.RevisionMismatch, decide(input));
    input.fire.expected_revision = 2;
    try std.testing.expectError(error.TriggerDisabled, decide(input));
    input.snapshot.enabled = true;
    input.snapshot.existing_fire = .{ .outcome = .completed };
    const duplicate = try decide(input);
    try std.testing.expect(duplicate.claim == .unclaimed);
    try std.testing.expectEqual(@as(usize, 0), duplicate.writes().len);
}

test "buffer overlap retains the newer occurrence and settles the older arrival" {
    const answer = try decide(.{
        .fire = .{ .trigger_id = "a", .occurrence = 60_000, .expected_revision = 7 },
        .snapshot = .{
            .revision = 7,
            .enabled = true,
            .overlap = .@"buffer-one",
            .active_run_id = "run",
            .pending = 120_000,
        },
        .reservation_id = "trigger-reservation:a:new:60000",
        .claimed_at = 170_000,
    });
    const writes = answer.writes();
    try std.testing.expect(answer.claim == .buffer);
    try std.testing.expectEqual(@as(usize, 4), writes.len);
    try std.testing.expectEqual(Outcome.buffered, writes[0].set_outcome.outcome);
    try std.testing.expectEqual(@as(i64, 60_000), writes[1].advance_cursor);
    try std.testing.expectEqual(@as(i64, 120_000), writes[2].set_pending);
    try std.testing.expectEqual(Outcome.skipped, writes[3].set_outcome.outcome);
    try std.testing.expect(writes[3].set_outcome.while_open);
}

test "an expired supersede reservation hands back the predecessor under a fresh reservation" {
    const snapshot: Snapshot = .{
        .revision = 1,
        .enabled = true,
        .overlap = .supersede,
        .active_run_id = "trigger-reservation:with:colons:prior:60000",
        .active_claimed_at = 100_000,
        .active_fire = .{ .run_id = "original-run" },
    };
    const fresh = "trigger-reservation:with:colons:fresh:120000";
    const at = 100_000 + reservation_lease_ms;
    try std.testing.expect(lease(snapshot, at - 1) == .held);
    const recovered = lease(snapshot, at).expired;
    try std.testing.expectEqualStrings("original-run", recovered.recovered.?);
    try std.testing.expectEqual(@as(i64, 60_000), recovered.pending.?);
    const answer = try decide(.{
        .fire = .{ .trigger_id = "with:colons", .occurrence = 120_000, .expected_revision = 1 },
        .snapshot = snapshot,
        .reservation_id = fresh,
        .claimed_at = at,
    });
    const writes = answer.writes();
    try std.testing.expectEqualStrings("original-run", answer.claim.supersede.active_run_id.?);
    try std.testing.expectEqual(@as(usize, 4), writes.len);
    try std.testing.expectEqual(Outcome.superseded, writes[0].set_outcome.outcome);
    try std.testing.expectEqualStrings("original-run", writes[1].release_reservation.active_run_id.?);
    try std.testing.expectEqualStrings("original-run", writes[2].set_run_id.run_id);
    try std.testing.expectEqualStrings(fresh, writes[3].reserve.reservation_id);
    const old_finish: Result = .{ .occurrence = 60_000, .outcome = .failed, .reservation_id = snapshot.active_run_id };
    try std.testing.expectError(error.StaleOwner, checkResult(old_finish, snapshot.active_fire, fresh));
    const launched: Result = .{ .occurrence = 120_000, .outcome = .launched, .run_id = "new", .reservation_id = fresh };
    try checkResult(launched, .{}, fresh);
}
