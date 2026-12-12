//! Headless gateway projection of native and historical action observations.
const std = @import("std");
const projection = @import("../journal/action_fact_projection.zig");
const step_fact = @import("../journal/step_fact.zig");
const encoding = @import("action_fact_events_key.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const Error = encoding.Error;
pub const testing = @import("action_fact_events_conformance.zig");

/// Run-local Control event fields used by snapshot and incremental readers.
/// Native elapsed time in payload and the Control occurrence time are distinct.
pub const Event = struct {
    kind: ?[]const u8 = null,
    run_id: ?[]const u8 = null,
    sequence: ?u53 = null,
    occurred_at_ms: ?f64 = null,
    payload: Json = .null,
};

pub const OwnedEvent = struct {
    arena: std.heap.ArenaAllocator,
    value: Event,

    pub fn deinit(event: *OwnedEvent) void {
        event.arena.deinit();
        event.* = undefined;
    }
};

pub const OwnedBatch = struct {
    arena: std.heap.ArenaAllocator,
    events: []const Event,

    pub fn deinit(batch: *OwnedBatch) void {
        batch.arena.deinit();
        batch.* = undefined;
    }
};

pub const OpenCall = struct {
    flow_name: []const u8,
    call_id: ?[]const u8 = null,
    scope: ?[]const u8 = null,
};

/// The allocated key tracks the recorded invocation, including its generation.
pub fn callScope(allocator: Allocator, event: Event) Error!?[]u8 {
    if (event.payload != .object) return null;
    const step = event.payload.object.get("step") orelse return null;
    if (step != .object) return null;
    const fields = step.object;
    return try encoding.tuple(allocator, &.{
        fields.get("executionId") orelse .null,
        fields.get("stepId") orelse .null,
        fields.get("attempt") orelse .null,
        fields.get("ask") orelse .null,
        fields.get("retry") orelse .null,
        fields.get("scope") orelse .null,
        fields.get("generation") orelse .null,
    });
}

/// Prefer the exact recorded identity. A fallback can only consume an
/// unidentified start in the same scope and, when named, with the same flow.
pub fn openCallIndex(open: []const OpenCall, call_id: ?[]const u8, flow_name: ?[]const u8, scope: ?[]const u8) ?usize {
    if (call_id != null) {
        for (open, 0..) |candidate, index| {
            if (equalOptional(candidate.call_id, call_id) and equalOptional(candidate.scope, scope)) return index;
        }
    }
    for (open, 0..) |candidate, index| {
        if (candidate.call_id != null or !equalOptional(candidate.scope, scope)) continue;
        if (flow_name == null or eql(candidate.flow_name, flow_name.?)) return index;
    }
    return null;
}

/// Caller owns an allocated key when the event has a dedupe identity.
pub fn callEventKey(allocator: Allocator, original: Event) Error!?[]u8 {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var prepared = try Prepared.init(scratch, scratch, original);
    defer prepared.deinit();
    return if (prepared.key) |key| try allocator.dupe(u8, key) else null;
}

/// Input is the authorized run's journal in its chosen display order. A
/// preferred native fact occupies the first matching record's sequence.
pub fn uniqueCallEvents(allocator: Allocator, events: []const Event) Error!OwnedBatch {
    var transient: std.heap.ArenaAllocator = .init(allocator);
    defer transient.deinit();
    const scratch = transient.allocator();
    const prepared = try scratch.alloc(Prepared, events.len);
    var count: usize = 0;
    defer for (prepared[0..count]) |*item| item.deinit();
    var first_native: std.StringHashMapUnmanaged(usize) = .empty;
    for (events, prepared, 0..) |event, *slot, index| {
        slot.* = try Prepared.init(scratch, scratch, event);
        count += 1;
        if (slot.normalized != null) if (slot.key) |key| {
            const found = try first_native.getOrPut(scratch, key);
            if (!found.found_existing) found.value_ptr.* = index;
        };
    }
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var step_seen: std.StringHashMapUnmanaged(void) = .empty;
    var result_arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer result_arena.deinit();
    const destination = result_arena.allocator();
    var output: std.ArrayList(Event) = .empty;
    for (prepared, events) |item, original| {
        if (item.step_identity) |identity| {
            if ((try step_seen.getOrPut(scratch, identity)).found_existing) continue;
        }
        var event = item.event(original);
        if (item.key) |key| {
            if ((try seen.getOrPut(scratch, key)).found_existing) continue;
            if (first_native.get(key)) |native| {
                const sequence = event.sequence;
                event = prepared[native].normalized.?.value;
                event.sequence = sequence;
            }
        }
        try output.append(destination, try clone(destination, event));
    }
    return .{ .arena = result_arena, .events = output.items };
}

pub const Verdict = union(enum) {
    keep: OwnedEvent,
    drop,
    rewrite,

    pub fn deinit(verdict: *Verdict) void {
        if (verdict.* == .keep) verdict.keep.deinit();
        verdict.* = undefined;
    }
};

/// A feed reader responds to rewrite with a fresh batch snapshot. Retained
/// identities suppress repeats even when the rendered event body was evicted.
pub const Filter = struct {
    allocator: Allocator,
    claims: std.StringHashMapUnmanaged(Claim) = .empty,
    steps: std.StringHashMapUnmanaged(void) = .empty,

    pub fn init(allocator: Allocator) Filter {
        return .{ .allocator = allocator };
    }

    pub fn deinit(filter: *Filter) void {
        var claims = filter.claims.iterator();
        while (claims.next()) |entry| {
            filter.allocator.free(entry.key_ptr.*);
            if (entry.value_ptr.pending) |*pending| pending.deinit();
        }
        filter.claims.deinit(filter.allocator);
        var steps = filter.steps.keyIterator();
        while (steps.next()) |key| filter.allocator.free(key.*);
        filter.steps.deinit(filter.allocator);
        filter.* = undefined;
    }

    pub fn push(filter: *Filter, original: Event) Error!Verdict {
        var arena: std.heap.ArenaAllocator = .init(filter.allocator);
        defer arena.deinit();
        var prepared = try Prepared.init(filter.allocator, arena.allocator(), original);
        defer prepared.deinit();
        const key = prepared.key orelse return .{ .keep = try prepared.takeKept(filter.allocator, original) };
        const previous = filter.claims.get(key);
        var claim = previous orelse Claim{};
        const first_native = prepared.normalized != null and !claim.authoritative;
        if (first_native and claim.seen) {
            filter.claims.getPtr(key).?.authoritative = true;
            return .rewrite;
        }
        const duplicate_step = if (prepared.step_identity) |identity| filter.steps.contains(identity) else false;
        const keep = !duplicate_step and !claim.seen;

        // No retained key, checkpoint or cursor advances on allocation error.
        const owned_key = if (previous == null) try filter.allocator.dupe(u8, key) else null;
        errdefer if (owned_key) |owned| filter.allocator.free(owned);
        const owned_step = if (!duplicate_step and prepared.step_identity != null)
            try filter.allocator.dupe(u8, prepared.step_identity.?)
        else
            null;
        errdefer if (owned_step) |owned| filter.allocator.free(owned);
        if (owned_key != null) try filter.claims.ensureUnusedCapacity(filter.allocator, 1);
        if (owned_step != null) try filter.steps.ensureUnusedCapacity(filter.allocator, 1);

        var verdict: Verdict = .drop;
        if (keep) {
            const output = if (claim.pending) |pending| preferred: {
                var chosen = pending.value;
                chosen.sequence = original.sequence;
                break :preferred try own(filter.allocator, chosen);
            } else try prepared.takeKept(filter.allocator, original);
            if (claim.pending) |*pending| pending.deinit();
            claim.pending = null;
            claim.seen = true;
            verdict = .{ .keep = output };
        } else if (first_native) {
            // A conflicting event can claim a distinct call key even though
            // its checkpoint occurrence was already seen. Its body remains
            // available for the first later claimant of that call key.
            claim.pending = prepared.takeNative();
        }
        claim.authoritative = claim.authoritative or first_native;
        if (owned_key) |owned| {
            filter.claims.putAssumeCapacityNoClobber(owned, claim);
        } else filter.claims.getPtr(key).?.* = claim;
        if (owned_step) |owned| filter.steps.putAssumeCapacityNoClobber(owned, {});
        return verdict;
    }
};

const Claim = struct {
    seen: bool = false,
    authoritative: bool = false,
    pending: ?OwnedEvent = null,
};

/// Equal Control sequences are positioned by their arrival within that
/// sequence. Native envelope generation and source positions stay separate.
pub const Position = struct {
    sequence: u53,
    offset: u53 = 0,

    pub fn order(left: Position, right: Position) std.math.Order {
        if (left.sequence != right.sequence) return std.math.order(left.sequence, right.sequence);
        return std.math.order(left.offset, right.offset);
    }
};

pub const FollowError = Error || error{ MissingSequence, SequenceMovedBackward, OffsetOverflow, IncompleteCheckpoint };

pub const FollowStep = struct {
    position: Position,
    /// A replayed prefix position is suppressed before consulting identities.
    verdict: ?Verdict,

    pub fn deinit(step: *FollowStep) void {
        if (step.verdict) |*verdict| verdict.deinit();
        step.* = undefined;
    }
};

pub const Follower = struct {
    filter: Filter,
    checkpoint: ?Position = null,
    observed: ?Position = null,

    pub fn init(allocator: Allocator) Follower {
        return .{ .filter = .init(allocator) };
    }

    /// Seed from the ordered raw prefix through the exact requested checkpoint.
    /// Transport replay must start at the first expansion of its starting
    /// sequence, whether it starts before, at or after the checkpoint.
    pub fn initAfter(allocator: Allocator, prefix: []const Event, after: Position) FollowError!Follower {
        var follower = init(allocator);
        errdefer follower.deinit();
        var position: ?Position = null;
        for (prefix) |event| {
            const next = try advance(position, event.sequence);
            position = next;
            const order = next.order(after);
            if (order == .gt) break;
            var seed = try follower.filter.push(event);
            seed.deinit();
            if (order == .eq) {
                follower.checkpoint = after;
                return follower;
            }
        }
        return error.IncompleteCheckpoint;
    }

    pub fn deinit(follower: *Follower) void {
        follower.filter.deinit();
        follower.* = undefined;
    }

    pub fn push(follower: *Follower, event: Event) FollowError!FollowStep {
        const position = try advance(follower.observed, event.sequence);
        const verdict: ?Verdict = if (follower.checkpoint != null and position.order(follower.checkpoint.?) != .gt)
            null
        else
            try follower.filter.push(event);
        follower.observed = position;
        return .{ .position = position, .verdict = verdict };
    }

    pub fn cursor(follower: Follower) ?Position {
        const position = follower.observed orelse return follower.checkpoint;
        if (follower.checkpoint) |checkpoint| if (position.order(checkpoint) == .lt) return checkpoint;
        return position;
    }
};

fn advance(previous: ?Position, sequence: ?u53) FollowError!Position {
    const next = sequence orelse return error.MissingSequence;
    const last = previous orelse return .{ .sequence = next };
    if (next < last.sequence) return error.SequenceMovedBackward;
    if (next > last.sequence) return .{ .sequence = next };
    const offset, const overflow = @addWithOverflow(last.offset, @as(u53, 1));
    if (overflow != 0) return error.OffsetOverflow;
    return .{ .sequence = next, .offset = offset };
}

const Prepared = struct {
    normalized: ?OwnedEvent = null,
    key: ?[]const u8 = null,
    step_identity: ?[]const u8 = null,

    fn init(allocator: Allocator, scratch: Allocator, original: Event) Error!Prepared {
        var result: Prepared = .{};
        errdefer result.deinit();
        if (original.kind) |kind| {
            if (try projection.normalize(allocator, .{
                .kind = kind,
                .run_id = original.run_id,
                .sequence = original.sequence,
                .payload = original.payload,
            })) |normal| {
                result.normalized = .{ .arena = normal.arena, .value = .{
                    .kind = normal.value.kind,
                    .run_id = normal.value.run_id,
                    .sequence = normal.value.sequence,
                    .occurred_at_ms = original.occurred_at_ms,
                    .payload = normal.value.payload,
                } };
            }
        }
        const effective = result.event(original);
        const envelope = if (result.normalized != null and original.payload == .object and
            eql(string(original.payload.object.get("eventType")) orelse "", step_fact.event_type))
            original.payload.object
        else
            null;
        const lifecycle_id = if (effective.payload == .object and isLifecycle(effective.kind))
            string(effective.payload.object.get("callId"))
        else
            null;
        if (lifecycle_id == null and envelope == null) return result;
        const scope = try callScope(scratch, effective);
        if (lifecycle_id) |id| {
            result.key = try encoding.tuple(scratch, &.{ encoding.text(effective.kind), encoding.text(id), encoding.text(scope) });
        }
        const checkpoint = envelope orelse return result;
        const raw_sequence = checkpoint.get("sourceSequence") orelse .null;
        const raw = checkpoint.get("payload") orelse .null;
        const generation = if (raw == .object) raw.object.get("generation") orelse .null else .null;
        result.step_identity = try encoding.tuple(scratch, &.{ encoding.text(original.run_id), encoding.text(scope), raw_sequence, generation });
        if (result.key == null) result.key = try encoding.tuple(scratch, &.{
            encoding.text("step-fact"), encoding.text(original.run_id), encoding.text(scope), raw_sequence,
        });
        return result;
    }

    fn deinit(prepared: *Prepared) void {
        if (prepared.normalized) |*normalized| normalized.deinit();
    }

    fn event(prepared: Prepared, original: Event) Event {
        return if (prepared.normalized) |normal| normal.value else original;
    }

    fn takeNative(prepared: *Prepared) ?OwnedEvent {
        const normalized = prepared.normalized;
        prepared.normalized = null;
        return normalized;
    }

    fn takeKept(prepared: *Prepared, allocator: Allocator, original: Event) Error!OwnedEvent {
        return prepared.takeNative() orelse try own(allocator, original);
    }
};

fn own(allocator: Allocator, event: Event) Error!OwnedEvent {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const detached = try clone(arena.allocator(), event);
    return .{ .arena = arena, .value = detached };
}

fn clone(arena: Allocator, event: Event) Error!Event {
    var owned = event;
    if (event.kind) |kind| owned.kind = try arena.dupe(u8, kind);
    if (event.run_id) |id| owned.run_id = try arena.dupe(u8, id);
    owned.payload = try encoding.copy(arena, event.payload);
    return owned;
}

fn string(value: ?Json) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}

fn equalOptional(left: ?[]const u8, right: ?[]const u8) bool {
    const value = left orelse return right == null;
    return eql(value, right orelse return false);
}

fn isLifecycle(kind: ?[]const u8) bool {
    const present = kind orelse return false;
    return eql(present, projection.call_started) or eql(present, projection.call_settled);
}

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
