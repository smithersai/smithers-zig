//! Fold native execution observations after a separately authenticated root binding.
const std = @import("std");
const journal = @import("model.zig");
const wire = @import("execution_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const eql = wire.eql;

pub const Observation = wire.Observation;
pub const Fact = wire.Fact;
pub const UnavailableFact = wire.UnavailableFact;
pub const Waiting = wire.Waiting;
pub const View = wire.View;
pub const Baseline = wire.Baseline;
pub const ParentPolicy = wire.ParentPolicy;
pub const Status = wire.Status;
pub const Point = wire.Point;
pub const DecodeError = wire.DecodeError;
pub const parseObservation = wire.parseObservation;
pub const parseFact = wire.parseFact;
pub const parseUnavailableFact = wire.parseUnavailableFact;
pub const parseView = wire.parseView;
pub const equal = wire.equal;
pub const Error = Allocator.Error || DecodeError;
pub const run_decision = "flows.engine.run-decision";
pub const interrupted = "flows.engine.interrupted";
pub const bridge_bound = "control.engine.bound";
pub const bridge_event = "control.engine.event";
pub const bridge_gap = "control.engine.projection-gap";
pub const max_tree_depth = 64;
pub const testing = @import("execution_fact_conformance.zig");

pub const Input = struct {
    execution_id: []const u8,
    generation: ?i64,
    sequence: i64,
    event_type: []const u8,
    payload: Json = .null,
    gap: bool = false,
};

pub const BridgeEvent = struct {
    run_id: ?[]const u8 = null,
    kind: []const u8,
    payload: Json = .null,
};

pub const Source = enum {
    events,
    legacy_observation,
    unverified_observation,

    pub fn text(source: Source) []const u8 {
        return switch (source) {
            .events => "events",
            .legacy_observation => "legacy-observation",
            .unverified_observation => "unverified-observation",
        };
    }
};

pub const WaitSource = struct {
    execution_id: []const u8,
    generation: i64,
    baseline: Baseline,
    from_sequence: i64,
    through_sequence: i64,
};

pub const Provenance = struct {
    source: Source,
    root_execution_id: []const u8,
    human_waits: ?Source = null,
    human_wait_sources: ?[]const WaitSource = null,
    current_execution_id: ?[]const u8 = null,
    generation: ?i64 = null,
    baseline: ?Baseline = null,
    from_sequence: ?i64 = null,
    through_sequence: ?i64 = null,
};

pub const Result = struct { view: ?View, provenance: Provenance };

pub const OwnedResult = struct {
    arena: std.heap.ArenaAllocator,
    value: Result,

    pub fn deinit(result: *OwnedResult) void {
        result.arena.deinit();
        result.* = undefined;
    }
};

pub const ParsedInput = struct {
    arena: std.heap.ArenaAllocator,
    value: Input,

    pub fn deinit(input: *ParsedInput) void {
        input.arena.deinit();
        input.* = undefined;
    }
};

/// Decode a committed journal entry without borrowing the journal page. A
/// caller with a compaction or transport omission supplies an explicit gap.
pub fn parseEntry(allocator: Allocator, entry: journal.Entry, generation: ?u64) Error!ParsedInput {
    _ = journal.identifierLength(entry.run_id) catch return error.InvalidEnvelope;
    _ = journal.identifierLength(entry.event_type) catch return error.InvalidEnvelope;
    if (entry.seq > journal.max_sequence) return error.InvalidEnvelope;
    if (generation) |number| if (number > journal.max_timestamp) return error.InvalidEnvelope;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    const payload = std.json.parseFromSliceLeaky(Json, scratch, entry.payload_json, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEnvelope,
    };
    return .{ .arena = arena, .value = .{
        .execution_id = try scratch.dupe(u8, entry.run_id),
        .generation = if (generation) |number| @intCast(number) else null,
        .sequence = @intCast(entry.seq),
        .event_type = try scratch.dupe(u8, entry.event_type),
        .payload = payload,
    } };
}

pub fn fold(allocator: Allocator, inputs: []const Input, root_execution_id: []const u8, observed: ?View) Error!OwnedResult {
    var transient: std.heap.ArenaAllocator = .init(allocator);
    defer transient.deinit();
    const scratch = transient.allocator();
    var states: States = .empty;
    for (inputs) |input| try record(&states, scratch, input);

    const root = states.getPtr(root_execution_id);
    var current = root;
    if (observation(root)) |initial| {
        var ordinal = initial.round_ordinal;
        for (states.values()) |*state| {
            const candidate = state.observation orelse continue;
            if (candidate.round_ordinal > ordinal and eql(candidate.lineage_id, initial.lineage_id)) {
                ordinal = candidate.round_ordinal;
                current = state;
            }
        }
    }

    const current_observation = observation(current);
    const initial_observation = observation(root);
    const modern_current = if (current_observation) |value| value.tree_version == 1 else false;
    const observed_waits = if (observed) |view| view.human_waits else null;
    const tree_applicable = observed_waits != null or modern_current;
    const tree = if (tree_applicable and current_observation != null)
        try collectTree(scratch, &states, current.?, current_observation.?.execution_id)
    else
        &.{};
    const waits = try collectWaiting(scratch, tree);
    const tree_covered = tree_applicable and tree.len != 0 and
        allStreamsCovered(states.values()) and allTreeCovered(tree) and
        try waitsAgree(scratch, waits, observed_waits);

    const tentative: ?View = if (initial_observation != null and current_observation != null)
        .{ .root = initial_observation.?, .current = current_observation.?, .human_waits = if (tree_applicable) waits else null }
    else
        null;
    const covered = tentative != null and !root.?.uncovered and !current.?.uncovered and
        (!tree_applicable or tree_covered) and observationsAgree(tentative.?, observed);

    var provenance: Provenance = .{
        .source = if (covered) .events else if (initial_observation == null and (root == null or !root.?.uncovered)) .legacy_observation else .unverified_observation,
        .root_execution_id = root_execution_id,
        .human_waits = if (!tree_applicable) null else if (tree_covered) .events else if (modern_current) .unverified_observation else .legacy_observation,
        .human_wait_sources = if (tree_covered) try treeSources(scratch, tree) else null,
        .current_execution_id = if (current_observation) |value| value.execution_id else null,
        .generation = if (current) |state| state.generation else null,
        .through_sequence = if (current) |state| state.sequence else null,
    };
    if (current) |state| if (state.span) |span| {
        provenance.from_sequence = span.first_sequence;
        provenance.baseline = if (root != null and root.?.span != null and root.?.span.?.baseline == .legacy) .legacy else span.baseline;
    };
    return own(allocator, .{ .view = if (covered) tentative else observed, .provenance = provenance });
}

/// Read only the requested control run's authenticated root binding and the
/// native positions copied by its bridge. A broken binding may fall back to
/// the independently authorized observation supplied by the caller.
pub fn foldControl(allocator: Allocator, events: []const BridgeEvent, control_run_id: []const u8, observed: ?View) Error!?OwnedResult {
    var transient: std.heap.ArenaAllocator = .init(allocator);
    defer transient.deinit();
    const scratch = transient.allocator();
    var inputs: std.ArrayList(Input) = .empty;
    var root: ?[]const u8 = null;
    var conflicting = false;
    for (events) |event| {
        if (event.run_id == null or !eql(event.run_id.?, control_run_id)) continue;
        const payload = fields(event.payload);
        const version = if (payload.get("version")) |value| wire.natural(value) else null;
        const id = fieldText(payload, "executionId");
        if (eql(event.kind, bridge_bound)) {
            const control = fieldText(payload, "controlRunId");
            if (version != 1 or control == null or !eql(control.?, control_run_id) or id == null or id.?.len == 0 or
                (root != null and !eql(root.?, id.?)))
            {
                conflicting = true;
            } else root = id;
            continue;
        }
        if (eql(event.kind, bridge_event)) {
            if (id == null) {
                conflicting = true;
                continue;
            }
            const generation = if (payload.get("generation")) |value| wire.natural(value) else null;
            const sequence = if (payload.get("sequence")) |value| wire.natural(value) else null;
            const event_type = fieldText(payload, "eventType");
            if (version == 1 and generation != null and sequence != null and event_type != null) {
                try inputs.append(scratch, .{
                    .execution_id = id.?,
                    .generation = generation,
                    .sequence = sequence.?,
                    .event_type = event_type.?,
                    .payload = payload.get("payload") orelse .null,
                });
            } else {
                try inputs.append(scratch, .{ .execution_id = id.?, .generation = null, .sequence = -1, .event_type = event.kind, .gap = true });
            }
            continue;
        }
        if (eql(event.kind, bridge_gap) and id != null) {
            try inputs.append(scratch, .{
                .execution_id = id.?,
                .generation = if (payload.get("generation")) |value| gapGeneration(value) else null,
                .sequence = -1,
                .event_type = event.kind,
                .gap = true,
            });
        }
    }
    if (root == null or conflicting or (observed != null and !eql(observed.?.root.execution_id, root.?))) {
        const view = observed orelse return null;
        return try own(allocator, .{ .view = view, .provenance = .{
            .source = if (conflicting or root != null) .unverified_observation else .legacy_observation,
            .root_execution_id = view.root.execution_id,
            .current_execution_id = view.current.execution_id,
        } });
    }
    return try fold(allocator, inputs.items, root.?, observed);
}

fn fields(value: Json) std.json.ObjectMap {
    return if (value == .object) value.object else .{};
}

fn fieldText(object: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = object.get(key) orelse return null;
    return if (value == .string) value.string else null;
}

fn gapGeneration(value: Json) ?i64 {
    const number = wire.number(value) orelse return null;
    if (!std.math.isFinite(number) or @trunc(number) != number or
        @abs(number) > journal.max_timestamp) return null;
    return @intFromFloat(number);
}

const Span = struct { baseline: Baseline, first_sequence: i64 };
const State = struct {
    generation: i64,
    sequence: i64 = -1,
    observation: ?Observation = null,
    span: ?Span = null,
    tree_span: ?Span = null,
    uncovered: bool,
};

const States = std.StringArrayHashMapUnmanaged(State);

fn record(states: *States, scratch: Allocator, input: Input) Allocator.Error!void {
    const previous = states.getPtr(input.execution_id);
    const generation = input.generation;
    if (previous != null and generation != null and generation.? < previous.?.generation) return;
    if (input.gap) {
        if (previous) |state| {
            if (generation != null and generation.? > state.generation) {
                state.* = .{ .generation = generation.?, .uncovered = true };
            } else state.uncovered = true;
        } else try states.putNoClobber(scratch, input.execution_id, .{ .generation = generation orelse -1, .uncovered = true });
        return;
    }
    const incoming = generation orelse return;
    const slot = try states.getOrPut(scratch, input.execution_id);
    const state = slot.value_ptr;
    if (!slot.found_existing or incoming > state.generation) {
        state.* = .{ .generation = incoming, .uncovered = slot.found_existing or incoming > 0 };
    }
    if (input.sequence <= state.sequence) return;
    state.sequence = input.sequence;
    const payload = fields(input.payload);
    const raw = payload.get("executionFact") orelse {
        if (state.observation != null and
            (eql(input.event_type, interrupted) or eql(input.event_type, run_decision) and !diagnostic(payload.get("decision"))))
            state.uncovered = true;
        return;
    };
    if (!eql(input.event_type, run_decision) and !eql(input.event_type, interrupted)) {
        state.uncovered = true;
        return;
    }
    const fact = parseFact(raw) catch {
        state.uncovered = true;
        return;
    };
    if (!eql(input.execution_id, fact.observation.execution_id)) {
        state.uncovered = true;
        return;
    }
    if (state.observation == null or state.uncovered) state.span = .{
        .baseline = if (state.uncovered) .legacy else fact.baseline,
        .first_sequence = input.sequence,
    };
    if (completeTree(fact.observation)) {
        if (state.tree_span == null or state.uncovered) state.tree_span = .{
            .baseline = if (state.uncovered or state.observation != null) .legacy else fact.baseline,
            .first_sequence = input.sequence,
        };
    } else state.tree_span = null;
    state.observation = fact.observation;
    state.uncovered = false;
}

fn diagnostic(decision: ?Json) bool {
    var value = decision orelse return false;
    // JavaScript String() unwraps single-item arrays. Longer arrays insert
    // commas and cannot match any of the named diagnostics.
    for (0..256) |_| {
        if (value == .string) return diagnostics.has(value.string);
        if (value != .array or value.array.items.len != 1) return false;
        value = value.array.items[0];
    }
    return false;
}

const diagnostics = std.StaticStringMap(void).initComptime(.{
    .{ "wake-scheduled", {} },
    .{ "claim-lost", {} },
    .{ "activation-lost", {} },
    .{ "steal-refused-owner-alive", {} },
    .{ "child-policy-applied", {} },
    .{ "lease-reconfirmed", {} },
});

fn observation(state: ?*const State) ?Observation {
    return if (state) |value| value.observation else null;
}

fn completeTree(value: Observation) bool {
    if (value.tree_version != 1 or value.parent_policy == null) return false;
    const waiting = value.waiting orelse return true;
    return waiting.point != .absent and waiting.request != null;
}

const TreeMember = struct {
    value: Observation,
    state: *const State,
    depth: u8,

    fn less(_: void, left: TreeMember, right: TreeMember) bool {
        if (left.depth != right.depth) return left.depth < right.depth;
        if (left.value.created_at_ms != right.value.created_at_ms) return left.value.created_at_ms < right.value.created_at_ms;
        return utf16Less(left.value.execution_id, right.value.execution_id);
    }
};

fn collectTree(scratch: Allocator, states: *const States, current: *const State, root_id: []const u8) Allocator.Error![]const TreeMember {
    var tree: std.ArrayList(TreeMember) = .empty;
    var reached: std.StringHashMapUnmanaged(u8) = .empty;
    try reached.putNoClobber(scratch, root_id, 0);
    try tree.append(scratch, .{ .value = current.observation.?, .state = current, .depth = 0 });
    for (1..max_tree_depth + 1) |depth| {
        const before = tree.items.len;
        for (states.keys(), states.values()) |id, *state| {
            const value = state.observation orelse continue;
            const parent = value.parent_run_id orelse continue;
            if (value.parent_policy == .detach or reached.contains(id)) continue;
            const parent_depth = reached.get(parent) orelse continue;
            if (parent_depth != depth - 1) continue;
            try reached.putNoClobber(scratch, id, @intCast(depth));
            try tree.append(scratch, .{ .value = value, .state = state, .depth = @intCast(depth) });
        }
        if (tree.items.len == before) break;
    }
    std.mem.sort(TreeMember, tree.items, {}, TreeMember.less);
    return tree.items;
}

fn utf16Less(first: []const u8, second: []const u8) bool {
    var left = std.unicode.Utf8View.initUnchecked(first).iterator();
    var right = std.unicode.Utf8View.initUnchecked(second).iterator();
    while (left.nextCodepoint()) |a| {
        const b = right.nextCodepoint() orelse return false;
        if (a != b) return utf16Rank(a) < utf16Rank(b);
    }
    return right.nextCodepoint() != null;
}

/// Supplementary characters start with a high surrogate and sort before
/// BMP characters at U+E000 and above in JavaScript lexicographic order.
fn utf16Rank(codepoint: u21) u32 {
    if (codepoint < 0xe000) return codepoint;
    if (codepoint >= 0x10000) return @as(u32, codepoint) - 0x10000 + 0xe000;
    return @as(u32, codepoint) + 0x100000;
}

fn collectWaiting(scratch: Allocator, tree: []const TreeMember) Allocator.Error![]const Observation {
    var waits: std.ArrayList(Observation) = .empty;
    for (tree) |member| {
        const waiting = member.value.waiting orelse continue;
        if (member.value.status == .completed or member.value.status == .failed or member.value.status == .cancelled) continue;
        if (!eql(waiting.reason, "approval") or waiting.token_digest == null) continue;
        try waits.append(scratch, member.value);
    }
    return waits.items;
}

fn allStreamsCovered(states: []const State) bool {
    for (states) |state| if (state.observation == null or state.uncovered) return false;
    return true;
}

fn allTreeCovered(tree: []const TreeMember) bool {
    for (tree) |member| if (!completeTree(member.value) or member.state.tree_span == null) return false;
    return true;
}

fn waitsAgree(scratch: Allocator, actual: []const Observation, claimed: ?[]const Observation) Allocator.Error!bool {
    const observed = claimed orelse return true;
    if (observed.len != actual.len) return false;
    var by_id: std.StringHashMapUnmanaged(Observation) = .empty;
    for (observed) |value| {
        const slot = try by_id.getOrPut(scratch, value.execution_id);
        if (slot.found_existing) return false;
        slot.value_ptr.* = value;
    }
    for (actual) |value| {
        const other = by_id.get(value.execution_id) orelse return false;
        if (!equal(value, other)) return false;
    }
    return true;
}

fn observationsAgree(view: View, observed: ?View) bool {
    const live = observed orelse return true;
    return equal(view.root, live.root) and equal(view.current, live.current);
}

fn treeSources(scratch: Allocator, tree: []const TreeMember) Allocator.Error![]const WaitSource {
    const sources = try scratch.alloc(WaitSource, tree.len);
    for (tree, sources) |member, *source| {
        const span = member.state.tree_span.?;
        source.* = .{
            .execution_id = member.value.execution_id,
            .generation = member.state.generation,
            .baseline = span.baseline,
            .from_sequence = span.first_sequence,
            .through_sequence = member.state.sequence,
        };
    }
    return sources;
}

fn own(allocator: Allocator, input: Result) Error!OwnedResult {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var result = input;
    result.provenance.root_execution_id = try scratch.dupe(u8, input.provenance.root_execution_id);
    if (input.provenance.current_execution_id) |id| result.provenance.current_execution_id = try scratch.dupe(u8, id);
    if (input.provenance.human_wait_sources) |borrowed| {
        const sources = try scratch.dupe(WaitSource, borrowed);
        for (sources) |*source| source.execution_id = try scratch.dupe(u8, source.execution_id);
        result.provenance.human_wait_sources = sources;
    }
    if (input.view) |borrowed| {
        var view: View = .{
            .root = try wire.cloneObservation(scratch, borrowed.root),
            .current = try wire.cloneObservation(scratch, borrowed.current),
        };
        if (borrowed.human_waits) |waits| {
            const owned = try scratch.alloc(Observation, waits.len);
            for (waits, owned) |source, *target| target.* = try wire.cloneObservation(scratch, source);
            view.human_waits = owned;
        }
        result.view = view;
    }
    return .{ .arena = arena, .value = result };
}
