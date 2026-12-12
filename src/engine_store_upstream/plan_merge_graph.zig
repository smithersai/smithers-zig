//! Deterministic stop-merge planning over a verified plan and committed peer observations.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const plan_model = @import("../plan/model.zig");
const plan_wire = @import("../plan/wire.zig");
const record = @import("plan_merge_wire.zig");

const Allocator = std.mem.Allocator;

pub const Intent = record.Intent;
pub const Completion = record.Completion;
pub const Decision = record.Decision;
pub const Error = Allocator.Error || crypto.DigestError || error{ CorruptState, ElaborationFailed };

/// A built or clean result is present even if the action returned no value.
/// Only the caller's observed committed history can attest that fact.
pub const PeerState = enum { pending, running, settled_without_result, settled_with_result };

pub const History = struct {
    context: ?*const anyopaque,
    state: *const fn (?*const anyopaque, []const u8) PeerState,
};

pub const Prepared = struct {
    grown: plan.Plan,
    /// Borrows storage from grown, including its exact merge ID and winners.
    completion: Completion,

    pub fn deinit(prepared: *Prepared) void {
        prepared.grown.deinit();
        prepared.* = undefined;
    }
};

/// Collect conflict peers eligible at stop time, in conflict declaration order.
/// The supplied arena owns the slice. The verified node owns the strings.
pub fn capturePeers(arena: Allocator, stopped: plan.PlanNode, history: History) Error![]const []const u8 {
    if (stopped.conflicts.len > plan_model.maximum_nodes) return error.CorruptState;
    var peers: std.ArrayList([]const u8) = .empty;
    errdefer peers.deinit(arena);
    for (stopped.conflicts) |conflict| switch (history.state(history.context, conflict.with)) {
        .running, .settled_with_result => try peers.append(arena, conflict.with),
        .pending, .settled_without_result => {},
    };
    return try peers.toOwnedSlice(arena);
}

/// The display ID is deterministic across equivalent prefixes and carries no authority.
pub fn allocateId(allocator: Allocator, compiled: plan.Plan, stopped_id: []const u8) Error![]u8 {
    if (compiled.nodes.len > plan_model.maximum_nodes) return error.CorruptState;
    var occupied: std.StringHashMapUnmanaged(void) = .empty;
    defer occupied.deinit(allocator);
    try occupied.ensureTotalCapacity(allocator, @intCast(compiled.nodes.len));
    for (compiled.nodes) |node| occupied.putAssumeCapacity(node.id, {});
    const base = try std.fmt.allocPrint(allocator, "{s}+merge", .{stopped_id});
    if (!occupied.contains(base)) return base;
    defer allocator.free(base);
    for (1..compiled.nodes.len + 1) |suffix| {
        const candidate = try std.fmt.allocPrint(allocator, "{s}#{d}", .{ base, suffix });
        if (!occupied.contains(candidate)) return candidate;
        allocator.free(candidate);
    }
    return error.CorruptState;
}

/// Both live append and recovery use the same declaration. Pending inputs
/// order the winners without consuming their results.
pub fn draft(arena: Allocator, stopped: plan.PlanNode, merge_id: []const u8, winners: []const []const u8) Error!plan.NodeDraft {
    if (winners.len > plan_model.maximum_nodes) return error.CorruptState;
    const inputs = try arena.alloc(plan.InputRef, winners.len);
    for (winners, inputs) |id, *entry| entry.* = .{ .pending = id };
    const merge = try plan_wire.object(arena, &.{
        .{ .name = "stopped", .value = plan_wire.str(stopped.id) },
        .{ .name = "winners", .value = try plan_wire.strings(arena, winners) },
    });
    return .{
        .id = merge_id,
        .kind = .merge,
        .effects = stopped.effects,
        .material = .{
            .kind = stopped.material.kind,
            .body = try plan_wire.object(arena, &.{.{ .name = "merge", .value = merge }}),
            .inputs = inputs,
        },
    };
}

/// The decision must bind the exact stored key of a permitted stopped node.
/// An inherited stop-merge annotation carries the same authorization.
pub fn validateIntent(allocator: Allocator, compiled: plan.Plan, intent: Intent) Error!*const plan.PlanNode {
    if (intent.version != 1 or intent.attempts == 0 or !record.isSqlText(intent.nodeId) or intent.dispatchKey.len == 0 or
        compiled.nodes.len > plan_model.maximum_nodes or intent.peers.len > plan_model.maximum_nodes)
        return error.CorruptState;
    const stopped = find(compiled.nodes, intent.nodeId) orelse return error.CorruptState;
    if (!record.same(&stopped.key.text(), intent.nodeKey) or stopped.material.kind == .irreversible or
        stopped.conflicts.len > plan_model.maximum_nodes)
        return error.CorruptState;
    var permits = stopped.runtime == .@"stop-merge";
    var peers: std.StringHashMapUnmanaged(void) = .empty;
    defer peers.deinit(allocator);
    try peers.ensureTotalCapacity(allocator, @intCast(stopped.conflicts.len));
    for (stopped.conflicts) |conflict| {
        permits = permits or conflict.runtime == .@"stop-merge";
        peers.putAssumeCapacity(conflict.with, {});
    }
    if (!permits) return error.CorruptState;
    for (intent.peers) |peer| {
        if (record.same(peer, stopped.id) or !peers.remove(peer)) return error.CorruptState;
    }
    return stopped;
}

/// A pending admitted peer defers the merge. Completed peers outside the
/// durable intent have no bearing on readiness or winner order.
pub fn prepare(allocator: Allocator, digest: crypto.Digest, compiled: plan.Plan, intent: Intent, history: History) Error!?Prepared {
    const stopped = try validateIntent(allocator, compiled, intent);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var winners: std.ArrayList([]const u8) = .empty;
    for (intent.peers) |peer| switch (history.state(history.context, peer)) {
        .pending, .running => return null,
        .settled_without_result => {},
        .settled_with_result => try winners.append(arena, peer),
    };
    const merge_id = try allocateId(arena, compiled, stopped.id);
    const declaration = try draft(arena, stopped.*, merge_id, winners.items);
    var grown = plan.append(compiled, allocator, digest, &.{declaration}) catch |err| return planError(err, error.ElaborationFailed);
    errdefer grown.deinit();
    const appended = grown.nodes[plan.generationStart(grown)..];
    if (appended.len != 1 or appended[0].kind != .merge) return error.CorruptState;
    const merge = appended[0];
    if (merge.material.inputs.len != winners.items.len) return error.CorruptState;
    const owned = grown.arena.allocator();
    const captured = try owned.alloc([]const u8, winners.items.len);
    for (captured, merge.material.inputs) |*target, input| {
        if (input != .pending) return error.CorruptState;
        target.* = input.pending;
    }
    return .{
        .grown = grown,
        .completion = .{
            .version = 1,
            .generation = grown.generation,
            .parentDigest = try owned.dupe(u8, &compiled.digest.text()),
            .planDigest = try owned.dupe(u8, &grown.digest.text()),
            .mergeId = merge.id,
            .mergeKey = try owned.dupe(u8, &merge.key.text()),
            .winners = captured,
        },
    };
}

/// Verify and replay durable merge decisions from the approved base. Only
/// the supplied approved plan can provide intervening ordinary drafts.
pub fn recover(allocator: Allocator, digest: crypto.Digest, candidate: plan.Plan, decisions: []const Decision) Error!plan.Plan {
    if (candidate.nodes.len > plan_model.maximum_nodes or candidate.generation > plan_model.maximum_nodes or
        decisions.len > plan_model.maximum_nodes)
        return error.CorruptState;

    var last_completion: u32 = 0;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    try seen.ensureTotalCapacity(allocator, @intCast(decisions.len));
    for (decisions) |decision| {
        if ((try seen.getOrPut(allocator, decision.intent.nodeId)).found_existing) return error.CorruptState;
        if (decision.completion) |completion| {
            if (completion.version != 1 or completion.generation == 0 or completion.generation > plan_model.maximum_nodes or
                completion.winners.len > plan_model.maximum_nodes or decision.intent.peers.len > plan_model.maximum_nodes)
                return error.CorruptState;
            last_completion = @max(last_completion, @as(u32, @intCast(completion.generation)));
        }
    }
    var approved = plan.verify(candidate, allocator, digest) catch |err| return planError(err, error.CorruptState);
    errdefer approved.deinit();
    if (last_completion == 0) {
        for (decisions) |decision| _ = try validateIntent(allocator, approved, decision.intent);
        return approved;
    }

    const last = @max(approved.generation, last_completion);
    const by_generation = try allocator.alloc(?*const Decision, last + 1);
    defer allocator.free(by_generation);
    @memset(by_generation, null);
    for (decisions) |*decision| if (decision.completion) |completion| {
        const index: usize = @intCast(completion.generation);
        if (by_generation[index] != null) return error.CorruptState;
        by_generation[index] = decision;
    };

    try verifyRecordedPrefix(allocator, digest, approved, by_generation);
    for (approved.generation + 1..last + 1) |generation| {
        const selected = by_generation[generation] orelse return error.CorruptState;
        const completion = selected.completion orelse return error.CorruptState;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const declaration = try recordedDraft(arena, approved, approved.digest, selected);
        const grown = plan.append(approved, allocator, digest, &.{declaration}) catch |err| return planError(err, error.CorruptState);
        approved.deinit();
        approved = grown;
        const added = approved.nodes[plan.generationStart(approved)..];
        try validateCompletion(completion, approved.digest, added);
    }
    for (decisions) |decision| _ = try validateIntent(allocator, approved, decision.intent);
    return approved;
}

/// The compiler already checked every node in approved. Verify stored decisions
/// against the exact approved prefixes without repeating conflict analysis.
fn verifyRecordedPrefix(allocator: Allocator, digest: crypto.Digest, approved: plan.Plan, decisions: []const ?*const Decision) Error!void {
    var start = generationEnd(approved.nodes, 0, 0);
    for (1..approved.generation + 1) |generation| {
        const end = generationEnd(approved.nodes, start, @intCast(generation));
        defer start = end;
        const selected = decisions[generation] orelse continue;
        const completion = selected.completion orelse return error.CorruptState;
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();

        var previous = approved;
        previous.generation = @intCast(generation - 1);
        previous.nodes = approved.nodes[0..start];
        var through_merge = approved;
        through_merge.generation = @intCast(generation);
        through_merge.nodes = approved.nodes[0..end];
        const parent_digest = plan.prefixDigest(arena, digest, through_merge) catch |err| return planError(err, error.CorruptState);
        const declaration = try recordedDraft(arena, previous, parent_digest, selected);
        const grown_digest = if (generation == approved.generation) approved.digest else next: {
            var following = approved;
            following.generation = @intCast(generation + 1);
            following.nodes = approved.nodes[0..generationEnd(approved.nodes, end, following.generation)];
            break :next plan.prefixDigest(arena, digest, following) catch |err| return planError(err, error.CorruptState);
        };
        const added = approved.nodes[start..end];
        try validateCompletion(completion, grown_digest, added);
        try validateDeclaration(arena, declaration, added[0].declaration());
    }
}

fn recordedDraft(arena: Allocator, prefix: plan.Plan, parent_digest: keys.StoredKey, decision: *const Decision) Error!plan.NodeDraft {
    const completion = decision.completion orelse return error.CorruptState;
    const stopped = try validateIntent(arena, prefix, decision.intent);
    if (!record.same(&parent_digest.text(), completion.parentDigest)) return error.CorruptState;
    try validateWinners(arena, decision.intent.peers, completion.winners);
    return draft(arena, stopped.*, completion.mergeId, completion.winners);
}

fn validateCompletion(completion: Completion, compiled_digest: keys.StoredKey, added: []const plan.PlanNode) Error!void {
    if (added.len != 1 or added[0].kind != .merge or added[0].generation != completion.generation or
        !record.same(added[0].id, completion.mergeId) or !record.same(&compiled_digest.text(), completion.planDigest) or
        !record.same(&added[0].key.text(), completion.mergeKey))
        return error.CorruptState;
}

fn validateDeclaration(arena: Allocator, expected: plan.NodeDraft, stored: plan.NodeDraft) Error!void {
    if (!record.same(expected.id, stored.id) or expected.kind != stored.kind or expected.priority != stored.priority or
        expected.conflict_strategy != stored.conflict_strategy or expected.runtime_strategy != stored.runtime_strategy)
        return error.CorruptState;
    const left = try plan_wire.material(arena, expected.material, try plan_wire.effects(arena, expected.effects));
    const right = try plan_wire.material(arena, stored.material, try plan_wire.effects(arena, stored.effects));
    const left_bytes = canonical.serialize(arena, left) catch |err| return wireError(err);
    const right_bytes = canonical.serialize(arena, right) catch |err| return wireError(err);
    if (!record.same(left_bytes, right_bytes)) return error.CorruptState;
}

fn wireError(err: canonical.CanonicalError) Error {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.CorruptState;
}

fn generationEnd(nodes: []const plan.PlanNode, start: usize, generation: u32) usize {
    var end = start;
    while (end < nodes.len and nodes[end].generation == generation) : (end += 1) {}
    return end;
}

/// A durable completion keeps its own recorded order, which is part of the
/// generated key. Fresh selection follows intent order.
fn validateWinners(arena: Allocator, peers: []const []const u8, winners: []const []const u8) Error!void {
    if (winners.len == 0) return;
    if (winners.len > peers.len) return error.CorruptState;
    var eligible: std.StringHashMapUnmanaged(void) = .empty;
    try eligible.ensureTotalCapacity(arena, @intCast(peers.len));
    for (peers) |peer| eligible.putAssumeCapacity(peer, {});
    for (winners) |winner| if (!eligible.remove(winner)) return error.CorruptState;
}

fn find(nodes: []const plan.PlanNode, id: []const u8) ?*const plan.PlanNode {
    for (nodes) |*node| if (record.same(node.id, id)) return node;
    return null;
}

fn planError(err: plan.Error, invalid: error{ CorruptState, ElaborationFailed }) Error {
    return switch (err) {
        error.OutOfMemory, error.DigestFailed => |operational| operational,
        else => invalid,
    };
}
