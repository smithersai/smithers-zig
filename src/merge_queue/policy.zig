//! Deterministic speculation, bisection, and command decisions.
const std = @import("std");
const model = @import("model.zig");
const kernel = @import("step.zig");
const Allocator = std.mem.Allocator;

pub const settle_fuel = 1024;

pub fn landable(config: model.Config, state: model.State, run: model.Run) bool {
    return kernel.live(state, run) != null and kernel.green(config, run.results);
}

pub fn blameable(state: model.State, run: model.Run) bool {
    const batch = kernel.live(state, run) orelse return false;
    return batch.len() == 1 and kernel.failed(run.results);
}

pub fn evidence(state: model.State, id: model.Id) bool {
    for (state.changes) |change| if (change.status == .fixing and change.status.fixing == id) return true;
    return false;
}

pub fn wantsCi(config: model.Config, state: model.State, run: model.Run) bool {
    return !kernel.complete(config, run.results) and (kernel.pending(config, run) or evidence(state, run.id));
}

fn prefix(batch: model.Parts, waiting: []const model.Change) ?usize {
    if (batch.len() > waiting.len) return null;
    for (waiting[0..batch.len()], 0..) |change, index| {
        if (!model.samePart(change.part(), batch.at(index))) return null;
    }
    return batch.len();
}

pub fn prefixLength(state: model.State, run: model.Run, waiting: []const model.Change) ?usize {
    const batch = kernel.live(state, run) orelse return null;
    return prefix(batch, waiting);
}

pub fn bisectStep(gap: usize, free: usize) usize {
    const numerator = @as(u128, gap) + free;
    return @intCast(numerator / (@as(u128, free) + 1));
}

pub fn bestLandable(config: model.Config, state: model.State) ?model.Run {
    var best: ?model.Run = null;
    for (state.runs) |run| {
        if (!landable(config, state, run)) continue;
        if (best == null or best.?.parts().len() < run.parts().len()) best = run;
    }
    return best;
}

const RunInfo = struct { live: bool, prefix_length: ?usize, failed: bool };

pub fn plan(allocator: Allocator, config: model.Config, state: model.State) Allocator.Error!?model.Event {
    if (kernel.pushingRun(state) == null) {
        if (bestLandable(config, state)) |run| return .{ .push = run.id };
    }
    for (state.runs) |run| if (blameable(state, run)) return .{ .blame = run.id };
    const order = try kernel.ready(allocator, state);
    defer allocator.free(order);
    const infos = try allocator.alloc(RunInfo, state.runs.len);
    defer allocator.free(infos);
    var shortest_failed: ?usize = null;
    for (state.runs, infos) |run, *info| {
        const batch = kernel.live(state, run);
        info.* = .{
            .live = batch != null,
            .prefix_length = if (batch) |parts| prefix(parts, order) else null,
            .failed = kernel.failed(run.results),
        };
        if (info.failed) {
            if (info.prefix_length) |len| shortest_failed = @min(shortest_failed orelse len, len);
        }
    }
    for (state.runs, infos) |run, info| {
        if (!info.live) {
            if (!evidence(state, run.id)) return .{ .cancel = run.id };
            continue;
        }
        if (state.pushing == run.id) continue;
        const doomed = if (info.prefix_length) |len|
            (shortest_failed orelse len) < len
        else
            info.failed;
        if (doomed) return .{ .cancel = run.id };
    }
    const pending = kernel.pendingCount(config, state);
    if (pending >= config.max_runs) return null;
    if (nextStart(config, state, order, infos, shortest_failed, config.max_runs - pending)) |count| {
        return .{ .start = count };
    }
    for (order) |change| {
        const candidate = [1]model.Part{change.part()};
        if (!kernel.testsTree(state, .{ .base = state.main, .batch = &candidate })) return .{ .probe = change.id };
    }
    return null;
}

fn nextStart(
    config: model.Config,
    state: model.State,
    waiting: []const model.Change,
    infos: []const RunInfo,
    shortest: ?usize,
    free: usize,
) ?usize {
    var tested: usize = 0;
    for (state.runs, infos) |run, info| {
        if (!info.live or info.failed) continue;
        if (info.prefix_length) |len| {
            if (shortest == null or len < shortest.?) tested = @max(tested, len);
        } else if (run.batch.len != 1 and kernel.pending(config, run)) return null;
    }
    if (shortest) |failed_at| {
        const gap = failed_at - tested;
        return if (gap > 1) tested + bisectStep(gap, free) else null;
    }
    if (tested >= waiting.len) return null;
    return tested + @min(@max(config.max_batch, 1), waiting.len - tested);
}

pub fn settle(arena: Allocator, config: model.Config, initial: model.State, fuel: usize) model.Error!model.State {
    var state = initial;
    for (0..fuel) |_| {
        const event = (try plan(arena, config, state)) orelse break;
        state = try kernel.step(arena, config, state, event);
    }
    return state;
}

pub const Ahead = struct { id: model.Id, fixing: bool };
pub const FixBrief = struct {
    id: model.Id,
    rev: model.Natural,
    attempt: model.Natural,
    failures: []const model.Id,
    ahead: []const Ahead,
};

pub fn fixBriefs(arena: Allocator, state: model.State) Allocator.Error![]const FixBrief {
    var result: std.ArrayList(FixBrief) = .empty;
    for (state.changes) |change| {
        if (change.status != .fixing) continue;
        var others: std.ArrayList(model.Change) = .empty;
        defer others.deinit(arena);
        for (state.changes) |other| {
            if (other.id == change.id or other.status.terminal()) continue;
            const equally_ranked = other.priority == change.priority and other.seq == change.seq;
            if (equally_ranked or kernel.precedes({}, other, change)) try others.append(arena, other);
        }
        std.mem.sort(model.Change, others.items, {}, kernel.precedes);
        const ahead = try arena.alloc(Ahead, others.items.len);
        for (others.items, ahead) |other, *entry| entry.* = .{ .id = other.id, .fixing = other.status == .fixing };
        try result.append(arena, .{
            .id = change.id,
            .rev = change.rev,
            .attempt = change.attempts,
            .failures = try kernel.failuresOf(arena, state, change),
            .ahead = ahead,
        });
    }
    return result.toOwnedSlice(arena);
}
