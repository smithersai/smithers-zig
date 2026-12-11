//! Compaction boundaries for hosts that separately preserve ended change ids and their audit evidence.
const std = @import("std");
const model = @import("model.zig");
const kernel = @import("step.zig");
const Allocator = std.mem.Allocator;

pub fn pruned(arena: Allocator, state: model.State) Allocator.Error!model.State {
    var count: usize = 0;
    for (state.changes) |change| count += @intFromBool(!change.status.terminal());
    const kept = try arena.alloc(model.Change, count);
    var index: usize = 0;
    for (state.changes) |change| {
        if (change.status.terminal()) continue;
        kept[index] = change;
        index += 1;
    }
    var next = state;
    next.changes = kept;
    next.landed = &.{};
    return next;
}

pub fn fresh(state: model.State, event: model.Event) bool {
    const id = switch (event) {
        .enqueue => |item| item.id,
        .foreign => |id| id,
        else => return true,
    };
    return if (kernel.findChange(state, id)) |index| !state.changes[index].status.terminal() else true;
}

pub fn settled(state: model.State) usize {
    var count = state.main.len;
    for (state.runs) |run| count = @min(count, run.base.len);
    return count;
}

pub fn cut(arena: Allocator, state: model.State, count: usize) model.Error!model.State {
    if (count > settled(state)) return error.InvalidState;
    if (count == 0) return state;
    const runs = try arena.dupe(model.Run, state.runs);
    for (runs) |*run| run.base = run.base[count..];
    var next = state;
    next.main = state.main[count..];
    next.runs = runs;
    return next;
}
