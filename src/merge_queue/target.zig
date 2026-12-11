//! Compares exact repository trees and recognizes observed landings.
const std = @import("std");
const model = @import("model.zig");
const kernel = @import("step.zig");
const Allocator = std.mem.Allocator;

pub const Target = struct {
    context: ?*anyopaque = null,
    settle: *const fn (?*anyopaque, std.Io, model.Natural) model.Error!void,
    tip: *const fn (?*anyopaque, Allocator, std.Io) model.Error!model.Tree,
    /// Fast-forwards only if the target still equals from. A lost comparison is a successful no-op.
    advance: *const fn (?*anyopaque, std.Io, from: model.Tree, to: model.Tree) model.Error!void,
};

pub const Advance = struct { from: model.Tree, to: model.Tree };

pub fn desiredAdvance(arena: Allocator, config: model.Config, state: model.State) model.Error!?Advance {
    const run = kernel.pushingRun(state) orelse return null;
    if (!kernel.green(config, run.results)) return error.InvalidState;
    return .{ .from = state.main, .to = try run.parts().copy(arena) };
}

/// A non-fast-forward tip or a suffix the queue cannot explain fails without changing the input snapshot.
pub fn observeTip(
    arena: Allocator,
    config: model.Config,
    state: model.State,
    current: model.Tree,
) model.Error!model.State {
    const tip: model.Parts = .{ .batch = current };
    if (!tip.startsWith(.{ .batch = state.main })) return error.TargetDiverged;
    var next = state;
    var offset = state.main.len;
    if (current.len > offset) if (kernel.pushingRun(state)) |run| {
        const candidate = run.parts();
        if (tip.startsWith(candidate)) {
            next = try kernel.step(arena, config, next, .{ .land = run.id });
            offset = candidate.len();
        }
    };
    for (current[offset..]) |part| next = try kernel.step(arena, config, next, .{ .foreign = part.id });
    if (!model.sameTree(next.main, current)) return error.TargetDiverged;
    return next;
}

/// The queue owner persists the push reservation before calling this function.
/// Repeat with the same position after an interrupted or ambiguous target operation.
pub fn reconcile(
    arena: Allocator,
    io: std.Io,
    target: Target,
    config: model.Config,
    state: model.State,
    settled: model.Natural,
) model.Error!model.State {
    try target.settle(target.context, io, settled);
    const initial = try target.tip(target.context, arena, io);
    const observed = try observeTip(arena, config, state, initial);
    if (!model.sameTree(state.main, observed.main)) return observed;
    const advance = (try desiredAdvance(arena, config, observed)) orelse return observed;
    try target.advance(target.context, io, advance.from, advance.to);
    return observeTip(arena, config, observed, try target.tip(target.context, arena, io));
}
