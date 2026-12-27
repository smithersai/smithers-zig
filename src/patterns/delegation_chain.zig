//! Refine a goal, derisk its plan, climb a tier ladder for every leaf, review, and settle.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const trellis = @import("trellis.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const DelegationErrorCode = enum { invalid_bounds, missing_tier, derisk_failed, leaf_failed };

/// `path` names the plan path a failure belongs to, or `root` for the chain itself.
pub const DelegationError = struct {
    code: DelegationErrorCode,
    path: []const u8 = "root",
    message: []const u8,
    cause: ?Json = null,

    pub const tag = "flows/patterns/DelegationError";

    pub fn toValue(failure: DelegationError, arena: Allocator) Allocator.Error!Json {
        var value = try common.object(arena, &.{
            .{ .name = "_tag", .value = .{ .string = tag } },
            .{ .name = "code", .value = .{ .string = @tagName(failure.code) } },
            .{ .name = "path", .value = .{ .string = failure.path } },
            .{ .name = "message", .value = .{ .string = failure.message } },
        });
        if (failure.cause) |cause| try value.object.put(arena, "cause", cause);
        return value;
    }
};

/// Carried into every tier call. The host that owns a budget capability enforces it.
pub const Budget = struct { max_minutes: ?f64 = null };

pub const Bounds = struct {
    /// Weakest first.
    tier_order: []const []const u8,
    /// Bounds the plan's leaves, its nesting, and the members of each container.
    max_depth: usize,
    max_derisk_rounds: usize,
};

pub const Refine = struct { prompt: []const u8 };
/// `previous` and `derisk` are the rejected plan and its review, absent in round one.
pub const Plan = struct { goal: Json, round: usize, previous: ?Json = null, derisk: ?Json = null };
pub const Derisk = struct { goal: Json, plan: Json, round: usize };
pub const Work = struct { leaf: trellis.Leaf, tier: []const u8, goal: Json, budget: ?Budget = null };
/// One member judges both a single tier output and the assembled chain.
pub const Review = union(enum) {
    leaf: struct { leaf: trellis.Leaf, tier: []const u8, output: Json },
    chain: struct { goal: Json, plan: Json, leaves: []const Json },
};
/// `leaves` follows plan order. `derisk_exhausted` marks a plan no derisk round approved.
pub const Settle = struct {
    prompt: []const u8,
    goal: Json,
    plan: Json,
    leaves: []const Json,
    review: Json,
    derisk_exhausted: bool,
};
pub const Tier = struct { name: []const u8, effect: common.Member(Work) };

pub const Options = struct {
    bounds: Bounds,
    refine: common.Member(Refine),
    plan: common.Member(Plan),
    derisk: common.Member(Derisk),
    execute: []const Tier,
    review: common.Member(Review),
    settle: common.Member(Settle),
    budget: ?Budget = null,
    /// Leaves in flight across the whole plan. Defaults to `max_depth`.
    concurrency: ?usize = null,
};

/// The most calls the chain itself makes: four fixed stages, two per derisk round, and an
/// execute and review pair for every tier of every leaf. Null when the total overflows.
pub fn bound(bounds: Bounds) ?usize {
    const rounds = std.math.mul(usize, bounds.max_derisk_rounds, 2) catch return null;
    const tiers = std.math.mul(usize, bounds.tier_order.len, 2) catch return null;
    const leaves = std.math.mul(usize, bounds.max_depth, tiers) catch return null;
    return std.math.add(usize, std.math.add(usize, rounds, 4) catch return null, leaves) catch null;
}

/// A `DelegationError` or `TrellisError` arrives as the tagged JSON of `Exit.failure`.
pub fn run(runtime: common.Runtime, prompt: []const u8, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, prompt, options);
    return result;
}

fn refuse(arena: Allocator, failure: DelegationError) Allocator.Error!common.Exit {
    return .{ .failure = try failure.toValue(arena) };
}

fn refusal(arena: Allocator, options: Options) Allocator.Error!?DelegationError {
    const bounds = options.bounds;
    if (!common.isPositive(bounds.max_depth) or !common.isPositive(bounds.max_derisk_rounds)) return .{
        .code = .invalid_bounds,
        .message = "maxDepth and maxDeriskRounds must be positive safe integers",
    };
    if (options.concurrency) |concurrency| if (!common.isPositive(concurrency)) return .{
        .code = .invalid_bounds,
        .message = try std.fmt.allocPrint(
            arena,
            "Delegation concurrency must be a positive safe integer, received {d}",
            .{concurrency},
        ),
    };
    if (bounds.tier_order.len == 0) return .{
        .code = .invalid_bounds,
        .message = "tierOrder must name at least one tier, weakest first",
    };
    var missing: std.ArrayList([]const u8) = .empty;
    for (bounds.tier_order) |tier| if (find(options.execute, tier) == null) try missing.append(arena, tier);
    if (missing.items.len > 0) return .{
        .code = .missing_tier,
        .message = try std.fmt.allocPrint(
            arena,
            "execute has no flow for tier {s}",
            .{try std.mem.join(arena, ", ", missing.items)},
        ),
    };
    return null;
}

fn find(tiers: []const Tier, name: []const u8) ?common.Member(Work) {
    for (tiers) |tier| if (std.mem.eql(u8, tier.name, name)) return tier.effect;
    return null;
}

fn execute(arena: Allocator, io: std.Io, prompt: []const u8, options: Options) parallel.Error!common.Exit {
    if (try refusal(arena, options)) |failure| return refuse(arena, failure);
    const refined = try options.refine.call(arena, io, .{ .prompt = prompt });
    if (refined != .success) return refined;
    const goal = refined.success;
    const derisked = switch (try deriskPlan(arena, io, goal, options)) {
        .settled => |settled| settled,
        .stopped => |exit| {
            if (exit != .pattern_error) return exit;
            return refuse(arena, .{ .code = .derisk_failed, .message = exit.pattern_error.message });
        },
    };
    const plan = derisked.plan;
    const depth = options.bounds.max_depth;
    const tree = try trellis.validate(arena, plan, .{ .fuel = depth, .depth = depth, .fanout = depth });
    if (tree.refusals.len > 0) return refusePlan(arena, tree.refusals, depth);

    const outputs = try arena.alloc(Json, tree.leaves.len);
    var slots: std.StringHashMapUnmanaged(usize) = .empty;
    try slots.ensureTotalCapacity(arena, std.math.cast(u32, tree.leaves.len) orelse return error.OutOfMemory);
    for (tree.leaves, 0..) |leaf, index| slots.putAssumeCapacity(leaf.path, index);
    var ladder: Ladder = .{ .options = options, .goal = goal, .slots = slots, .outputs = outputs };
    const executed = try trellis.execute(.{ .allocator = arena, .io = io }, plan, .{
        .leaf = .{ .context = &ladder, .run = Ladder.run },
        .concurrency = options.concurrency orelse depth,
    });
    if (executed.exit != .success) return executed.exit;
    const reviewed = try options.review.call(arena, io, .{ .chain = .{
        .goal = goal,
        .plan = plan,
        .leaves = outputs,
    } });
    if (reviewed != .success) return reviewed;
    return options.settle.call(arena, io, .{
        .prompt = prompt,
        .goal = goal,
        .plan = plan,
        .leaves = outputs,
        .review = reviewed.success,
        .derisk_exhausted = derisked.exhausted,
    });
}

const Derisked = union(enum) { settled: struct { plan: Json, exhausted: bool }, stopped: common.Exit };

fn deriskPlan(arena: Allocator, io: std.Io, goal: Json, options: Options) Allocator.Error!Derisked {
    var request: Plan = .{ .goal = goal, .round = 1 };
    while (true) {
        const planned = try options.plan.call(arena, io, request);
        if (planned != .success) return .{ .stopped = planned };
        const reviewed = try options.derisk.call(arena, io, .{
            .goal = goal,
            .plan = planned.success,
            .round = request.round,
        });
        if (reviewed != .success) return .{ .stopped = reviewed };
        const approved = common.accepted(reviewed.success);
        if (approved or request.round == options.bounds.max_derisk_rounds) {
            return .{ .settled = .{ .plan = planned.success, .exhausted = !approved } };
        }
        request = .{
            .goal = goal,
            .round = request.round + 1,
            .previous = planned.success,
            .derisk = reviewed.success,
        };
    }
}

fn refusePlan(arena: Allocator, refusals: []const trellis.TrellisError, fuel: usize) Allocator.Error!common.Exit {
    const reasons = try arena.alloc(Json, refusals.len);
    for (refusals, reasons) |reason, *value| value.* = try reason.toValue(arena);
    var failure = try refusals[0].toValue(arena);
    try failure.object.put(arena, "cause", try common.object(arena, &.{
        .{ .name = "rounds", .value = .{ .array = .init(arena) } },
        .{ .name = "remaining", .value = .{ .integer = @intCast(fuel) } },
        .{ .name = "refusals", .value = try common.array(arena, reasons) },
    }));
    return .{ .failure = failure };
}

const Ladder = struct {
    options: Options,
    goal: Json,
    slots: std.StringHashMapUnmanaged(usize),
    /// Each leaf writes only its own slot.
    outputs: []Json,

    fn run(ptr: ?*anyopaque, arena: Allocator, io: std.Io, leaf: trellis.Leaf) common.MemberError!common.Exit {
        const ladder: *const Ladder = @ptrCast(@alignCast(ptr.?));
        const options = ladder.options;
        var attempts: std.ArrayList(Json) = .empty;
        for (options.bounds.tier_order) |tier| {
            const name: Json = .{ .string = try arena.dupe(u8, tier) };
            const exit = try find(options.execute, tier).?.call(arena, io, .{
                .leaf = leaf,
                .tier = tier,
                .goal = ladder.goal,
                .budget = options.budget,
            });
            if (try common.typedFailure(exit, arena)) |failure| {
                try attempts.append(arena, try common.object(arena, &.{
                    .{ .name = "tier", .value = name },
                    .{ .name = "error", .value = failure },
                }));
                continue;
            }
            if (exit != .success) return exit;
            const reviewed = try options.review.call(arena, io, .{ .leaf = .{
                .leaf = leaf,
                .tier = tier,
                .output = exit.success,
            } });
            switch (reviewed) {
                .success => |decision| if (common.accepted(decision)) {
                    ladder.outputs[ladder.slots.get(leaf.path).?] = exit.success;
                    return exit;
                },
                .pattern_error => |failure| return unsettled(arena, leaf.path, try failure.toValue(arena)),
                else => return reviewed,
            }
            try attempts.append(arena, try common.object(arena, &.{
                .{ .name = "tier", .value = name },
                .{ .name = "rejected", .value = .{ .bool = true } },
            }));
        }
        return unsettled(arena, leaf.path, try common.array(arena, attempts.items));
    }

    fn unsettled(arena: Allocator, path: []const u8, cause: Json) Allocator.Error!common.Exit {
        return refuse(arena, .{
            .code = .leaf_failed,
            .path = path,
            .message = try std.fmt.allocPrint(arena, "No tier settled the leaf at {s}", .{path}),
            .cause = cause,
        });
    }
};
