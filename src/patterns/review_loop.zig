//! Produce once, review each round, and revise only when the loop can continue.
const std = @import("std");
const common = @import("common.zig");
const stall = @import("stall.zig");
const Json = common.Json;
const Allocator = common.Allocator;
const invalid_stall = "ReviewLoop stall rounds must be a safe integer of at least 2";

pub const Review = struct { output: Json, round: usize };
pub const Revise = struct { output: Json, review: Json, round: usize };
pub const StallOptions = struct {
    policy: stall.Policy,
    context: ?*anyopaque = null,
    signals: ?*const fn (?*anyopaque, Allocator, Json) Allocator.Error!stall.Observation = null,
};
pub const Options = struct {
    produce: common.Member(Json),
    review: common.Member(Review),
    revise: common.Member(Revise),
    max_rounds: usize,
    stall: ?StallOptions = null,
};

pub fn run(
    runtime: common.Runtime,
    fingerprint: stall.Fingerprint,
    input: Json,
    options: Options,
) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, fingerprint, input, options);
    return result;
}

fn execute(
    arena: Allocator,
    io: std.Io,
    fingerprint: stall.Fingerprint,
    input: Json,
    options: Options,
) Allocator.Error!common.Exit {
    if (!common.isPositive(options.max_rounds)) {
        return common.refuse(.invalid_decorator, "ReviewLoop maxRounds must be a positive safe integer");
    }
    if (options.stall) |config| if (!stall.valid(config.policy)) {
        return common.refuse(.invalid_decorator, invalid_stall);
    };
    const produced = try options.produce.call(arena, io, input);
    if (produced != .success) return produced;
    var output = produced.success;
    var state: stall.State = .{};
    var round: usize = 1;
    while (true) : (round += 1) {
        const reviewed = try options.review.call(arena, io, .{ .output = output, .round = round });
        if (reviewed != .success) return reviewed;
        const review = reviewed.success;
        if (common.accepted(review)) return settle(arena, "Approved", output, null, null);
        if (round == options.max_rounds) return settle(arena, "Exhausted", output, review, null);
        if (options.stall) |config| {
            const signals: stall.Observation = if (config.signals) |read|
                try read(config.context, arena, output)
            else
                .{ .output = output };
            const next = stall.observe(arena, fingerprint, config.policy, state, signals) catch |err| switch (err) {
                error.InvalidStallPolicy => return common.refuse(.invalid_decorator, invalid_stall),
                error.OutOfMemory => return error.OutOfMemory,
            };
            state = next.state;
            if (next.stalled) |verdict| {
                if (verdict.on == .escalate) return common.refuse(.stalled, try std.fmt.allocPrint(
                    arena,
                    "ReviewLoop stalled: the same result for {d} rounds in a row",
                    .{verdict.rounds},
                ));
                return settle(arena, "Stalled", output, review, try verdict.toValue(arena));
            }
        }
        const revised = try options.revise.call(arena, io, .{ .output = output, .review = review, .round = round });
        if (revised != .success) return revised;
        output = revised.success;
    }
}

fn settle(arena: Allocator, tag: []const u8, output: Json, review: ?Json, verdict: ?Json) Allocator.Error!common.Exit {
    var result = try common.object(arena, &.{
        .{ .name = "_tag", .value = .{ .string = tag } },
        .{ .name = "output", .value = output },
    });
    if (review) |value| try result.object.put(arena, "review", value);
    if (verdict) |value| try result.object.put(arena, "stalled", value);
    return .{ .success = result };
}
