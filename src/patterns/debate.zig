//! Alternate a proponent and an opponent for fixed rounds, then judge the transcript.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Turn = struct { proponent: Json, opponent: Json };
/// A transcript holds the turns settled so far and is borrowed for the call it is passed to.
pub const Propose = struct { input: Json, transcript: []const Turn, round: usize };
pub const Oppose = struct { input: Json, transcript: []const Turn, proponent: Json, round: usize };
pub const Judge = struct { input: Json, transcript: []const Turn };

pub const Options = struct {
    proponent: common.Member(Propose),
    opponent: common.Member(Oppose),
    judge: common.Member(Judge),
    rounds: usize,
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    if (!common.isPositive(options.rounds)) return common.refuse(.invalid_decorator, try std.fmt.allocPrint(
        arena,
        "Debate rounds must be a positive safe integer, received {d}",
        .{options.rounds},
    ));
    var transcript: std.ArrayList(Turn) = .empty;
    for (1..options.rounds + 1) |round| {
        const proponent = try options.proponent.call(arena, io, .{
            .input = input,
            .transcript = transcript.items,
            .round = round,
        });
        if (proponent != .success) return proponent;
        const opponent = try options.opponent.call(arena, io, .{
            .input = input,
            .transcript = transcript.items,
            .proponent = proponent.success,
            .round = round,
        });
        if (opponent != .success) return opponent;
        try transcript.append(arena, .{ .proponent = proponent.success, .opponent = opponent.success });
    }
    return options.judge.call(arena, io, .{ .input = input, .transcript = transcript.items });
}
