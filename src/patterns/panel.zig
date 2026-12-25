//! Ask named panelists the same question and hand one moderator every answer.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Panelist = struct { name: []const u8, effect: common.Member(Json) };
/// `opinions` is keyed by panelist name in record order, whatever order the panelists settled in.
pub const Moderate = struct { input: Json, opinions: Json };

pub const Options = struct {
    panelists: []const Panelist,
    moderator: common.Member(Moderate),
    /// Without a bound every panelist starts together.
    concurrency: ?usize = null,
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) parallel.Error!common.Exit {
    const count = options.panelists.len;
    if (count == 0) return common.refuse(.invalid_decorator, "Panel requires at least one panelist");
    const concurrency = options.concurrency orelse count;
    if (!common.isPositive(concurrency)) return common.refuse(.invalid_decorator, try std.fmt.allocPrint(
        arena,
        "Panel concurrency must be a positive safe integer, received {d}",
        .{concurrency},
    ));
    const names = try arena.alloc([]const u8, count);
    for (options.panelists, names) |panelist, *name| name.* = panelist.name;
    const order = (try common.keyOrder(arena, names)) orelse
        return common.refuse(.invalid_decorator, "Panel panelist names must be unique");
    const calls = try arena.alloc(parallel.Call(Json), count);
    for (order, calls) |index, *call| call.* = .{ .effect = options.panelists[index].effect, .input = input };
    const exits = try arena.alloc(common.Exit, count);
    if (try parallel.join(Json, arena, io, calls, concurrency, .halt, exits)) |exit| return exit;
    const opinions = try arena.alloc(Json, count);
    for (order, exits) |index, exit| opinions[index] = exit.success;
    return options.moderator.call(arena, io, .{
        .input = input,
        .opinions = try common.record(arena, names, opinions),
    });
}
