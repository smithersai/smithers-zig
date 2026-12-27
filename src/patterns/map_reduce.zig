//! Map every shard under one concurrency bound, then reduce the values in shard order.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const OnEmpty = enum { reduce, succeed, fail };
/// `input` is the whole `{ shards }` payload the pattern was called with.
pub const Map = struct { shard: Json, index: usize, input: Json };
pub const Reduce = struct { input: Json, mapped: []const Json };

pub const Options = struct {
    map: common.Member(Map),
    reduce: common.Member(Reduce),
    concurrency: usize,
    on_empty: OnEmpty,
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) parallel.Error!common.Exit {
    if (!common.isPositive(options.concurrency)) {
        return common.refuse(.invalid_decorator, "MapReduce concurrency must be a positive safe integer");
    }
    const declared = common.get(input, "shards") orelse .null;
    if (declared != .array) return common.refuse(.invalid_input, "MapReduce input must contain a shards array");
    const shards = declared.array.items;
    if (shards.len == 0) switch (options.on_empty) {
        .fail => return common.refuse(.exhausted, "MapReduce received no shards"),
        .succeed => return .{ .success = .{ .array = .init(arena) } },
        .reduce => return options.reduce.call(arena, io, .{ .input = input, .mapped = &.{} }),
    };
    const calls = try arena.alloc(parallel.Call(Map), shards.len);
    for (shards, calls, 0..) |shard, *call, index| {
        call.* = .{ .effect = options.map, .input = .{ .shard = shard, .index = index, .input = input } };
    }
    const exits = try arena.alloc(common.Exit, shards.len);
    if (try parallel.join(Map, arena, io, calls, options.concurrency, .halt, exits)) |exit| return exit;
    const mapped = try arena.alloc(Json, shards.len);
    for (exits, mapped) |exit, *value| value.* = exit.success;
    return options.reduce.call(arena, io, .{ .input = input, .mapped = mapped });
}
