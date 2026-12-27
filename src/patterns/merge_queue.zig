//! Land members in descending priority at a concurrency the queue owns.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const default_priority = 1000;
pub const FailurePolicy = enum { halt, quarantine };
/// Priority decides `position` and stays out of the member payload.
pub const Landing = struct { id: []const u8, position: usize, input: Json };
pub const Member = struct { id: []const u8, priority: ?i64 = null, effect: common.Member(Landing) };

pub const Options = struct {
    members: []const Member,
    concurrency: usize = 1,
    priority: i64 = default_priority,
    failure_policy: FailurePolicy,
};

/// `member` is the declaration index and `position` is the resolved place in the queue.
pub const Position = struct { id: []const u8, priority: i64, position: usize, member: usize };

/// Resolves the landing order, or the first member whose effective priority is not a safe integer.
pub fn ordered(arena: Allocator, members: []const Member, priority: i64) Allocator.Error!union(enum) {
    queue: []const Position,
    refused: common.PatternError,
} {
    const queue = try arena.alloc(Position, members.len);
    for (members, queue, 0..) |member, *entry, index| {
        const rank = member.priority orelse priority;
        if (@abs(rank) > common.max_safe_integer) return .{ .refused = .{
            .code = .invalid_decorator,
            .message = try std.fmt.allocPrint(
                arena,
                "MergeQueue priority for member \"{s}\" must be a safe integer, received {d}",
                .{ member.id, rank },
            ),
        } };
        entry.* = .{ .id = member.id, .priority = rank, .position = index, .member = index };
    }
    std.mem.sortUnstable(Position, queue, {}, landsBefore);
    for (queue, 0..) |*entry, index| entry.position = index;
    return .{ .queue = queue };
}

fn landsBefore(_: void, left: Position, right: Position) bool {
    return if (left.priority != right.priority) left.priority > right.priority else left.member < right.member;
}

pub fn run(runtime: common.Runtime, input: Json, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) parallel.Error!common.Exit {
    const count = options.members.len;
    if (count == 0) return common.refuse(.invalid_decorator, "MergeQueue requires at least one member");
    const ids = try arena.alloc([]const u8, count);
    for (options.members, ids) |member, *id| id.* = member.id;
    if (try common.keyOrder(arena, ids) == null) {
        return common.refuse(.invalid_decorator, "MergeQueue member ids must be unique");
    }
    if (!common.isPositive(options.concurrency)) {
        return common.refuse(.invalid_decorator, "MergeQueue concurrency must be a positive safe integer");
    }
    // A wider queue would start the next member before the failure ahead of it was known.
    if (options.failure_policy == .halt and options.concurrency > 1) {
        return common.refuse(.invalid_decorator, "MergeQueue halt requires concurrency 1");
    }
    const queue = switch (try ordered(arena, options.members, options.priority)) {
        .queue => |queue| queue,
        .refused => |failure| return .{ .pattern_error = failure },
    };
    const calls = try arena.alloc(parallel.Call(Landing), count);
    for (queue, calls, ids) |entry, *call, *id| {
        id.* = entry.id;
        call.* = .{
            .effect = options.members[entry.member].effect,
            .input = .{ .id = entry.id, .position = entry.position, .input = input },
        };
    }
    const exits = try arena.alloc(common.Exit, count);
    const policy: parallel.Policy = if (options.failure_policy == .halt) .halt else .settle;
    if (try parallel.join(Landing, arena, io, calls, options.concurrency, policy, exits)) |exit| return exit;
    var landed = std.json.Array.init(arena);
    var quarantined = std.json.Array.init(arena);
    for (ids, exits) |id, exit| {
        const name: Json = .{ .string = try arena.dupe(u8, id) };
        if (exit == .success) {
            try landed.append(try common.object(arena, &.{
                .{ .name = "id", .value = name },
                .{ .name = "output", .value = exit.success },
            }));
        } else try quarantined.append(try common.object(arena, &.{
            .{ .name = "id", .value = name },
            .{ .name = "error", .value = (try common.typedFailure(exit, arena)).? },
        }));
    }
    return .{ .success = try common.object(arena, &.{
        .{ .name = "landed", .value = .{ .array = landed } },
        .{ .name = "quarantined", .value = .{ .array = quarantined } },
        .{ .name = "order", .value = try common.strings(arena, ids) },
    }) };
}
