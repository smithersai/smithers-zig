//! Try rungs in declaration order, with optional per-rung and shared decision services.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Decision = struct { result: Json, level: usize };
pub const Rung = struct { run: common.Member(Json), escalate_if: ?common.Member(Decision) = null };
pub const Options = struct {
    rungs: []const Rung,
    accept: ?common.Member(Json) = null,
    fallback: ?common.Member(Json) = null,
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    if (options.rungs.len == 0) return common.refuse(.invalid_decorator, "Escalation requires at least one rung");
    var last: Json = .null;
    for (options.rungs, 0..) |rung, level| {
        const exit = try rung.run.call(arena, io, input);
        if (exit != .success) return exit;
        last = exit.success;
        const escalate = if (rung.escalate_if) |decide| blk: {
            const verdict = try decide.call(arena, io, .{ .result = last, .level = level });
            if (verdict != .success) return verdict;
            break :blk !common.isBool(verdict.success, false);
        } else if (options.accept) |decide| blk: {
            const verdict = try decide.call(arena, io, last);
            if (verdict != .success) return verdict;
            break :blk !common.accepted(verdict.success);
        } else defaultEscalate(last);
        if (!escalate) return settle(arena, level, last, false);
    }
    if (options.fallback) |fallback| {
        const exit = try fallback.call(arena, io, input);
        if (exit != .success) return exit;
        return settle(arena, options.rungs.len, exit.success, false);
    }
    return settle(arena, options.rungs.len - 1, last, true);
}

pub fn defaultEscalate(value: Json) bool {
    if (value == .null) return true;
    if (value != .object) return false;
    if (value.object.get("error")) |failure| {
        if (failure != .null and !common.isBool(failure, false)) return true;
    }
    return common.isBool(value.object.get("failed") orelse .null, true) or
        common.isBool(value.object.get("ok") orelse .null, false);
}

fn settle(arena: Allocator, level: usize, result: Json, exhausted: bool) Allocator.Error!common.Exit {
    var outcome = try common.object(arena, &.{
        .{ .name = "level", .value = .{ .integer = @intCast(level) } },
        .{ .name = "result", .value = result },
        .{ .name = "exhausted", .value = .{ .bool = exhausted } },
    });
    if (exhausted) try outcome.object.put(arena, "accepted", .{ .bool = false });
    return .{ .success = outcome };
}

test "rung decision overrides acceptance and exhausted ladders preserve the last result" {
    const Case = struct {
        fn echo(_: ?*anyopaque, _: Allocator, _: std.Io, input: Json) common.MemberError!common.Exit {
            return .{ .success = input };
        }
        fn stop(_: ?*anyopaque, _: Allocator, _: std.Io, request: Decision) common.MemberError!common.Exit {
            return .{ .success = .{ .bool = request.level != 0 } };
        }
        fn fail(_: ?*anyopaque, _: Allocator, _: std.Io, _: Json) common.MemberError!common.Exit {
            return .{ .failure = .{ .string = "decision ran" } };
        }
    };
    const runtime: common.Runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    var accepted = try run(runtime, .null, .{
        .rungs = &.{.{ .run = .{ .run = Case.echo }, .escalate_if = .{ .run = Case.stop } }},
        .accept = .{ .run = Case.fail },
        .fallback = .{ .run = Case.fail },
    });
    defer accepted.deinit();
    try std.testing.expect(!accepted.exit.success.object.get("exhausted").?.bool);
    var spent = try run(runtime, .null, .{ .rungs = &.{.{ .run = .{ .run = Case.echo } }} });
    defer spent.deinit();
    try std.testing.expect(spent.exit.success.object.get("exhausted").?.bool);
    try std.testing.expect(!spent.exit.success.object.get("accepted").?.bool);
    try std.testing.expectEqual(@as(i64, 0), spent.exit.success.object.get("level").?.integer);
}
