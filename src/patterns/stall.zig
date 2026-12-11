//! Data-only round observation shared by loops and durable callers.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const On = enum { stop, park, escalate };
pub const Signal = enum { tree, checks, output };
pub const Policy = struct { rounds: usize, on: On = .stop };
pub const Observation = struct { tree: ?[]const u8 = null, checks: ?[]const []const u8 = null, output: ?Json = null };
pub const State = struct {
    tree: ?Streak = null,
    checks: ?Streak = null,
    output: ?Streak = null,

    pub const Streak = struct { key: []const u8, rounds: usize };
};

pub const Fingerprint = struct {
    context: ?*anyopaque = null,
    digest: *const fn (?*anyopaque, Allocator, Json) Allocator.Error!?[64]u8,
};

pub const Verdict = struct {
    signal: Signal,
    rounds: usize,
    on: On,

    pub fn toValue(verdict: Verdict, arena: Allocator) Allocator.Error!Json {
        return common.object(arena, &.{
            .{ .name = "_tag", .value = .{ .string = "Stalled" } },
            .{ .name = "signal", .value = .{ .string = @tagName(verdict.signal) } },
            .{ .name = "rounds", .value = .{ .integer = @intCast(verdict.rounds) } },
            .{ .name = "on", .value = .{ .string = @tagName(verdict.on) } },
        });
    }
};

pub const Error = Allocator.Error || error{InvalidStallPolicy};
pub const Next = struct { state: State, stalled: ?Verdict };

pub fn valid(policy: Policy) bool {
    return common.isPositive(policy.rounds) and policy.rounds >= 2;
}

/// Returns a plain checkpoint in the caller's arena. Prior checkpoint keys remain valid for its lifetime.
pub fn observe(
    arena: Allocator,
    fingerprint: Fingerprint,
    policy: Policy,
    prior: State,
    round: Observation,
) Error!Next {
    if (!valid(policy)) return error.InvalidStallPolicy;
    const checks = if (round.checks) |names| try checksKey(arena, names) else null;
    defer if (checks) |bytes| arena.free(bytes);
    const hash = if (round.output) |value| try fingerprint.digest(fingerprint.context, arena, value) else null;
    const state: State = .{
        .tree = try streak(arena, prior.tree, round.tree),
        .checks = try streak(arena, prior.checks, checks),
        .output = try streak(arena, prior.output, if (hash) |*bytes| bytes else null),
    };
    inline for (.{ .tree, .checks, .output }) |signal| {
        if (@field(state, @tagName(signal))) |item| {
            if (item.rounds >= policy.rounds) {
                return .{ .state = state, .stalled = .{ .signal = signal, .rounds = item.rounds, .on = policy.on } };
            }
        }
    }
    return .{ .state = state, .stalled = null };
}

fn streak(arena: Allocator, prior: ?State.Streak, current: ?[]const u8) Allocator.Error!?State.Streak {
    const key = current orelse return null;
    if (prior) |item| if (std.mem.eql(u8, item.key, key)) {
        return .{ .key = item.key, .rounds = @min(item.rounds +| 1, common.max_safe_integer) };
    };
    return .{ .key = try arena.dupe(u8, key), .rounds = 1 };
}

fn checksKey(arena: Allocator, names: []const []const u8) Allocator.Error!?[]u8 {
    if (names.len == 0) return null;
    const sorted = try arena.dupe([]const u8, names);
    defer arena.free(sorted);
    std.mem.sortUnstable([]const u8, sorted, {}, common.utf16Less);
    var len: usize = 1;
    for (sorted[1..]) |name| {
        if (std.mem.eql(u8, name, sorted[len - 1])) continue;
        sorted[len] = name;
        len += 1;
    }
    return try std.json.Stringify.valueAlloc(arena, sorted[0..len], .{});
}
