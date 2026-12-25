//! Run a quarantined shadow beside the primary and measure the gap between them.
const std = @import("std");
const common = @import("common.zig");
const parallel = @import("parallel.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Score = struct { primary: Json, shadow: Json };

pub const Options = struct {
    primary: common.Member(Json),
    shadow: common.Member(Json),
    /// Returns `{ primary, shadow }` scores. It runs only when the shadow produced a value.
    score: ?common.Member(Score) = null,
};

/// `difference` is `primary - shadow`, so a tie or a better shadow means the cheaper seat wins.
pub const Delta = struct {
    primary: f64,
    shadow: f64,
    difference: f64,
    cheaper_wins: bool,

    pub fn toValue(measured: Delta, arena: Allocator) Allocator.Error!Json {
        return common.object(arena, &.{
            .{ .name = "primary", .value = common.numeric(measured.primary) },
            .{ .name = "shadow", .value = common.numeric(measured.shadow) },
            .{ .name = "difference", .value = common.numeric(measured.difference) },
            .{ .name = "cheaperWins", .value = .{ .bool = measured.cheaper_wins } },
        });
    }
};

/// Compares two scores, or returns null when either one or their difference is not finite.
pub fn delta(primary: f64, shadow: f64) ?Delta {
    if (!std.math.isFinite(primary) or !std.math.isFinite(shadow) or !std.math.isFinite(primary - shadow)) return null;
    const difference = roundTwelve(primary - shadow);
    return .{ .primary = primary, .shadow = shadow, .difference = difference, .cheaper_wins = difference <= 0 };
}

/// `Number(value.toFixed(12))`. The product is exact in f128, so ties follow the binary value.
fn roundTwelve(value: f64) f64 {
    const scale = 1_000_000_000_000;
    if (@abs(value) >= 1e21) return value;
    const units: u128 = @intFromFloat(@floor(@as(f128, @abs(value)) * scale + 0.5));
    var buffer: [64]u8 = undefined;
    const decimal = std.fmt.bufPrint(&buffer, "{d}.{d:0>12}", .{ units / scale, units % scale }) catch unreachable;
    const magnitude = std.fmt.parseFloat(f64, decimal) catch unreachable;
    return if (value < 0 and magnitude != 0) -magnitude else magnitude;
}

pub fn run(runtime: common.Runtime, input: Json, options: Options) parallel.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

const Pair = struct {
    input: Json,
    options: Options,
    exits: *[2]common.Exit,

    pub fn run(pair: Pair, arena: Allocator, io: std.Io, index: usize) Allocator.Error!common.Exit {
        const effect = if (index == 0) pair.options.primary else pair.options.shadow;
        return effect.call(arena, io, pair.input);
    }

    // A shadow is interrupted only because the run is. Quarantining that would hide the cancellation.
    pub fn collect(pair: Pair, _: Allocator, index: usize, exit: common.Exit) Allocator.Error!?common.Exit {
        if (exit != .success and (index == 0 or exit == .interrupted)) return exit;
        pair.exits[index] = exit;
        return null;
    }
};

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) parallel.Error!common.Exit {
    var exits: [2]common.Exit = undefined;
    const pair: Pair = .{ .input = input, .options = options, .exits = &exits };
    if (try parallel.collect(Pair, pair, arena, io, exits.len, exits.len)) |exit| return exit;
    const primary = exits[0].success;
    if (exits[1] != .success) return .{ .success = try common.object(arena, &.{
        .{ .name = "primary", .value = primary },
        .{ .name = "shadow", .value = try common.object(arena, &.{
            .{ .name = "quarantined", .value = .{ .bool = true } },
            .{ .name = "cause", .value = try causeValue(arena, exits[1]) },
        }) },
    }) };
    const shadow = exits[1].success;
    var outcome = try common.object(arena, &.{
        .{ .name = "primary", .value = primary },
        .{ .name = "shadow", .value = try common.object(arena, &.{
            .{ .name = "quarantined", .value = .{ .bool = false } },
            .{ .name = "value", .value = shadow },
        }) },
    });
    const scorer = options.score orelse return .{ .success = outcome };
    const scored = try scorer.call(arena, io, .{ .primary = primary, .shadow = shadow });
    if (scored != .success) return scored;
    if (scored.success == .null) return .{ .defect = .{ .string = "Sidecar scorer returned no scores" } };
    const first = common.get(scored.success, "primary");
    const second = common.get(scored.success, "shadow");
    const left = finite(first) orelse return refuseScore(arena, "primary score", first);
    const right = finite(second) orelse return refuseScore(arena, "shadow score", second);
    const measured = delta(left, right) orelse return refuseScore(arena, "score difference", .{ .float = left - right });
    try outcome.object.put(arena, "delta", try measured.toValue(arena));
    return .{ .success = outcome };
}

fn finite(value: ?Json) ?f64 {
    const float = common.number(value orelse return null) orelse return null;
    return if (std.math.isFinite(float)) float else null;
}

fn refuseScore(arena: Allocator, subject: []const u8, value: ?Json) Allocator.Error!common.Exit {
    return common.refuse(.invalid_input, try std.fmt.allocPrint(
        arena,
        "Sidecar {s} must be a finite number, received {s}",
        .{ subject, try common.text(arena, value) },
    ));
}

/// The pinned Effect JSON form of a cause with one reason.
fn causeValue(arena: Allocator, exit: common.Exit) Allocator.Error!Json {
    const reason = if (exit == .defect) try common.object(arena, &.{
        .{ .name = "_tag", .value = .{ .string = "Die" } },
        .{ .name = "defect", .value = exit.defect },
    }) else try common.object(arena, &.{
        .{ .name = "_tag", .value = .{ .string = "Fail" } },
        .{ .name = "error", .value = (try common.typedFailure(exit, arena)).? },
    });
    return common.object(arena, &.{
        .{ .name = "_id", .value = .{ .string = "Cause" } },
        .{ .name = "reasons", .value = try common.array(arena, &.{reason}) },
    });
}
