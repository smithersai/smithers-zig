//! Capture once, compare with a remembered baseline, and alert only when it moved.
const std = @import("std");
const common = @import("common.zig");
const Json = common.Json;
const Allocator = common.Allocator;

pub const Capture = struct { input: Json, baseline: Json };
pub const Compare = struct { snapshot: Json, baseline: Json };
pub const Alert = struct { comparison: Json, snapshot: Json, baseline: Json };
/// Reads a comparison that reports a magnitude rather than a verdict.
pub const AlertIf = struct { context: ?*anyopaque = null, read: *const fn (?*anyopaque, Json) bool };

pub const Options = struct {
    baseline: Json,
    capture: common.Member(Capture),
    compare: common.Member(Compare),
    alert_if: ?AlertIf = null,
    alert: ?common.Member(Alert) = null,
};

pub fn run(runtime: common.Runtime, input: Json, options: Options) Allocator.Error!common.Run {
    var result = try common.Run.init(runtime);
    errdefer result.deinit();
    result.exit = try execute(result.allocator(), runtime.io, input, options);
    return result;
}

/// The default reader accepts only `true` or an object whose `drifted` is exactly `true`.
pub fn drifted(comparison: Json) bool {
    return common.isBool(comparison, true) or common.isBool(common.get(comparison, "drifted") orelse .null, true);
}

fn execute(arena: Allocator, io: std.Io, input: Json, options: Options) Allocator.Error!common.Exit {
    const baseline = options.baseline;
    const captured = try options.capture.call(arena, io, .{ .input = input, .baseline = baseline });
    if (captured != .success) return captured;
    const snapshot = captured.success;
    const compared = try options.compare.call(arena, io, .{ .snapshot = snapshot, .baseline = baseline });
    if (compared != .success) return compared;
    const comparison = compared.success;
    const moved = if (options.alert_if) |reader| reader.read(reader.context, comparison) else drifted(comparison);
    var outcome = try common.object(arena, &.{
        .{ .name = "snapshot", .value = snapshot },
        .{ .name = "comparison", .value = comparison },
        .{ .name = "drifted", .value = .{ .bool = moved } },
    });
    if (moved) if (options.alert) |alert| {
        const raised = try alert.call(arena, io, .{
            .comparison = comparison,
            .snapshot = snapshot,
            .baseline = baseline,
        });
        if (raised != .success) return raised;
        try outcome.object.put(arena, "alert", raised.success);
    };
    return .{ .success = outcome };
}
