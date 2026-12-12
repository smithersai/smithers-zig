//! Backup selection for evaluator outages that have not already been billed.
const std = @import("std");
const evaluator = @import("evaluator.zig");

pub const Fallback = struct {
    primary: evaluator.Evaluator,
    backup: evaluator.Evaluator,

    pub fn service(fallback: *Fallback) evaluator.Evaluator {
        return .{ .context = fallback, .evaluate = evaluate };
    }

    fn evaluate(
        pointer: ?*anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        request: evaluator.Request,
    ) evaluator.Error!evaluator.Result {
        const fallback: *const Fallback = @ptrCast(@alignCast(pointer.?));
        try io.checkCancel();
        const main = try fallback.primary.evaluate(fallback.primary.context, arena, io, request);
        if (main != .failure or !canFallback(main.failure)) return main;
        try io.checkCancel();
        const secondary = try fallback.backup.evaluate(fallback.backup.context, arena, io, request);
        if (secondary != .failure or main.failure.code != .refused or main.failure.status != 429) return secondary;
        switch (secondary.failure.code) {
            .@"unreachable", .timeout, .unconfigured => {
                var quota = main.failure;
                quota.usage = secondary.failure.usage;
                return .{ .failure = quota };
            },
            else => return secondary,
        }
    }
};

pub fn canFallback(failure: evaluator.EvaluatorError) bool {
    if (failure.usage != null or failure.permission != null) return false;
    return switch (failure.code) {
        .@"unreachable", .timeout => true,
        .refused => if (failure.status) |status| status == 429 or status >= 500 else false,
        else => false,
    };
}

test "fallback takes only unpaid transport failures and retains primary quota with metered backup" {
    const Probe = struct {
        calls: usize = 0,
        value: evaluator.Result,

        fn read(pointer: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: evaluator.Request) evaluator.Error!evaluator.Result {
            const probe: *@This() = @ptrCast(@alignCast(pointer.?));
            probe.calls += 1;
            return probe.value;
        }
    };
    const paid: evaluator.Usage = .{ .inputTokens = 33, .outputTokens = 4 };
    var first: Probe = .{ .value = .{ .failure = .{ .code = .refused, .status = 429, .resetAtEpochMillis = 1234, .message = "quota" } } };
    var second: Probe = .{ .value = .{ .failure = .{ .code = .timeout, .message = "backup timed out", .usage = paid } } };
    var composed: Fallback = .{
        .primary = .{ .context = &first, .evaluate = Probe.read },
        .backup = .{ .context = &second, .evaluate = Probe.read },
    };
    const service = composed.service();
    const request: evaluator.Request = .{ .state = .null, .questions = &.{} };
    const result = (try service.evaluate(service.context, std.testing.allocator, std.testing.io, request)).failure;
    try std.testing.expectEqual(@as(u16, 429), result.status.?);
    try std.testing.expectEqual(@as(i64, 1234), result.resetAtEpochMillis.?);
    try std.testing.expectEqual(@as(f64, 4), result.usage.?.outputTokens);
    first.value.failure.usage = paid;
    try std.testing.expectEqualStrings("quota", (try service.evaluate(service.context, std.testing.allocator, std.testing.io, request)).failure.message);
    try std.testing.expectEqual(@as(usize, 1), second.calls);
    first.value.failure = .{ .code = .unconfigured, .message = "credential", .permission = .required };
    _ = try service.evaluate(service.context, std.testing.allocator, std.testing.io, request);
    try std.testing.expectEqual(@as(usize, 1), second.calls);
    first.value.failure = .{ .code = .refused, .status = 422, .message = "invalid question" };
    _ = try service.evaluate(service.context, std.testing.allocator, std.testing.io, request);
    try std.testing.expectEqual(@as(usize, 1), second.calls);
    first.value.failure = .{ .code = .refused, .status = 503, .message = "service" };
    second.value = .{ .ok = .{ .answers = &.{}, .latency_ms = 5 } };
    try std.testing.expect((try service.evaluate(service.context, std.testing.allocator, std.testing.io, request)) == .ok);
    try std.testing.expectEqual(@as(usize, 2), second.calls);
}
