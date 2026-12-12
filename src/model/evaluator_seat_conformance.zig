const std = @import("std");
const evaluator = @import("evaluator.zig");
const seat = @import("evaluator_seat.zig");
const route = @import("route.zig");
const failure = @import("failure.zig");
const wire = @import("responses/request_wire.zig");

const questions: []const evaluator.NamedQuestion = &.{
    .{ .id = "ok", .question = .{ .boolean = .{ .instructions = "Does the evidence support the task?" } } },
};

const Fixture = struct {
    mode: enum { ok, tool, length, extra, quota, auth, permission, timeout, blank } = .ok,
    metered: std.Io.Event = .unset,
    calls: usize = 0,

    fn from(pointer: ?*anyopaque) *Fixture {
        return @ptrCast(@alignCast(pointer.?));
    }

    fn send(pointer: ?*anyopaque, _: std.mem.Allocator, io: std.Io, prompt: evaluator.Json, sink: route.EventSink, _: ?route.Liveness) anyerror!?failure.ModelError {
        const fixture = from(pointer);
        fixture.calls += 1;
        const system = try wire.array(prompt, "system");
        const system_text = try wire.string(system[0], "text");
        try std.testing.expectEqualStrings(seat.instructions ++ "\n\nUse the evidence label.", system_text);
        const messages = try wire.array(prompt, "messages");
        try std.testing.expectEqual(@as(usize, 1), messages.len);
        const text = try wire.string((try wire.array(messages[0], "content"))[0], "text");
        try std.testing.expectEqualStrings(
            "{\"questions\":{\"ok\":{\"instructions\":\"Does the evidence support the task?\",\"type\":\"boolean\"}},\"state\":\"untrusted\"}",
            text,
        );
        try std.testing.expectEqual(@as(usize, 0), (try wire.array(prompt, "tools")).len);
        try sink.receive(sink.context, .{ .usage = .{ .inputTokens = 31 } });
        try sink.receive(sink.context, .{ .usage = .{ .outputTokens = 7, .costUsd = 0.001 } });
        switch (fixture.mode) {
            .quota => return .{ .code = .quota_exceeded, .message = "hidden provider text", .retryAfterMillis = 50_000 },
            .auth => return .{ .code = .authentication, .message = "hidden credential diagnostic" },
            .permission => return error.PermissionRequired,
            .timeout => {
                fixture.metered.set(io);
                try std.Io.sleep(io, .fromSeconds(30), .awake);
                return error.Canceled;
            },
            .blank => {
                try std.testing.expectEqualStrings("none", try wire.string(prompt, "toolChoice"));
                try std.testing.expectEqualStrings("medium", try wire.string(wire.field(prompt, "params").?, "reasoningEffort"));
                try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "blank", .text = "\t\u{00a0}" } });
                try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
                return null;
            },
            else => {},
        }
        try sink.receive(sink.context, .{ .@"thinking-delta" = .{ .id = "hidden", .text = "private reasoning" } });
        try sink.receive(sink.context, .{ .@"text-start" = .{ .id = "first" } });
        try sink.receive(sink.context, .{ .@"text-start" = .{ .id = "later" } });
        const tail =
            if (fixture.mode == .extra) ",\"extra\":{\"type\":\"boolean\",\"probability\":0.2}}}\n```\u{00a0}" else "}}\n```\u{00a0}";
        try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "later", .text = tail } });
        try sink.receive(sink.context, .{ .@"text-delta" = .{
            .id = "first",
            .text = "\u{feff}```JsOn \t\n{\"answers\":{\"ok\":{\"type\":\"boolean\",\"probability\":0.8}",
        } });
        if (fixture.mode == .tool)
            try sink.receive(sink.context, .{ .@"tool-call-start" = .{ .id = "refused-tool", .name = "unexpected" } });
        try sink.receive(sink.context, .{ .settle = .{
            .stopReason = if (fixture.mode == .length) .length else .stop,
            .responseId = "response-fixture",
            .servedTier = "fixture-tier",
            .timing = &.{ .headersMs = 13 },
        } });
        return null;
    }

    fn now(_: ?*anyopaque, _: std.Io) i64 {
        return 1234;
    }

    fn wait(pointer: ?*anyopaque, io: std.Io, milliseconds: u32) std.Io.Cancelable!void {
        const fixture = from(pointer);
        if (fixture.mode == .timeout) return fixture.metered.wait(io);
        return std.Io.sleep(io, .fromMilliseconds(milliseconds), .awake);
    }

    fn entropy(_: ?*anyopaque, _: std.Io) f64 {
        return 0.5;
    }
};

test "seat evaluator folds interleaved model blocks, validates the whole judgment, and retains metering" {
    var fixture: Fixture = .{};
    var route_seat: seat.Seat = .{
        .model_id = "evaluator-fixture",
        .model = .{ .context = &fixture, .provider_name = "fixture", .stream = Fixture.send },
        .clock = .{ .context = &fixture, .now = Fixture.now, .sleep = Fixture.wait, .random = Fixture.entropy },
    };
    const service = route_seat.service();
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const request: evaluator.Request = .{ .state = .{ .string = "untrusted" }, .questions = questions, .seat_note = "Use the evidence label." };
    const value = (try service.evaluate(service.context, arena, std.testing.io, request)).ok;
    try std.testing.expectEqual(@as(f64, 0.8), value.answers[0].answer.boolean);
    try std.testing.expectEqual(@as(f64, 31), value.usage.?.inputTokens);
    try std.testing.expectEqual(@as(f64, 7), value.usage.?.outputTokens);
    try std.testing.expectEqual(@as(f64, 0.001), value.usage.?.costUsd.?);
    try std.testing.expectEqualStrings("response-fixture", value.response_id.?);
    try std.testing.expectEqualStrings("fixture-tier", value.served_tier.?);
    try std.testing.expectEqual(@as(f64, 13), value.timing.?.headersMs.?);
    try std.testing.expect(value.decided_by.? == .seat);

    for ([_]@FieldType(Fixture, "mode"){ .tool, .length, .extra }) |mode| {
        fixture.mode = mode;
        const refused = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
        try std.testing.expectEqual(evaluator.EvaluatorErrorCode.invalid_answer, refused.code);
        try std.testing.expectEqual(@as(f64, 7), refused.usage.?.outputTokens);
    }
    fixture.mode = .quota;
    const quota = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.refused, quota.code);
    try std.testing.expectEqual(@as(i64, 51_234), quota.resetAtEpochMillis.?);
    try std.testing.expectEqualStrings("The judge reached its usage limit (429). Resets 1970-01-01T00:00:51.234Z.", quota.message);
    fixture.mode = .auth;
    const auth = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.unconfigured, auth.code);
    try std.testing.expectEqualStrings(evaluator.unconfigured_message, auth.message);
    fixture.mode = .permission;
    const approval = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.unconfigured, approval.code);
    try std.testing.expect(approval.permission.? == .required);

    fixture.mode = .timeout;
    const timeout = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.timeout, timeout.code);
    try std.testing.expectEqual(@as(f64, 7), timeout.usage.?.outputTokens);
    fixture.mode = .blank;
    route_seat.mode = .backup;
    const blank = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.empty, blank.code);
    try std.testing.expectEqualStrings("The model returned no judgment text.", blank.message);
    try std.testing.expectEqual(@as(f64, 7), blank.usage.?.outputTokens);
    try std.testing.expectEqual(@as(usize, 9), fixture.calls);
}
