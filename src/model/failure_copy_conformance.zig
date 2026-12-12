const std = @import("std");
const copy = @import("failure_copy.zig");
const registry = @import("../flow_fault.zig");
const model = @import("failure.zig");
const evaluator = @import("evaluator.zig");
const classifier = @import("classifier.zig");
const agent = @import("../agent/faults.zig");
const harness = @import("../harness/faults.zig");

test "failure copy has pinned precedence, wording and recoveries through owned failure rows" {
    var faults = try registry.Registry.initFlow(std.testing.allocator, std.testing.io);
    defer faults.deinit();
    try model.registerFaults(&faults);
    try evaluator.registerFaults(&faults);
    try classifier.registerFaults(&faults);
    try agent.register(&faults);
    try harness.register(&faults);
    try agent.register(&faults);
    const context: copy.Context = .{ .registry = &faults, .io = std.testing.io, .clock = .realtime, .zone = .utc };
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const cases = [_]struct {
        input: []const u8,
        class: registry.Class,
        headline: []const u8,
        line: []const u8,
        actions: []const copy.Action = &.{ .@"resume", .@"switch-model", .details },
    }{
        .{
            .input = "{\"_tag\":\"/harness/HarnessError\",\"code\":\"engine_failed\",\"message\":\"private\"}",
            .class = .infra,
            .headline = "Worker engine stopped",
            .line = "The worker engine failed.",
        },
        .{
            .input = "{\"_tag\":\"/harness/HarnessError\",\"code\":\"model_failed\",\"cause\":{\"_tag\":\"FramesExhausted\"}}",
            .class = .factory,
            .headline = "Worker ran out of frames",
            .line = "It stopped without an answer.",
        },
        .{
            .input = "{\"_tag\":\"@smthrs/agent/Seat/SeatUnresolved\",\"message\":\"private discarded\",\"cause\":{\"_tag\":\"@smthrs/flow/HumanTaskFailed\",\"code\":\"rejected\"}}",
            .class = .user,
            .headline = "Answer rejected",
            .line = "The person did not accept the answer.",
            .actions = &.{ .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"@smthrs/agent/Seat/SeatUnresolved\",\"message\":\"Run `claude auth login`.\",\"cause\":{\"_tag\":\"@smthrs/agent/Seat/SeatUnrouted\",\"reason\":\"unconfigured\"}}",
            .class = .policy,
            .headline = "Model sign-in required",
            .line = "Run `claude auth login`.",
        },
        .{
            .input = "{\"_tag\":\"@smthrs/agent/Seat/SeatUnrouted\",\"reason\":\"unreachable\",\"message\":\"private router host\"}",
            .class = .dependency,
            .headline = "Model could not be chosen",
            .line = evaluator.unreachable_message,
            .actions = &.{ .@"switch-model", .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"@smthrs/agent/Seat/SeatUnrouted\",\"reason\":\"no_candidates\"}",
            .class = .factory,
            .headline = "Model could not be chosen",
            .line = "No model is set up to route to.",
            .actions = &.{ .@"switch-model", .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"@smthrs/agent/Seat/SeatUnrouted\",\"reason\":\"timeout\"}",
            .class = .dependency,
            .headline = "Model could not be chosen",
            .line = "The model router could not pick a model.",
            .actions = &.{ .@"switch-model", .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"flows/agent/Skipped\",\"budget\":{\"scope\":\"usd\",\"used\":1.005,\"max\":1.125},\"cause\":{\"_tag\":\"flows/agent/Skipped\",\"budget\":null}}",
            .class = .policy,
            .headline = "Spend budget reached",
            .line = "$1.00 of $1.13 used.",
            .actions = &.{ .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"flows/agent/BudgetExceeded\",\"scope\":\"daily\",\"used\":2100.5,\"max\":2000}",
            .class = .policy,
            .headline = "Daily token cap reached",
            .line = "2101 of 2000 tokens used today.",
            .actions = &.{ .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"flows/agent/BudgetExceeded\",\"scope\":\"latency\",\"used\":-1.5,\"max\":1e21}",
            .class = .policy,
            .headline = "Time budget reached",
            .line = "-1 of 1e+21 ms used.",
            .actions = &.{ .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"/harness/HarnessError\",\"code\":\"completion_unjudged\",\"cause\":{\"_tag\":\"flows/model/ClassifierError\",\"code\":\"refused\",\"status\":429,\"message\":\"private account diagnostic\",\"resetAtEpochMillis\":1790802000000}}",
            .class = .dependency,
            .headline = "Worker result could not be checked",
            .line = "The judge reached its usage limit (429). Resets 2026-09-30T21:00:00.000Z.",
            .actions = &.{ .@"resume", .details },
        },
        .{
            .input = "{\"_tag\":\"/harness/HarnessError\",\"code\":\"toString\",\"message\":\"private failure\"}",
            .class = .bug,
            .headline = "Worker stopped unexpectedly",
            .line = "The worker stopped before finishing.",
        },
        .{
            .input = "\"The usage limit has been reached\"",
            .class = .bug,
            .headline = "Worker stopped unexpectedly",
            .line = "The worker stopped before finishing.",
        },
    };
    for (cases) |fixture| {
        const input = try std.json.parseFromSliceLeaky(std.json.Value, allocator, fixture.input, .{});
        const actual = try context.describe(allocator, .{ .json = input }, "openai:gpt-6-sol");
        try std.testing.expectEqual(fixture.class, actual.fault);
        try std.testing.expectEqualStrings(fixture.headline, actual.headline);
        try std.testing.expectEqualStrings(fixture.line, actual.line);
        try std.testing.expectEqualSlices(copy.Action, fixture.actions, actual.actions);
    }
}

test "model limit copy uses the caller clock and timezone, HTTP terminal priority and the error seat" {
    const Clock = struct {
        fn now(pointer: ?*anyopaque, _: std.Io) i64 {
            const value: *const i64 = @ptrCast(@alignCast(pointer.?));
            return value.*;
        }
    };
    var faults = registry.Registry.init(std.testing.allocator, std.testing.io);
    defer faults.deinit();
    try model.registerFaults(&faults);
    var now: i64 = 1790802000000;
    var context: copy.Context = .{ .registry = &faults, .io = std.testing.io, .clock = .{ .context = &now, .now = Clock.now }, .zone = .{ .fixed = -7 * 3600 } };
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const json = try std.json.parseFromSliceLeaky(std.json.Value, allocator,
        \\{"cause":{"_tag":"flows/model/ModelError","code":"quota_exceeded","message":"provider secret","retryAfterMillis":60000,"seat":"gemini:pro","route":"anthropic:claude"}}
    , .{});
    const source: registry.Source = .{ .json = json };
    const quota = try context.describe(allocator, source, "openai:gpt-6-sol");
    try std.testing.expectEqualStrings("Gemini quota exhausted", quota.headline);
    try std.testing.expectEqual(.wait, quota.fault);
    try std.testing.expectEqualStrings("Resets Sep 30 at 14:01.", quota.line);
    try std.testing.expectEqualSlices(copy.Action, &.{ .@"switch-model", .@"resume", .wait, .details }, quota.actions);

    const terminal = json.object.getPtr("cause").?;
    try terminal.object.put(allocator, "httpStatus", .{ .integer = 402 });
    try terminal.object.put(allocator, "resetAtEpochMillis", .{ .integer = 0 });
    context.zone = .utc;
    context.date_layout = .space;
    const exhausted = try context.describe(allocator, source, null);
    try std.testing.expectEqualStrings("Resets Jan 1 00:00.", exhausted.line);
    try std.testing.expectEqualSlices(copy.Action, &.{ .@"switch-model", .@"resume", .details }, exhausted.actions);
    try std.testing.expectEqualStrings("OpenAI", copy.provider("openai"));
    try std.testing.expectEqualStrings("Cerebras", copy.provider("cerebras:fixture"));
    try std.testing.expectEqualStrings("Claude Code", copy.provider("claude-code:fixture"));
    try std.testing.expectEqualStrings("Kimi", copy.provider("moonshot:fixture"));
    try std.testing.expectEqualStrings("OpenRouter", copy.provider("openrouter:fixture"));
    try std.testing.expectEqualStrings("Model", copy.provider("constructor:fixture"));
}

test "public host copy uses the first 240 UTF-16 units and owns its excerpt" {
    var faults = registry.Registry.init(std.testing.allocator, std.testing.io);
    defer faults.deinit();
    try agent.register(&faults);
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var fields: std.json.ObjectMap = .empty;
    const prefix: [239]u8 = @splat('x');
    var text = prefix ++ "😀 remainder".*;
    try fields.put(allocator, "_tag", .{ .string = "@smthrs/agent/Seat/SeatUnresolved" });
    try fields.put(allocator, "message", .{ .string = &text });
    const context: copy.Context = .{ .registry = &faults, .io = std.testing.io, .clock = .realtime, .zone = .utc };
    const actual = try context.describe(allocator, .{ .json = .{ .object = fields } }, null);
    @memset(&text, 'z');
    try std.testing.expectEqual(.user, actual.fault);
    try std.testing.expectEqualStrings(&(prefix ++ "\xed\xa0\xbd".*), actual.line);
}
