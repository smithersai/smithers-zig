const std = @import("std");
const model = @import("../model.zig");
const evaluator = model.evaluator;
const wire = @import("../model/responses/request_wire.zig");
const marks = @import("compaction_marks.zig");
const judge = @import("compaction_judge.zig");

const Fixture = struct {
    calls: std.atomic.Value(usize) = .init(0),
    refusal: ?i64 = null,

    fn read(pointer: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, input: evaluator.Request) evaluator.Error!evaluator.Result {
        const source: *Fixture = @ptrCast(@alignCast(pointer.?));
        _ = source.calls.fetchAdd(1, .acq_rel);
        const items = wire.array(input.state, "items") catch return error.InvalidQuestion;
        if (items.len != 1 or input.questions.len != 2 or !std.mem.eql(u8, input.questions[0].id, "remove_0") or
            !std.mem.eql(u8, input.questions[1].id, "keep_0"))
            return error.InvalidQuestion;
        const tokens = wire.field(items[0], "tokens") orelse return error.InvalidQuestion;
        if (tokens != .integer) return error.InvalidQuestion;
        const usage: evaluator.Usage = .{ .inputTokens = @floatFromInt(tokens.integer), .outputTokens = 2, .modelId = "fixture" };
        if (source.refusal == tokens.integer) return .{ .failure = .{
            .code = .@"unreachable",
            .message = "this diagnostic must not reach the reader",
            .usage = usage,
        } };
        const answers = try arena.alloc(evaluator.NamedAnswer, 2);
        // Return them in the opposite order to the declared questions.
        answers[0] = .{ .id = "keep_0", .answer = .{ .boolean = @as(f64, @floatFromInt(tokens.integer)) / 10 } };
        answers[1] = .{ .id = "remove_0", .answer = .{ .boolean = 0.91 } };
        return .{ .ok = .{ .answers = answers, .usage = usage, .latency_ms = 1, .decided_by = .seat } };
    }
};

const reading_context: marks.Context = .{ .task = "fixture", .failing = &.{"check"} };
const evidence = "This fixture evidence takes enough space that two items cannot share the small reading budget. The frame was retained in the run record.";

test "compaction questions reset per packed chunk and keep answers and provenance in item order" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var fixture: Fixture = .{};
    var binding: judge.Binding = .{
        .allocator = allocator,
        .evaluator = .{ .context = &fixture, .evaluate = Fixture.read },
        .digest = .standard,
        .clock = .standard,
        .state_bytes = 275,
        .concurrency = 2,
    };
    const result = try marks.read(arena, std.testing.io, binding.service(), reading_context, &.{
        .{ .tokens = 1, .cell = "", .prose = evidence, .observed = "" },
        .{ .tokens = 9, .cell = "", .prose = evidence, .observed = "" },
        .{ .tokens = 7, .cell = "", .prose = evidence, .observed = "" },
    });
    try std.testing.expect(result == .ok);
    try std.testing.expectEqual(@as(usize, 3), result.ok.asked.len);
    try std.testing.expectEqual(@as(f64, 0.1), result.ok.answers[0].keep);
    try std.testing.expectEqual(@as(f64, 0.9), result.ok.answers[1].keep);
    try std.testing.expectEqual(@as(f64, 0.7), result.ok.answers[2].keep);
    for (result.ok.asked) |asked| {
        try std.testing.expectEqualStrings("compaction/marks", try wire.string(asked, "classifier"));
        try std.testing.expectEqualStrings("seat", try wire.string(asked, "decidedBy"));
        try std.testing.expectEqualStrings("5ab13766c843bea5e7688ed631858efb8f5f976c2c1c710a40d70f3919f9d85d", try wire.string(asked, "digest"));
        const decisions = wire.field(asked, "answers").?;
        try std.testing.expectEqualStrings("boolean", try wire.string(wire.field(decisions, "keep_0").?, "kind"));
    }
    try std.testing.expectEqual(@as(usize, 3), fixture.calls.load(.acquire));
}

test "failed compaction batches return only paid use and safe failure, with no partial marks" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var fixture: Fixture = .{ .refusal = 9 };
    var binding: judge.Binding = .{
        .allocator = allocator,
        .evaluator = .{ .context = &fixture, .evaluate = Fixture.read },
        .digest = .standard,
        .clock = .standard,
        .state_bytes = 275,
        .concurrency = 1,
    };
    const input: []const marks.Item = &.{
        .{ .tokens = 1, .cell = "", .prose = evidence, .observed = "" },
        .{ .tokens = 9, .cell = "", .prose = evidence, .observed = "" },
        .{ .tokens = 7, .cell = "", .prose = evidence, .observed = "" },
    };
    const result = (try marks.read(arena, std.testing.io, binding.service(), reading_context, input)).unjudged;
    try std.testing.expectEqualStrings("unreachable", result.reason);
    try std.testing.expectEqualStrings(evaluator.unreachable_message, result.detail);
    try std.testing.expectEqual(@as(usize, 2), result.usage.len);
    try std.testing.expectEqual(@as(f64, 1), result.usage[0].object.get("inputTokens").?.float);
    try std.testing.expectEqual(@as(f64, 9), result.usage[1].object.get("inputTokens").?.float);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls.load(.acquire));
    binding.state_bytes = 32;
    const rejected = (try marks.read(arena, std.testing.io, binding.service(), reading_context, input)).unjudged;
    try std.testing.expectEqualStrings("invalid_question", rejected.reason);
    try std.testing.expect(std.mem.startsWith(u8, rejected.detail, "Item 0 alone makes a "));
    const empty = (try marks.read(arena, std.testing.io, null, reading_context, &.{})).ok;
    try std.testing.expectEqual(@as(usize, 0), empty.asked.len);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls.load(.acquire));
}
