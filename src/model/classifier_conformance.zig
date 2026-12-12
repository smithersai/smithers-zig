const std = @import("std");
const canonical = @import("../canonical.zig");
const evaluator = @import("evaluator.zig");
const classifier = @import("classifier.zig");
const wire = @import("responses/request_wire.zig");

const questions: []const evaluator.NamedQuestion = &.{
    .{ .id = "relevant", .question = .{ .boolean = .{
        .instructions = "Does this file need to change for the task?",
        .criteria = .{ .true = "the fix or its test lives here", .false = "unrelated or only imported" },
    } } },
    .{ .id = "role", .question = .{ .choice = .{
        .instructions = "What is this file's role?",
        .criteria = &.{
            .{ .key = "implementation", .description = "code under test" },
            .{ .key = "fixture", .description = "test data or setup" },
            .{ .key = "unrelated", .description = "nothing to do with the task" },
        },
    } } },
    .{ .id = "risk", .question = .{ .score = .{
        .instructions = "How risky is editing this file?",
        .criteria = &.{ "none", "low", "medium", "high" },
    } } },
};

test "native declarations retain pinned classifier SHA-256 across question order and owned input" {
    const allocator = std.testing.allocator;
    var declared = try classifier.Classifier.make(allocator, .standard, "triage/relevance", .{
        .description = "Whether a file must change for the task, and its role.",
        .questions = questions,
    });
    defer declared.deinit();
    try std.testing.expectEqualStrings("c4e6361b9c49993f905ccb5dc1131683eab50c1c8dc88d567e728b40b9bb3c71", &declared.digest);
    var reordered = try classifier.Classifier.make(allocator, .standard, "triage/relevance", .{
        .description = "Description outside the digest",
        .questions = &.{ questions[2], questions[1], questions[0] },
        .seat_note = "Judge this fixture independently",
    });
    defer reordered.deinit();
    try std.testing.expectEqual(declared.digest, reordered.digest);
    var name = [_]u8{ 'I', 's', ' ', 'i', 't', '?' };
    var minimal = try classifier.Classifier.make(allocator, .standard, "minimal", .{
        .description = "d",
        .questions = &.{.{ .id = "ok", .question = .{ .boolean = .{ .instructions = &name } } }},
    });
    defer minimal.deinit();
    @memcpy(&name, "Edited");
    try std.testing.expectEqualStrings("Is it?", minimal.questions[0].question.boolean.instructions);
    try std.testing.expectEqualStrings("f05c15d970fb96731ff7261652c597ea0784b39a30638d0f0fe7417177ca9615", &minimal.digest);
}

test "scripted native evaluator keeps declared field shapes and score aliases use one dictionary" {
    const Fixture = struct {
        fn ask(_: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, request: evaluator.Request) evaluator.Error!evaluator.ScriptResult {
            if (request.state != .string or !std.mem.eql(u8, request.state.string, "admitted")) return error.InvalidQuestion;
            if (request.seat_note == null or !std.mem.eql(u8, request.seat_note.?, "fixture")) return error.InvalidQuestion;
            var raw = try wire.object(arena, .{
                .relevant = try wire.object(arena, .{ .probability = evaluator.Json{ .float = 0.91 } }),
                .role = try wire.object(arena, .{ .choice = "fixture" }),
                .risk = try wire.object(arena, .{ .score = evaluator.Json{ .float = 1.5 } }),
            });
            const score = raw.object.getPtr("risk").?;
            var distribution: std.json.ObjectMap = .empty;
            try distribution.put(arena, "low", .{ .float = 0.4 });
            try distribution.put(arena, "medium", .{ .float = 0.6 });
            try score.object.put(arena, "probabilities", .{ .object = distribution });
            return .{ .answers = raw };
        }

        fn encode(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, input: evaluator.Json) classifier.Error!classifier.StateEncoding {
            return if (input == .integer) .{ .ok = .{ .string = "admitted" } } else .{ .invalid = "Expected fixture integer" };
        }
    };
    const allocator = std.testing.allocator;
    var declaration = try classifier.Classifier.make(allocator, .standard, "triage/relevance", .{
        .description = "fixture",
        .questions = questions,
        .seat_note = "fixture",
        .state_codec = .{ .context = null, .encode = Fixture.encode },
    });
    defer declaration.deinit();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var evaluator_fixture: evaluator.Scripted = .{ .context = null, .run = Fixture.ask };
    const service = evaluator_fixture.service();
    const read = try declaration.read(arena, std.testing.io, service, .{ .integer = 1 });
    const answers = read.ok.answers;
    try std.testing.expectEqual(@as(usize, 3), answers.len);
    try std.testing.expect(answers[0].answer.boolean.value);
    try std.testing.expectApproxEqAbs(@as(f64, 0.82), answers[0].answer.confidence(), 1e-10);
    try std.testing.expectEqualStrings("fixture", answers[1].answer.confident(1).?.choice);
    try std.testing.expectEqual(@as(f64, 0), answers[1].answer.choice.probabilities[0].value);
    try std.testing.expectEqualStrings("medium", answers[2].answer.score.label);
    try std.testing.expectEqual(@as(f64, 0.6), answers[2].answer.score.confidence);
    try std.testing.expectEqual(@as(f64, 0), answers[2].answer.score.probabilities[3].value);
    try std.testing.expect(answers[2].answer.confident(0.61) == null);
    try std.testing.expectEqual(@as(i64, 0), read.ok.transport.latency_ms);
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.invalid_question, (try declaration.read(arena, std.testing.io, service, .null)).failure.code);

    const score: evaluator.NamedQuestion = .{ .id = "score", .question = .{ .score = .{
        .instructions = "fixture",
        .criteria = &.{ "1", "0", "third" },
    } } };
    const indexed: []const evaluator.Probability = &.{ .{ .key = "0", .value = 0.8 }, .{ .key = "1", .value = 0.1 } };
    const decoded = try classifier.decodeAnswers(arena, &.{score}, &.{.{
        .id = "score",
        .answer = .{ .score = .{ .value = 1, .probabilities = indexed } },
    }});
    try std.testing.expectEqualStrings("1", decoded.ok[0].answer.score.probabilities[0].key);
    try std.testing.expectEqual(@as(f64, 0.8), decoded.ok[0].answer.score.probabilities[0].value);
    const mixed: []const evaluator.Probability = &.{ .{ .key = "2", .value = 0.8 }, .{ .key = "third", .value = 0.1 } };
    const refused = try classifier.decodeAnswers(arena, &.{score}, &.{.{
        .id = "score",
        .answer = .{ .score = .{ .value = 1, .probabilities = mixed } },
    }});
    try std.testing.expectEqualStrings("Answer to \"score\": score probabilities must use either rung indexes or rung labels", refused.failure.message);
}

test "typed evaluator failures retain paid usage while public quota and outage messages are fixed" {
    const Fixture = struct {
        fn pay(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: evaluator.Request) evaluator.Error!evaluator.Result {
            return .{ .ok = .{
                .answers = &.{.{ .id = "relevant", .answer = .{ .boolean = 1.1 } }},
                .usage = .{ .inputTokens = 100, .outputTokens = 21, .modelId = "fixture" },
                .latency_ms = 9,
            } };
        }
    };
    const allocator = std.testing.allocator;
    var declaration = try classifier.Classifier.make(allocator, .standard, "fixture", .{
        .description = "fixture",
        .questions = questions[0..1],
    });
    defer declaration.deinit();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const read = try declaration.read(arena, std.testing.io, .{ .context = null, .evaluate = Fixture.pay }, .null);
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.invalid_answer, read.failure.code);
    try std.testing.expectEqual(@as(f64, 100), read.failure.usage.?.inputTokens);
    const quota: evaluator.EvaluatorError = .{ .code = .refused, .status = 429, .resetAtEpochMillis = -1, .message = "private transport diagnostic" };
    try std.testing.expectEqualStrings("The judge reached its usage limit (429). Resets 1969-12-31T23:59:59.999Z.", try quota.publicMessage(arena));
    const outage: evaluator.EvaluatorError = .{ .code = .@"unreachable", .message = "private transport diagnostic" };
    try std.testing.expectEqualStrings(evaluator.unreachable_message, try outage.publicMessage(arena));

    const choice: evaluator.NamedQuestion = .{ .id = "choice", .question = .{ .choice = .{
        .instructions = "fixture",
        .criteria = &.{.{ .key = "one", .description = "one" }},
    } } };
    try std.testing.expectError(error.InvalidQuestion, evaluator.encodeQuestions(arena, &.{choice}));
    try std.testing.expectError(error.InvalidQuestion, evaluator.encodeQuestions(arena, &.{ questions[0], questions[0] }));
    var parsed = try canonical.parseDocument(arena, "{\"relevant\":{\"type\":\"boolean\",\"probability\":\"0.8\"}}");
    defer parsed.deinit();
    try std.testing.expectError(error.InvalidAnswer, evaluator.decodeRawAnswers(arena, parsed.value));
}

test "classifier reads are bounded concurrently and return each state's own ordered result" {
    const Fixture = struct {
        active: std.atomic.Value(usize) = .init(0),
        maximum: std.atomic.Value(usize) = .init(0),
        first_entered: std.Io.Event = .unset,
        second_entered: std.Io.Event = .unset,

        fn read(pointer: ?*anyopaque, arena: std.mem.Allocator, io: std.Io, request: evaluator.Request) evaluator.Error!evaluator.Result {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            if (request.state != .integer) return error.InvalidQuestion;
            const active = fixture.active.fetchAdd(1, .acq_rel) + 1;
            defer _ = fixture.active.fetchSub(1, .acq_rel);
            _ = fixture.maximum.fetchMax(active, .acq_rel);
            switch (request.state.integer) {
                0 => {
                    fixture.first_entered.set(io);
                    try fixture.second_entered.wait(io);
                },
                1 => {
                    try fixture.first_entered.wait(io);
                    fixture.second_entered.set(io);
                },
                2 => return .{ .failure = .{ .code = .invalid_answer, .message = "fixture refused" } },
                else => {},
            }
            const result = try arena.alloc(evaluator.NamedAnswer, 1);
            result[0] = .{ .id = "relevant", .answer = .{ .boolean = @as(f64, @floatFromInt(request.state.integer)) / 10 } };
            return .{ .ok = .{ .answers = result, .latency_ms = 0 } };
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    var declaration = try classifier.Classifier.make(allocator, .standard, "fixture", .{
        .description = "fixture",
        .questions = questions[0..1],
    });
    defer declaration.deinit();
    const service: evaluator.Evaluator = .{ .context = &fixture, .evaluate = Fixture.read };
    var batch = try declaration.evaluateAll(allocator, std.testing.io, service, &.{
        .{ .integer = 0 }, .{ .integer = 1 }, .{ .integer = 2 }, .{ .integer = 3 },
    }, .{ .concurrency = 2 });
    defer batch.deinit();
    try std.testing.expectEqual(@as(usize, 2), fixture.maximum.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), fixture.active.load(.acquire));
    try std.testing.expectEqual(@as(f64, 0), batch.results[0].ok.answers[0].answer.boolean.probability);
    try std.testing.expectEqual(@as(f64, 0.1), batch.results[1].ok.answers[0].answer.boolean.probability);
    try std.testing.expectEqualStrings("fixture refused", batch.results[2].failure.message);
    try std.testing.expectEqual(@as(f64, 0.3), batch.results[3].ok.answers[0].answer.boolean.probability);
    var empty = try declaration.evaluateAll(allocator, std.testing.io, service, &.{}, .{});
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.results.len);
}
