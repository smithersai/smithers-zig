//! Bounded, position-aligned compaction readings over an injected evaluator.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const model = @import("../model.zig");
const classifier = model.classifier;
const evaluator = model.evaluator;
const wire = @import("../model/responses/request_wire.zig");
const marks = @import("compaction_marks.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Error = marks.Error;
pub const max_state_bytes = 122_880;

pub const Binding = struct {
    /// When more than one chunk is in flight, this allocator and evaluator
    /// must support concurrent calls. The result uses the operation's arena.
    allocator: Allocator,
    evaluator: evaluator.Evaluator,
    digest: crypto.Digest,
    clock: model.retry.Clock,
    state_bytes: usize = max_state_bytes,
    concurrency: usize = classifier.default_concurrency,

    pub fn service(binding: *Binding) marks.Judge {
        return .{ .context = binding, .read = read };
    }

    fn read(pointer: ?*anyopaque, output: Allocator, io: Io, reader: []const u8, input: marks.Context, items: []const marks.Item) Error!marks.ReadResult {
        const binding: *const Binding = @ptrCast(@alignCast(pointer.?));
        if (!std.mem.eql(u8, reader, marks.reader_id)) return error.InvalidContextContent;
        if (items.len == 0) return .{ .ok = .{ .answers = &.{}, .asked = &.{} } };

        var scratch: std.heap.ArenaAllocator = .init(binding.allocator);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        const captured = try contextJson(temporary, input);
        const values = try temporary.alloc(Json, items.len);
        for (items, values) |item, *value| value.* = try itemJson(temporary, item);
        const boundaries = try pack(output, temporary, captured, values, binding.state_bytes);
        const chunks = switch (boundaries) {
            .ok => |ranges| ranges,
            .unjudged => |issue| return .{ .unjudged = issue },
        };
        const catalog = try temporary.alloc(Chunk, chunks.len);
        for (chunks, catalog) |range, *chunk| {
            chunk.* = .{ .arena = .init(binding.allocator), .range = range };
        }
        defer for (catalog) |*chunk| chunk.arena.deinit();
        const answers = try output.alloc(marks.Answer, items.len);
        const asked = try output.alloc(Json, chunks.len);
        var billed: std.ArrayList(Json) = .empty;
        const width = @max(1, @min(binding.concurrency, chunks.len));
        if (width == 1) {
            for (catalog, 0..) |*chunk, index| {
                try io.checkCancel();
                const complete = ask(binding, chunk, io, captured, values, index);
                if (try install(output, answers, asked, chunks, &billed, complete)) |rejected|
                    return finishRejected(output, rejected, &billed);
            }
        } else {
            const slots = try temporary.alloc(Completion, width);
            var parallel = Io.Select(Completion).init(io, slots);
            defer parallel.cancelDiscard();
            for (catalog[0..width], 0..) |*chunk, index| {
                parallel.concurrent(.read, ask, .{ binding, chunk, io, captured, values, index }) catch {
                    while (parallel.cancel()) |pending| try metered(output, &billed, pending.read);
                    return finishFailure(output, outage(), billed.items);
                };
            }
            var next = width;
            for (chunks) |_| {
                const complete = (try parallel.await()).read;
                if (try install(output, answers, asked, chunks, &billed, complete)) |rejected| {
                    while (parallel.cancel()) |pending| try metered(output, &billed, pending.read);
                    return finishRejected(output, rejected, &billed);
                }
                if (next == chunks.len) continue;
                parallel.concurrent(.read, ask, .{ binding, &catalog[next], io, captured, values, next }) catch {
                    while (parallel.cancel()) |pending| try metered(output, &billed, pending.read);
                    return finishFailure(output, outage(), billed.items);
                };
                next += 1;
            }
        }
        return .{ .ok = .{ .answers = answers, .asked = asked } };
    }
};

const Range = struct { start: usize, end: usize };
const Chunk = struct { arena: std.heap.ArenaAllocator, range: Range };
const Evidence = struct { reading: Json, answers: []const marks.Answer, usage: ?evaluator.Usage };
const Rejected = struct { issue: marks.Unjudged, usage: ?evaluator.Usage = null };
const ReadChunk = union(enum) { good: Evidence, bad: Rejected };
const Work = struct { index: usize, outcome: Error!ReadChunk };
const Completion = union(enum) { read: Work };
const Packed = union(enum) { ok: []const Range, unjudged: marks.Unjudged };

fn pack(output: Allocator, arena: Allocator, context: Json, items: []const Json, limit: usize) Error!Packed {
    const base = try countBytes(arena, try stateJson(arena, context, &.{}));
    var ranges: std.ArrayList(Range) = .empty;
    var start: usize = 0;
    var used = base;
    for (items, 0..) |item, index| {
        const width = try countBytes(arena, item);
        const alone = @as(u128, base) + width;
        if (alone > limit) return .{ .unjudged = .{
            .reason = "invalid_question",
            .detail = try std.fmt.allocPrint(output, "Item {d} alone makes a {d}-byte state; one reading sends at most {d} bytes.", .{ index, alone, limit }),
        } };
        if (index != start and @as(u128, used) + 1 + width > limit) {
            try ranges.append(arena, .{ .start = start, .end = index });
            start = index;
            used = base;
        }
        used += width + @intFromBool(index != start);
    }
    try ranges.append(arena, .{ .start = start, .end = items.len });
    return .{ .ok = ranges.items };
}

fn countBytes(arena: Allocator, value: Json) Error!u64 {
    var buffer: [256]u8 = undefined;
    var count = std.Io.Writer.Discarding.init(&buffer);
    try canonical.writeWith(arena, &count.writer, value, .{ .lone_surrogates = .escape, .object_order = .javascript });
    return count.fullCount();
}

fn ask(binding: *const Binding, chunk: *Chunk, io: Io, context: Json, items: []const Json, index: usize) Work {
    return .{ .index = index, .outcome = askChunk(binding, chunk, io, context, items[chunk.range.start..chunk.range.end]) };
}

fn askChunk(binding: *const Binding, chunk: *Chunk, io: Io, context: Json, items: []const Json) Error!ReadChunk {
    const arena = chunk.arena.allocator();
    const questions = try arena.alloc(evaluator.NamedQuestion, items.len * 2);
    for (0..items.len) |index| {
        questions[2 * index] = .{
            .id = try std.fmt.allocPrint(arena, "remove_{d}", .{index}),
            .question = .{ .boolean = .{
                .instructions = try std.fmt.allocPrint(
                    arena,
                    "Is items[{d}], an old frame of this run, no longer needed at all now that the context must shrink? The task, the person's messages and the latest frames stay regardless.",
                    .{index},
                ),
                .criteria = .{
                    .true = "it contributed nothing still needed: a superseded read, a repeated command, a dead end later frames abandoned",
                    .false = "something it established may still matter",
                },
            } },
        };
        questions[2 * index + 1] = .{
            .id = try std.fmt.allocPrint(arena, "keep_{d}", .{index}),
            .question = .{ .boolean = .{
                .instructions = try std.fmt.allocPrint(arena, "Will the exact text of items[{d}] be needed again?", .{index}),
                .criteria = .{
                    .true = "a file's current content, an exact error still unresolved, a decision or constraint the run still acts on",
                    .false = "a summary sentence is enough",
                },
            } },
        };
    }
    var classifier_value = classifier.Classifier.make(arena, binding.digest, marks.reader_id, .{
        .description = "Decide which old frames of an agent run to keep, squash into a summary, or remove",
        .questions = questions,
    }) catch |err| return translated(err);
    defer classifier_value.deinit();
    const state = try stateJson(arena, context, items);
    const started = binding.clock.now(binding.clock.context, io);
    const result = classifier_value.read(arena, io, binding.evaluator, state) catch |err| return translated(err);
    const reading = switch (result) {
        .ok => |value| value,
        .failure => |failure| {
            const public: evaluator.EvaluatorError = .{
                .code = failure.code,
                .message = failure.message,
                .status = failure.status,
                .resetAtEpochMillis = failure.resetAtEpochMillis,
            };
            return .{ .bad = .{
                .issue = .{ .reason = @tagName(failure.code), .detail = try public.publicMessage(arena) },
                .usage = failure.usage,
            } };
        },
    };
    var decision: std.json.ObjectMap = .empty;
    const extracted = try arena.alloc(marks.Answer, items.len);
    for (extracted, 0..) |*answer, index| {
        const remove = reading.answers[index * 2].answer.boolean;
        const keep = reading.answers[index * 2 + 1].answer.boolean;
        answer.* = .{ .remove = remove.probability, .keep = keep.probability };
        try decision.put(arena, questions[index * 2].id, try booleanDecision(arena, remove.probability));
        try decision.put(arena, questions[index * 2 + 1].id, try booleanDecision(arena, keep.probability));
    }
    const ended = binding.clock.now(binding.clock.context, io);
    var evidence = try wire.object(arena, .{
        .classifier = marks.reader_id,
        .digest = try arena.dupe(u8, &classifier_value.digest),
        .state = state,
        .questions = evaluator.encodeQuestions(arena, questions) catch |err| return translated(err),
        .answers = Json{ .object = decision },
        .latencyMs = Json{ .integer = @max(0, ended -| started) },
        .decidedBy = if (reading.transport.decided_by != null) "seat" else "jev",
    });
    if (reading.transport.usage) |usage| try evidence.object.put(arena, "usage", try encodeUsage(arena, usage));
    if (reading.transport.timing) |timing| {
        const encoded = try std.json.Stringify.valueAlloc(arena, timing, .{});
        defer arena.free(encoded);
        const detached = try canonical.parseDocumentWith(arena, encoded, .{ .lone_surrogates = .escape });
        try evidence.object.put(arena, "timing", detached.value);
    }
    return .{ .good = .{ .reading = evidence, .answers = extracted, .usage = reading.transport.usage } };
}

fn booleanDecision(arena: Allocator, probability: f64) Error!Json {
    return wire.object(arena, .{ .kind = "boolean", .p = Json{ .float = probability } });
}

fn translated(err: classifier.Error) Error!ReadChunk {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.DigestFailed => |failure| failure,
        error.InvalidQuestion => .{ .bad = .{ .issue = .{ .reason = "invalid_question", .detail = "The compaction reading could not encode its state." } } },
    };
}

fn install(output: Allocator, answers: []marks.Answer, asked: []Json, chunks: []const Range, billed: *std.ArrayList(Json), work: Work) Error!?Rejected {
    const completed = try work.outcome;
    switch (completed) {
        .bad => |rejected| return rejected,
        .good => |evidence| {
            if (evidence.usage) |usage| try billed.append(output, try encodeUsage(output, usage));
            const range = chunks[work.index];
            @memcpy(answers[range.start..range.end], evidence.answers);
            const document = try evaluator.canonicalJson(output, evidence.reading);
            defer output.free(document);
            asked[work.index] = (try canonical.parseDocumentWith(output, document, .{ .lone_surrogates = .escape })).value;
            return null;
        },
    }
}

fn finishRejected(output: Allocator, rejected: Rejected, billed: *std.ArrayList(Json)) Error!marks.ReadResult {
    if (rejected.usage) |usage| try billed.append(output, try encodeUsage(output, usage));
    return finishFailure(output, rejected.issue, billed.items);
}

fn metered(output: Allocator, billed: *std.ArrayList(Json), work: Work) Error!void {
    const completed = work.outcome catch |err| switch (err) {
        error.Canceled => return,
        else => return err,
    };
    const usage = switch (completed) {
        .bad => |rejected| rejected.usage,
        .good => |evidence| evidence.usage,
    };
    if (usage) |paid| try billed.append(output, try encodeUsage(output, paid));
}

fn finishFailure(output: Allocator, issue: marks.Unjudged, billed: []const Json) Error!marks.ReadResult {
    return .{ .unjudged = .{
        .reason = try output.dupe(u8, issue.reason),
        .detail = try output.dupe(u8, issue.detail),
        .usage = billed,
    } };
}

fn outage() marks.Unjudged {
    return .{ .reason = "unreachable", .detail = evaluator.unreachable_message };
}

fn encodeUsage(arena: Allocator, usage: evaluator.Usage) Error!Json {
    var result = try wire.object(arena, .{
        .inputTokens = Json{ .float = usage.inputTokens },
        .outputTokens = Json{ .float = usage.outputTokens },
    });
    if (usage.modelId) |model_id| try result.object.put(arena, "modelId", .{ .string = try arena.dupe(u8, model_id) });
    if (usage.costUsd) |cost| try result.object.put(arena, "costUsd", .{ .float = cost });
    return result;
}

fn contextJson(arena: Allocator, context: marks.Context) Error!Json {
    var failing = try std.json.Array.initCapacity(arena, context.failing.len);
    for (context.failing) |label| failing.appendAssumeCapacity(.{ .string = label });
    return wire.object(arena, .{ .task = context.task, .failing = Json{ .array = failing } });
}

fn itemJson(arena: Allocator, item: marks.Item) Error!Json {
    return wire.object(arena, .{
        .tokens = Json{ .integer = item.tokens },
        .cell = item.cell,
        .prose = item.prose,
        .observed = item.observed,
    });
}

fn stateJson(arena: Allocator, context: Json, items: []const Json) Error!Json {
    var values = try std.json.Array.initCapacity(arena, items.len);
    values.appendSliceAssumeCapacity(items);
    return wire.object(arena, .{ .context = context, .items = Json{ .array = values } });
}

test {
    _ = @import("compaction_judge_conformance.zig");
}
