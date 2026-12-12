//! Immutable classifier declarations and question-specific judgment decoding.
const std = @import("std");
const faults = @import("../flow_fault.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const order = @import("../bounded_json/object_order.zig");
const evaluator = @import("evaluator.zig");
const wire = @import("responses/request_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Error = evaluator.Error || crypto.DigestError;
pub const BatchError = Error || error{ConcurrencyUnavailable};
pub const default_concurrency = 8;
pub const Tag = std.meta.Tag(evaluator.Question);
pub const BooleanAnswer = struct { value: bool, probability: f64 };
pub const ChoiceAnswer = struct { value: []const u8, probabilities: []const evaluator.Probability, confidence: f64 };
pub const ScoreAnswer = struct { value: f64, label: []const u8, probabilities: []const evaluator.Probability, confidence: f64 };
pub const Value = union(enum) { boolean: bool, choice: []const u8, score: f64 };

pub const Answer = union(enum) {
    boolean: BooleanAnswer,
    choice: ChoiceAnswer,
    score: ScoreAnswer,

    pub fn confidence(answer: Answer) f64 {
        return switch (answer) {
            .boolean => |value| @abs(value.probability - 0.5) * 2,
            .choice => |value| value.confidence,
            .score => |value| value.confidence,
        };
    }

    pub fn confident(answer: Answer, floor: f64) ?Value {
        if (!(answer.confidence() >= floor)) return null;
        return switch (answer) {
            inline else => |payload, tag| @unionInit(Value, @tagName(tag), payload.value),
        };
    }
};

pub const NamedAnswer = struct { id: []const u8, answer: Answer };
pub const ClassifierError = struct {
    code: evaluator.EvaluatorErrorCode,
    message: []const u8,
    status: ?u16 = null,
    resetAtEpochMillis: ?i64 = null,
    usage: ?evaluator.Usage = null,

    pub const type_id = "flows/model/ClassifierError";

    pub fn fromEvaluatorError(failure: evaluator.EvaluatorError) ClassifierError {
        return .{
            .code = failure.code,
            .message = failure.message,
            .status = failure.status,
            .resetAtEpochMillis = failure.resetAtEpochMillis,
            .usage = failure.usage,
        };
    }
};

pub fn registerFaults(registry: *faults.Registry) faults.Error!void {
    try registry.register(.{ .tag = ClassifierError.type_id, .table = .{ .codes = &evaluator.fault_rows } });
}

pub const Decoded = union(enum) { ok: []const NamedAnswer, failure: ClassifierError };
pub const Reading = struct { answers: []const NamedAnswer, transport: evaluator.Response };
pub const Result = union(enum) { ok: Reading, failure: ClassifierError };
pub const StateEncoding = union(enum) { ok: Json, invalid: []const u8 };
pub const StateCodec = struct {
    context: ?*anyopaque,
    encode: *const fn (?*anyopaque, Allocator, Io, Json) Error!StateEncoding,
};

pub const Options = struct {
    description: []const u8,
    questions: []const evaluator.NamedQuestion,
    seat_note: ?[]const u8 = null,
    state_codec: ?StateCodec = null,
};

pub const Batch = struct {
    allocator: Allocator,
    arenas: []std.heap.ArenaAllocator,
    results: []const Result,

    pub fn deinit(batch: *Batch) void {
        for (batch.arenas) |*arena| arena.deinit();
        batch.allocator.free(batch.arenas);
        batch.allocator.free(batch.results);
        batch.* = undefined;
    }
};

pub const BatchOptions = struct { concurrency: usize = default_concurrency };

pub const Classifier = struct {
    arena: std.heap.ArenaAllocator,
    id: []const u8,
    description: []const u8,
    questions: []const evaluator.NamedQuestion,
    seat_note: ?[]const u8,
    state_codec: ?StateCodec,
    digest: [64]u8,

    pub fn make(allocator: Allocator, digester: crypto.Digest, id: []const u8, options: Options) Error!Classifier {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owned = arena.allocator();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        const encoded = try evaluator.encodeQuestions(temporary, options.questions);
        const preimage = try wire.object(temporary, .{ .id = id, .questions = encoded });
        const bytes = evaluator.canonicalJson(temporary, preimage) catch |err| return canonicalError(err);
        const identity = try digester.digest(bytes);
        const copied = try copyQuestions(owned, temporary, options.questions);
        const name = try owned.dupe(u8, id);
        const description = try owned.dupe(u8, options.description);
        const note = if (options.seat_note) |text| try owned.dupe(u8, text) else null;
        return .{
            .arena = arena,
            .id = name,
            .description = description,
            .questions = copied,
            .seat_note = note,
            .state_codec = options.state_codec,
            .digest = identity,
        };
    }

    pub fn deinit(classifier: *Classifier) void {
        classifier.arena.deinit();
        classifier.* = undefined;
    }

    /// The evaluator and optional state codec use the caller's operation
    /// arena. A failed answer keeps the usage the transport already billed.
    pub fn read(classifier: *const Classifier, arena: Allocator, io: Io, service: evaluator.Evaluator, state: Json) Error!Result {
        try io.checkCancel();
        const encoded = if (classifier.state_codec) |codec|
            switch (try codec.encode(codec.context, arena, io, state)) {
                .ok => |value| value,
                .invalid => |message| return .{ .failure = .{ .code = .invalid_question, .message = message } },
            }
        else
            state;
        const response = switch (try service.evaluate(service.context, arena, io, .{
            .state = encoded,
            .questions = classifier.questions,
            .seat_note = classifier.seat_note,
        })) {
            .ok => |value| value,
            .failure => |failure| return .{ .failure = ClassifierError.fromEvaluatorError(failure) },
        };
        try io.checkCancel();
        return switch (try decodeAnswers(arena, classifier.questions, response.answers)) {
            .ok => |answers| .{ .ok = .{ .answers = answers, .transport = response } },
            .failure => |failure| failed: {
                var paid = failure;
                paid.usage = response.usage;
                break :failed .{ .failure = paid };
            },
        };
    }

    pub fn evaluate(classifier: *const Classifier, arena: Allocator, io: Io, service: evaluator.Evaluator, state: Json) Error!Decoded {
        return switch (try classifier.read(arena, io, service, state)) {
            .ok => |reading| .{ .ok = reading.answers },
            .failure => |failure| .{ .failure = failure },
        };
    }

    /// Issues one reading per state and retains every typed result in input
    /// order. Concurrent callers supply a thread-safe allocator and evaluator.
    pub fn evaluateAll(
        classifier: *const Classifier,
        allocator: Allocator,
        io: Io,
        service: evaluator.Evaluator,
        states: []const Json,
        options: BatchOptions,
    ) BatchError!Batch {
        try io.checkCancel();
        const arenas = try allocator.alloc(std.heap.ArenaAllocator, states.len);
        errdefer allocator.free(arenas);
        for (arenas) |*arena| arena.* = .init(allocator);
        errdefer for (arenas) |*arena| arena.deinit();
        const results = try allocator.alloc(Result, states.len);
        errdefer allocator.free(results);
        const width = @max(1, @min(options.concurrency, states.len));
        if (width == 1) {
            for (states, arenas, results) |state, *arena, *result| {
                result.* = try classifier.read(arena.allocator(), io, service, state);
            }
        } else {
            const slots = try allocator.alloc(Completion, width);
            defer allocator.free(slots);
            var running = Io.Select(Completion).init(io, slots);
            defer running.cancelDiscard();
            for (0..width) |index| {
                try running.concurrent(.read, batchItem, .{ classifier, arenas[index].allocator(), io, service, states[index], index });
            }
            var scheduled = width;
            for (0..states.len) |_| {
                const completion = (try running.await()).read;
                results[completion.index] = try completion.result;
                if (scheduled == states.len) continue;
                const index = scheduled;
                try running.concurrent(.read, batchItem, .{ classifier, arenas[index].allocator(), io, service, states[index], index });
                scheduled += 1;
            }
        }
        return .{ .allocator = allocator, .arenas = arenas, .results = results };
    }

    const Item = struct { index: usize, result: Error!Result };
    const Completion = union(enum) { read: Item };

    fn batchItem(classifier: *const Classifier, arena: Allocator, io: Io, service: evaluator.Evaluator, state: Json, index: usize) Item {
        return .{ .index = index, .result = classifier.read(arena, io, service, state) };
    }
};

fn copyQuestions(owned: Allocator, temporary: Allocator, input: []const evaluator.NamedQuestion) Error![]const evaluator.NamedQuestion {
    const questions = try owned.alloc(evaluator.NamedQuestion, input.len);
    const keys = try temporary.alloc([]const u8, input.len);
    for (input, keys) |entry, *key| key.* = entry.id;
    const sorted = try order.indices(temporary, keys);
    for (questions, 0..) |*entry, position| {
        const source = input[if (sorted) |positions| positions[position] else position];
        entry.* = .{
            .id = try owned.dupe(u8, source.id),
            .question = switch (source.question) {
                .boolean => |question| .{ .boolean = .{
                    .instructions = try owned.dupe(u8, question.instructions),
                    .criteria = if (question.criteria) |descriptions| .{
                        .true = try owned.dupe(u8, descriptions.true),
                        .false = try owned.dupe(u8, descriptions.false),
                    } else null,
                } },
                .choice => |question| .{ .choice = .{
                    .instructions = try owned.dupe(u8, question.instructions),
                    .criteria = try copyChoices(owned, temporary, question.criteria),
                } },
                .score => |question| .{ .score = .{
                    .instructions = try owned.dupe(u8, question.instructions),
                    .criteria = try copyRungs(owned, question.criteria),
                } },
            },
        };
    }
    return questions;
}

fn copyChoices(owned: Allocator, temporary: Allocator, input: []const evaluator.ChoiceOption) Error![]const evaluator.ChoiceOption {
    const choices = try owned.alloc(evaluator.ChoiceOption, input.len);
    const keys = try temporary.alloc([]const u8, input.len);
    for (input, keys) |entry, *key| key.* = entry.key;
    const sorted = try order.indices(temporary, keys);
    for (choices, 0..) |*choice, position| {
        const source = input[if (sorted) |positions| positions[position] else position];
        choice.* = .{ .key = try owned.dupe(u8, source.key), .description = try owned.dupe(u8, source.description) };
    }
    return choices;
}

fn copyRungs(owned: Allocator, input: []const []const u8) Error![]const []const u8 {
    const labels = try owned.alloc([]const u8, input.len);
    for (input, labels) |label, *value| value.* = try owned.dupe(u8, label);
    return labels;
}

fn canonicalError(err: canonical.CanonicalError) Error {
    return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        else => error.InvalidQuestion,
    };
}

pub fn decodeAnswers(arena: Allocator, questions: []const evaluator.NamedQuestion, raw: []const evaluator.NamedAnswer) Error!Decoded {
    var by_id: std.StringHashMapUnmanaged(evaluator.RawAnswer) = .empty;
    for (raw) |entry| try by_id.put(arena, entry.id, entry.answer);
    const answers = try arena.alloc(NamedAnswer, questions.len);
    for (questions, answers) |named, *entry| {
        const given = by_id.get(named.id) orelse return invalid(arena, named.id, "the transport answered nothing", .{});
        const expected = std.meta.activeTag(named.question);
        const actual = std.meta.activeTag(given);
        if (expected != actual)
            return invalid(arena, named.id, "expected a {t} answer, got {t}", .{ expected, actual });
        entry.id = try arena.dupe(u8, named.id);
        switch (given) {
            .boolean => |probability| {
                if (!isProbability(probability)) return invalid(arena, named.id, "probability is {d}", .{probability});
                entry.answer = .{ .boolean = .{ .value = probability >= 0.5, .probability = probability } };
            },
            .choice => |choice| {
                const criteria = named.question.choice.criteria;
                const keys = try arena.alloc([]const u8, criteria.len);
                for (criteria, keys) |option, *key| key.* = option.key;
                if (!contains(keys, choice.value)) return invalid(arena, named.id, "\"{s}\" is not an option", .{choice.value});
                const decoded = try distribution(arena, keys, choice.value, choice.probabilities, false);
                if (decoded.invalid) |key| return invalid(arena, named.id, "probability of \"{s}\" is {d}", .{ key, decoded.confidence });
                entry.answer = .{ .choice = .{
                    .value = try arena.dupe(u8, choice.value),
                    .probabilities = decoded.probabilities,
                    .confidence = decoded.confidence,
                } };
            },
            .score => |score| {
                const labels = named.question.score.criteria;
                if (labels.len < 2) return error.InvalidQuestion;
                if (!std.math.isFinite(score.value) or score.value < 0 or score.value > @as(f64, @floatFromInt(labels.len - 1)))
                    return invalid(arena, named.id, "score {d} is outside the {d} rungs", .{ score.value, labels.len });
                const label = labels[@intFromFloat(@round(score.value))];
                const indexed = if (score.probabilities) |values| allIndexes(values, labels.len) else false;
                if (score.probabilities) |values| {
                    if (!indexed) {
                        for (values) |probability| {
                            if (!contains(labels, probability.key)) return invalid(
                                arena,
                                named.id,
                                "score probabilities must use either rung indexes or rung labels",
                                .{},
                            );
                        }
                    }
                }
                const decoded = try distribution(arena, labels, label, score.probabilities, indexed);
                if (decoded.invalid) |key| return invalid(arena, named.id, "probability of \"{s}\" is {d}", .{ key, decoded.confidence });
                entry.answer = .{ .score = .{
                    .value = score.value,
                    .label = try arena.dupe(u8, label),
                    .probabilities = decoded.probabilities,
                    .confidence = decoded.confidence,
                } };
            },
        }
    }
    return .{ .ok = answers };
}

fn invalid(arena: Allocator, id: []const u8, comptime format: []const u8, args: anytype) Allocator.Error!Decoded {
    const message = try std.fmt.allocPrint(arena, "Answer to \"{s}\": " ++ format, .{id} ++ args);
    return .{ .failure = .{ .code = .invalid_answer, .message = message } };
}

pub fn isProbability(value: f64) bool {
    return std.math.isFinite(value) and value >= 0 and value <= 1;
}

fn contains(keys: []const []const u8, value: []const u8) bool {
    for (keys) |key| if (std.mem.eql(u8, key, value)) return true;
    return false;
}

fn allIndexes(values: []const evaluator.Probability, length: usize) bool {
    for (values) |probability| {
        const key = probability.key;
        if (key.len == 0 or (key.len > 1 and key[0] == '0')) return false;
        for (key) |byte| if (!std.ascii.isDigit(byte)) return false;
        const index = std.fmt.parseInt(usize, key, 10) catch return false;
        if (index >= length) return false;
    }
    return true;
}

const Distribution = struct {
    probabilities: []const evaluator.Probability,
    confidence: f64,
    invalid: ?[]const u8 = null,
};

fn distribution(
    arena: Allocator,
    keys: []const []const u8,
    chosen: []const u8,
    raw: ?[]const evaluator.Probability,
    indexed: bool,
) Allocator.Error!Distribution {
    var probabilities: std.StringHashMapUnmanaged(f64) = .empty;
    if (raw) |values| {
        for (values) |value| try probabilities.put(arena, value.key, value.value);
    }
    const result = try arena.alloc(evaluator.Probability, keys.len);
    var maximum: f64 = 0;
    for (keys, result, 0..) |key, *value, index| {
        var numeral: [32]u8 = undefined;
        const supplied = if (indexed) std.fmt.bufPrint(&numeral, "{d}", .{index}) catch return error.OutOfMemory else key;
        const probability = probabilities.get(supplied) orelse @as(f64, if (raw == null and std.mem.eql(u8, key, chosen)) 1 else 0);
        if (!isProbability(probability))
            return .{ .probabilities = &.{}, .confidence = probability, .invalid = key };
        maximum = @max(maximum, probability);
        value.* = .{ .key = try arena.dupe(u8, key), .value = probability };
    }
    return .{ .probabilities = result, .confidence = maximum };
}

test {
    _ = @import("classifier_conformance.zig");
}
