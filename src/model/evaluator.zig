//! Provider-neutral judgment questions, raw answers, and injected transports.
const std = @import("std");
const canonical = @import("../canonical.zig");
const calendar = @import("../triggers/calendar.zig");
const order = @import("../bounded_json/object_order.zig");
const faults = @import("../flow_fault.zig");
const timings = @import("timing.zig");
const wire = @import("responses/request_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Json = std.json.Value;
pub const Error = Allocator.Error || Io.Cancelable || error{InvalidQuestion};
pub const EvaluatorErrorCode = enum { unconfigured, @"unreachable", timeout, refused, empty, invalid_answer, invalid_question };

pub const fault_rows: [@typeInfo(EvaluatorErrorCode).@"enum".field_names.len]faults.Code = rows: {
    const names = @typeInfo(EvaluatorErrorCode).@"enum".field_names;
    var rows: [names.len]faults.Code = undefined;
    for (names, 0..) |name, index| rows[index] = .{
        .name = name,
        .class = switch (@field(EvaluatorErrorCode, name)) {
            .unconfigured => .policy,
            .@"unreachable", .timeout, .refused, .empty, .invalid_answer => .dependency,
            .invalid_question => .bug,
        },
    };
    break :rows rows;
};

pub fn registerFaults(registry: *faults.Registry) faults.Error!void {
    try registry.register(.{ .tag = EvaluatorError.type_id, .table = .{ .codes = &fault_rows } });
}

pub const unreachable_message = "Jev was unavailable: the judge this host binds did not answer.";
pub const unconfigured_message =
    "Set AI_GATEWAY_API_KEY, or judge on a subscription: claude auth login with ANTHROPIC_API_KEY unset, or codex login with SMITHERS_OPENAI_AUTH=chatgpt.";
const usage_limit_message = "The judge reached its usage limit (429). Wait for quota to reset.";
const max_date_ms: i64 = 8_640_000_000_000_000;

pub const Usage = struct {
    inputTokens: f64,
    outputTokens: f64,
    modelId: ?[]const u8 = null,
    costUsd: ?f64 = null,
};

pub const EvaluatorError = struct {
    code: EvaluatorErrorCode,
    message: []const u8,
    status: ?u16 = null,
    resetAtEpochMillis: ?i64 = null,
    usage: ?Usage = null,
    permission: ?enum { required, denied, unavailable } = null,

    pub const type_id = "flows/model/EvaluatorError";

    /// Uses fixed copy for outages and quota refusals. Otherwise borrows the
    /// originating transport's public failure message.
    pub fn publicMessage(failure: EvaluatorError, arena: Allocator) Allocator.Error![]const u8 {
        if (failure.code == .@"unreachable") return unreachable_message;
        if (failure.code != .refused or failure.status != 429) return failure.message;
        const reset = failure.resetAtEpochMillis orelse return usage_limit_message;
        if (reset < -max_date_ms or reset > max_date_ms) return usage_limit_message;
        const date = calendar.iso(arena, reset) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return usage_limit_message,
        };
        defer arena.free(date);
        return std.fmt.allocPrint(arena, "The judge reached its usage limit (429). Resets {s}.", .{date});
    }
};

pub const BooleanQuestion = struct {
    instructions: []const u8,
    criteria: ?struct { true: []const u8, false: []const u8 } = null,
};
pub const ChoiceOption = struct { key: []const u8, description: []const u8 };
pub const ChoiceQuestion = struct { instructions: []const u8, criteria: []const ChoiceOption };
pub const ScoreQuestion = struct { instructions: []const u8, criteria: []const []const u8 };

pub const QuestionType = enum { boolean, choice, score };
pub const Question = union(QuestionType) { boolean: BooleanQuestion, choice: ChoiceQuestion, score: ScoreQuestion };
pub const NamedQuestion = struct { id: []const u8, question: Question };

pub const Probability = struct { key: []const u8, value: f64 };
pub const RawAnswer = union(QuestionType) {
    boolean: f64,
    choice: struct { value: []const u8, probabilities: ?[]const Probability = null },
    score: struct { value: f64, probabilities: ?[]const Probability = null },
};
pub const NamedAnswer = struct { id: []const u8, answer: RawAnswer };

pub const Request = struct { state: Json, questions: []const NamedQuestion, seat_note: ?[]const u8 = null };
pub const Response = struct {
    answers: []const NamedAnswer,
    confidence: ?[]const Probability = null,
    usage: ?Usage = null,
    latency_ms: i64,
    decided_by: ?enum { seat } = null,
    timing: ?timings.Timing = null,
    response_id: ?[]const u8 = null,
    served_tier: ?[]const u8 = null,
};
pub const Result = union(enum) { ok: Response, failure: EvaluatorError };

pub const Evaluator = struct {
    context: ?*anyopaque,
    evaluate: *const fn (?*anyopaque, Allocator, Io, Request) Error!Result,

    pub const service_id = "/model/Evaluator";
    pub const unavailable: Evaluator = .{ .context = null, .evaluate = unavailableEvaluate };

    fn unavailableEvaluate(_: ?*anyopaque, _: Allocator, _: Io, _: Request) Error!Result {
        return .{ .failure = .{ .code = .@"unreachable", .message = "No evaluator is installed on this host" } };
    }
};

/// Encodes structurally valid questions in Schema field declaration order.
/// JSON keys and instructions borrow the admitted declarations.
pub fn encodeQuestions(arena: Allocator, questions: []const NamedQuestion) Error!Json {
    var root: std.json.ObjectMap = .empty;
    const keys = try arena.alloc([]const u8, questions.len);
    for (questions, keys) |named, *key| key.* = named.id;
    const indices = try order.indices(arena, keys);
    for (0..questions.len) |position| {
        const named = questions[if (indices) |sorted| sorted[position] else position];
        if (root.contains(named.id)) return error.InvalidQuestion;
        var fields = switch (named.question) {
            inline else => |question, tag| try wire.object(arena, .{ .type = @tagName(tag), .instructions = question.instructions }),
        };
        switch (named.question) {
            .boolean => |question| {
                if (question.criteria) |criteria|
                    try fields.object.put(arena, "criteria", try wire.object(arena, criteria));
            },
            .choice => |question| {
                if (question.criteria.len < 2 or question.criteria.len > 255) return error.InvalidQuestion;
                var criteria: std.json.ObjectMap = .empty;
                for (question.criteria) |option| {
                    if (criteria.contains(option.key)) return error.InvalidQuestion;
                    try criteria.put(arena, option.key, .{ .string = option.description });
                }
                if (try order.indices(arena, criteria.keys())) |sorted| {
                    var with_indices: std.json.ObjectMap = .empty;
                    for (sorted) |index| try with_indices.put(arena, criteria.keys()[index], criteria.values()[index]);
                    criteria = with_indices;
                }
                try fields.object.put(arena, "criteria", .{ .object = criteria });
            },
            .score => |question| {
                if (question.criteria.len < 2) return error.InvalidQuestion;
                var seen: std.StringHashMapUnmanaged(void) = .empty;
                var criteria = try std.json.Array.initCapacity(arena, question.criteria.len);
                for (question.criteria) |rung| {
                    const item = try seen.getOrPut(arena, rung);
                    if (item.found_existing) return error.InvalidQuestion;
                    criteria.appendAssumeCapacity(.{ .string = rung });
                }
                try fields.object.put(arena, "criteria", .{ .array = criteria });
            },
        }
        try root.put(arena, named.id, fields);
    }
    return .{ .object = root };
}

pub const WireError = Allocator.Error || error{InvalidAnswer};

/// Decodes the wire shapes before applying question-specific constraints.
/// The output owns all keys and values via the caller's arena.
pub fn decodeRawAnswers(arena: Allocator, input: Json) WireError![]NamedAnswer {
    return decodeAnswers(arena, input, null);
}

fn decodeAnswers(arena: Allocator, input: Json, implied: ?[]const NamedQuestion) WireError![]NamedAnswer {
    if (input != .object) return error.InvalidAnswer;
    const output = try arena.alloc(NamedAnswer, input.object.count());
    var inferred: std.StringHashMapUnmanaged(std.meta.Tag(Question)) = .empty;
    if (implied) |questions| {
        for (questions) |named| try inferred.put(arena, named.id, std.meta.activeTag(named.question));
    }
    const indices = try order.indices(arena, input.object.keys());
    for (output, 0..) |*item, position| {
        const index = if (indices) |sorted| sorted[position] else position;
        const id = input.object.keys()[index];
        const value = input.object.values()[index];
        const tag = if (wire.field(value, "type")) |raw|
            std.meta.stringToEnum(std.meta.Tag(Question), try textOf(raw)) orelse return error.InvalidAnswer
        else
            inferred.get(id) orelse return error.InvalidAnswer;
        item.* = .{
            .id = try arena.dupe(u8, id),
            .answer = switch (tag) {
                .boolean => .{ .boolean = try numberOf(wire.field(value, "probability") orelse return error.InvalidAnswer) },
                .choice => .{ .choice = .{
                    .value = try arena.dupe(u8, try textOf(wire.field(value, "choice") orelse return error.InvalidAnswer)),
                    .probabilities = if (wire.field(value, "probabilities")) |raw| try probabilityMap(arena, raw) else null,
                } },
                .score => .{ .score = .{
                    .value = try numberOf(wire.field(value, "score") orelse return error.InvalidAnswer),
                    .probabilities = if (wire.field(value, "probabilities")) |raw| try probabilityMap(arena, raw) else null,
                } },
            },
        };
    }
    return output;
}

fn textOf(value: Json) WireError![]const u8 {
    if (value != .string or !std.unicode.wtf8ValidateSlice(value.string)) return error.InvalidAnswer;
    return value.string;
}

pub fn numberOf(value: Json) error{InvalidAnswer}!f64 {
    return switch (value) {
        .integer => |number| @floatFromInt(number),
        .float => |number| number,
        .number_string => |number| std.fmt.parseFloat(f64, number) catch error.InvalidAnswer,
        else => error.InvalidAnswer,
    };
}

pub fn probabilityMap(arena: Allocator, value: Json) WireError![]Probability {
    if (value != .object) return error.InvalidAnswer;
    const probabilities = try arena.alloc(Probability, value.object.count());
    for (value.object.keys(), value.object.values(), probabilities) |key, raw, *probability| {
        probability.* = .{ .key = try arena.dupe(u8, key), .value = try numberOf(raw) };
    }
    return probabilities;
}

/// The exact encoding used for model-side judge prompts and classifier IDs.
pub fn canonicalJson(allocator: Allocator, value: Json) canonical.CanonicalError![]u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    canonical.writeWith(allocator, &output.writer, value, .{
        .lone_surrogates = .escape,
        .object_order = .javascript,
    }) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => return err,
    };
    return output.toOwnedSlice();
}

pub const ScriptResult = union(enum) { answers: Json, failure: EvaluatorError };
pub const Scripted = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, Io, Request) Error!ScriptResult,

    pub fn service(scripted: *Scripted) Evaluator {
        return .{ .context = scripted, .evaluate = evaluate };
    }

    fn evaluate(pointer: ?*anyopaque, arena: Allocator, io: Io, request: Request) Error!Result {
        const scripted: *Scripted = @ptrCast(@alignCast(pointer.?));
        try io.checkCancel();
        const result = try scripted.run(scripted.context, arena, io, request);
        return switch (result) {
            .answers => |raw| .{ .ok = .{
                .answers = decodeAnswers(arena, raw, request.questions) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidAnswer => return .{ .failure = .{
                        .code = .invalid_answer,
                        .message = "Invalid scripted evaluator answer",
                    } },
                },
                .latency_ms = 0,
            } },
            .failure => |failure| .{ .failure = failure },
        };
    }
};
