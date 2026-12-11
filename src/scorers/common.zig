//! Shared subject, outcome, and error contracts for scoring.
const std = @import("std");
const text = @import("text.zig");

pub const Allocator = std.mem.Allocator;
pub const Json = std.json.Value;
pub const max_safe_integer = 9_007_199_254_740_991;
pub const EvalError = Allocator.Error || std.Io.Cancelable;
pub const Error = EvalError || error{ InvalidDeclaration, InvalidRequest, InvalidScore, InvalidSampling };

pub const Code = enum {
    invalid_declaration,
    invalid_score,
    invalid_sampling,
    invalid_observation,
    invalid_request,
    inconclusive,
    constraint,
    store,
};

pub const ScorerError = struct {
    code: Code,
    message: []const u8,
    cause: ?Json = null,

    pub const tag = "flows/scorers/ScorerError";

    pub fn jsonStringify(failure: ScorerError, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        if (failure.cause) |cause| {
            try writer.write(.{ ._tag = tag, .code = failure.code, .message = failure.message, .cause = cause });
        } else {
            try writer.write(.{ ._tag = tag, .code = failure.code, .message = failure.message });
        }
    }
};

pub const Input = struct {
    input: Json,
    output: Json,
    ground_truth: ?Json = null,
    context: ?Json = null,
    latency_ms: ?f64 = null,

    pub fn decode(value: Json) Error!Input {
        if (value != .object) return error.InvalidRequest;
        const latency = if (value.object.get("latencyMs")) |raw|
            number(raw) orelse return error.InvalidRequest
        else
            null;
        return .{
            .input = value.object.get("input") orelse return error.InvalidRequest,
            .output = value.object.get("output") orelse return error.InvalidRequest,
            .ground_truth = value.object.get("groundTruth"),
            .context = value.object.get("context"),
            .latency_ms = latency,
        };
    }
};

pub const Result = struct {
    score: f64,
    reason: ?[]const u8 = null,
    meta: ?Json = null,

    pub fn decode(value: Json) Error!Result {
        if (value != .object) return error.InvalidScore;
        const raw_score = value.object.get("score") orelse return error.InvalidScore;
        const score = number(raw_score) orelse return error.InvalidScore;
        if (!validScore(score)) return error.InvalidScore;
        const reason = if (value.object.get("reason")) |entry| asText(entry) orelse return error.InvalidScore else null;
        return .{ .score = score, .reason = reason, .meta = value.object.get("meta") };
    }

    pub fn jsonStringify(result: Result, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("score");
        try writer.write(result.score);
        if (result.reason) |reason| {
            try writer.objectField("reason");
            try writer.write(reason);
        }
        if (result.meta) |meta| {
            try writer.objectField("meta");
            try writer.write(meta);
        }
        try writer.endObject();
    }
};

pub const Outcome = union(enum) { scored: Result, failed: ScorerError };

pub const Custom = struct {
    context: ?*anyopaque = null,
    score: *const fn (?*anyopaque, Allocator, std.Io, Input) EvalError!Outcome,
};

pub fn validScore(score: f64) bool {
    return std.math.isFinite(score) and score >= 0 and score <= 1;
}

pub fn number(value: Json) ?f64 {
    const result: f64 = switch (value) {
        .integer => @floatFromInt(value.integer),
        .float => value.float,
        .number_string => std.fmt.parseFloat(f64, value.number_string) catch return null,
        else => return null,
    };
    return if (std.math.isFinite(result)) result else null;
}

pub fn asText(value: Json) ?[]const u8 {
    if (value != .string or !std.unicode.utf8ValidateSlice(value.string)) return null;
    return value.string;
}

pub fn asString(value: []const u8) Json {
    return .{ .string = value };
}

pub fn nonblank(value: []const u8) bool {
    return if (text.trim(value)) |trimmed| trimmed.len > 0 else false;
}

pub fn failed(code: Code, message: []const u8) Outcome {
    return .{ .failed = .{ .code = code, .message = message } };
}

pub const Field = struct { key: []const u8, value: Json };

pub fn object(arena: Allocator, fields: []const Field) Allocator.Error!Json {
    var map: std.json.ObjectMap = .empty;
    try map.ensureTotalCapacity(arena, fields.len);
    for (fields) |field| map.putAssumeCapacity(field.key, field.value);
    return .{ .object = map };
}
