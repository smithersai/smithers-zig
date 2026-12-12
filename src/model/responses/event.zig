//! Responses event validation and provider-owned diagnostics.
const std = @import("std");
const json = @import("../../rpc/json.zig");
const failure = @import("../failure.zig");
const route = @import("../route.zig");

pub fn field(value: json.Json, name: []const u8) json.Json {
    return if (value == .object) value.object.get(name) orelse .null else .null;
}

pub fn text(value: json.Json, name: []const u8) ?[]const u8 {
    const member = field(value, name);
    return if (member == .string) member.string else null;
}

fn number(value: json.Json, name: []const u8) ?f64 {
    const member = field(value, name);
    return switch (member) {
        .integer => @floatFromInt(member.integer),
        .float => member.float,
        else => null,
    };
}

pub fn validate(value: json.Json) route.ProtocolError!void {
    if (value != .object or text(value, "type") == null) return error.InvalidProviderOutput;
    for ([_][]const u8{ "item_id", "delta", "arguments" }) |name| {
        if (value.object.get(name)) |member| if (member != .string) return error.InvalidProviderOutput;
    }
    for ([_][]const u8{ "message", "code", "param" }) |name| {
        if (value.object.get(name)) |member| if (member != .string and member != .null) return error.InvalidProviderOutput;
    }
    for ([_][]const u8{ "item", "response", "error" }) |name| {
        if (value.object.get(name)) |member| if (member != .object) return error.InvalidProviderOutput;
    }
}

pub fn usage(value: json.Json) ?route.Usage {
    if (value != .object) return null;
    return .{
        .inputTokens = number(value, "input_tokens"),
        .outputTokens = number(value, "output_tokens"),
        .cachedInputTokens = number(field(value, "input_tokens_details"), "cached_tokens"),
        .reasoningTokens = number(field(value, "output_tokens_details"), "reasoning_tokens"),
        .totalTokens = number(value, "total_tokens"),
    };
}

pub fn streamedFailure(allocator: std.mem.Allocator, value: json.Json, now: i64) std.mem.Allocator.Error!failure.ModelError {
    const direct = field(value, "error");
    const detail = if (direct != .null) direct else field(field(value, "response"), "error");
    const raw_code = text(value, "code") orelse text(detail, "code") orelse text(detail, "type");
    const raw_message = text(value, "message") orelse text(detail, "message") orelse "";
    const code = try failure.classifyHttpStatus(allocator, null, raw_code, raw_message, .provider);
    var fault: failure.ModelError = .{ .code = code, .message = "OpenAI Responses stream failed", .providerCode = stableCode(raw_code) };
    const epoch_now: u64 = @intCast(@max(now, 0));
    if (number(detail, "resets_at")) |stamp| {
        if (millis(if (stamp < 1e12) stamp * 1000 else stamp)) |epoch| {
            fault.resetAtEpochMillis = @floatFromInt(epoch);
            fault.resetSource = "stream.error.resets_at";
            fault.retryAfterMillis = @floatFromInt(epoch -| epoch_now);
            return fault;
        }
    }
    if (number(detail, "resets_in_seconds")) |seconds| {
        if (millis(seconds * 1000)) |delay| {
            fault.resetAtEpochMillis = @floatFromInt(epoch_now +| delay);
            fault.resetSource = "stream.error.resets_in_seconds";
            fault.retryAfterMillis = @floatFromInt(delay);
        }
    }
    return fault;
}

fn millis(value: f64) ?u64 {
    if (!std.math.isFinite(value) or value < 0 or value > json.max_safe_integer) return null;
    return @intFromFloat(value);
}

pub fn stableCode(raw: ?[]const u8) ?[]const u8 {
    const code = raw orelse return null;
    for ([_][]const u8{
        "usage_limit_reached", "insufficient_quota",      "invalid_api_key",  "incorrect_api_key",     "authentication_error",
        "rate_limit_exceeded", "context_length_exceeded", "server_error",     "invalid_request_error", "content_filter",
        "out_of_credit",       "permission_denied",       "overloaded_error", "service_unavailable",
    }) |known| if (std.mem.eql(u8, code, known)) return known;
    return null;
}
