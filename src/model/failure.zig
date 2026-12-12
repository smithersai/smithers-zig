//! Stable provider error vocabulary and classification at the HTTP boundary.
const std = @import("std");
const canonical = @import("../canonical.zig");
const flow_fault = @import("../flow_fault.zig");
const reset_metadata = @import("reset_metadata.zig");

pub const ModelErrorCode = enum {
    invalid_request,
    context_overflow,
    no_route,
    authentication,
    rate_limited,
    quota_exceeded,
    out_of_credit,
    content_policy,
    provider_internal,
    transport,
    call_timeout,
    invalid_provider_output,
    unknown,
};

pub const QuotaScope = enum { model, account };
pub const Fault = flow_fault.Class;

pub const fault_rows: [@typeInfo(ModelErrorCode).@"enum".field_names.len]flow_fault.Code = rows: {
    const names = @typeInfo(ModelErrorCode).@"enum".field_names;
    var rows: [names.len]flow_fault.Code = undefined;
    for (names, 0..) |name, i| rows[i] = .{
        .name = name,
        .class = faultClass(@field(ModelErrorCode, name)),
    };
    break :rows rows;
};

pub fn registerFaults(registry: *flow_fault.Registry) flow_fault.Error!void {
    try registry.register(.{ .tag = ModelError.tag, .table = .{ .codes = &fault_rows } });
}

fn faultClass(code: ModelErrorCode) Fault {
    return switch (code) {
        .invalid_request, .context_overflow => .factory,
        .authentication, .out_of_credit, .content_policy => .user,
        .rate_limited, .quota_exceeded => .wait,
        .no_route, .provider_internal, .transport, .call_timeout, .invalid_provider_output, .unknown => .dependency,
    };
}

pub const ModelError = struct {
    code: ModelErrorCode,
    message: []const u8,
    path: ?[]const u8 = null,
    retryAfterMillis: ?f64 = null,
    resetAtEpochMillis: ?f64 = null,
    resetSource: ?[]const u8 = null,
    quotaScope: ?QuotaScope = null,
    providerCode: ?[]const u8 = null,
    requestId: ?[]const u8 = null,
    httpStatus: ?u16 = null,
    /// Owned reset path when it was read from a transient provider response.
    reported_reset_source: ?reset_metadata.Source = null,

    pub const tag = "flows/model/ModelError";

    pub const Wire = struct {
        code: ModelErrorCode,
        message: []const u8,
        path: ?[]const u8 = null,
        retryAfterMillis: ?f64 = null,
        resetAtEpochMillis: ?f64 = null,
        resetSource: ?[]const u8 = null,
        quotaScope: ?QuotaScope = null,
        providerCode: ?[]const u8 = null,
        requestId: ?[]const u8 = null,
        httpStatus: ?u16 = null,
    };

    pub fn retryable(failure: ModelError) bool {
        switch (failure.code) {
            .quota_exceeded, .out_of_credit => return false,
            .rate_limited, .provider_internal, .transport, .call_timeout => return true,
            else => {},
        }
        const status = failure.httpStatus orelse return false;
        return status == 429 or (status >= 500 and status <= 599);
    }

    pub fn isTerminalRefusal(failure: ModelError) bool {
        return terminalRefusal(failure.code, failure.httpStatus, failure.quotaScope, failure.resetAtEpochMillis != null or failure.retryAfterMillis != null);
    }

    pub fn fault(failure: ModelError) Fault {
        return faultClass(failure.code);
    }

    pub fn resetSourceText(failure: *const ModelError) ?[]const u8 {
        if (failure.resetSource) |source| return source;
        return if (failure.reported_reset_source) |*source| source.text() else null;
    }

    pub fn wire(failure: *const ModelError) Wire {
        var result: Wire = undefined;
        inline for (@typeInfo(Wire).@"struct".field_names) |name| {
            @field(result, name) = if (comptime std.mem.eql(u8, name, "resetSource")) failure.resetSourceText() else @field(failure, name);
        }
        return result;
    }

    pub fn fromWire(value: Wire) ModelError {
        var result: ModelError = .{ .code = value.code, .message = value.message };
        inline for (@typeInfo(Wire).@"struct".field_names) |name| @field(result, name) = @field(value, name);
        return result;
    }

    pub fn jsonStringify(failure: ModelError, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("_tag");
        try writer.write(tag);
        const projected = failure.wire();
        inline for (@typeInfo(Wire).@"struct".field_names) |name| {
            const value = @field(projected, name);
            if (@typeInfo(@TypeOf(value)) == .optional) {
                if (value) |some| {
                    try writer.objectField(name);
                    if (@TypeOf(some) == f64 and std.math.isFinite(some)) {
                        try writer.beginWriteRaw();
                        canonical.writeNumber(writer.writer, some) catch return error.WriteFailed;
                        writer.endWriteRaw();
                    } else if (@TypeOf(some) == f64) {
                        try writer.write(null);
                    } else try writer.write(some);
                }
            } else {
                try writer.objectField(name);
                try writer.write(value);
            }
        }
        try writer.endObject();
    }
};

pub fn terminalRefusal(code: ModelErrorCode, http_status: ?u16, quota_scope: ?QuotaScope, has_reset: bool) bool {
    if (http_status) |status| switch (status) {
        400, 401, 402, 403, 404, 405, 409, 410, 413, 422 => return true,
        else => {},
    };
    return switch (code) {
        .authentication, .invalid_request, .no_route, .content_policy, .context_overflow, .out_of_credit, .invalid_provider_output => true,
        .quota_exceeded => quota_scope != .model and !has_reset,
        else => false,
    };
}

pub const MessageSource = enum { provider, @"opaque" };

/// Spaces in the vocabulary denote mandatory word separators, and underscores
/// denote optional single separators. In both cases adapters accept the wire's
/// space, dash and underscore forms.
fn containsPhrase(text: []const u8, phrase: []const u8) bool {
    for (text, 0..) |byte, start| {
        if (std.ascii.toLower(byte) != phrase[0]) continue;
        var at = start;
        for (phrase) |part| {
            if (part == '_' or part == ' ') {
                if (at < text.len and isSeparator(text[at])) {
                    at += 1;
                } else if (part == ' ') break;
                continue;
            }
            if (at == text.len or std.ascii.toLower(text[at]) != part) break;
            at += 1;
        } else return true;
    }
    return false;
}

fn isSeparator(byte: u8) bool {
    return byte == '_' or byte == '-' or std.ascii.isWhitespace(byte);
}

fn matches(code: ?[]const u8, message: []const u8, phrases: []const []const u8) bool {
    for (phrases) |phrase| {
        if (code) |field| if (containsPhrase(field, phrase)) return true;
        if (containsPhrase(message, phrase)) return true;
    }
    return false;
}

pub fn isContextOverflow(code: ?[]const u8, message: []const u8) bool {
    return matches(code, message, &.{
        "context exceeded",        "context length exceeded",           "context window exceeded", "context overflow",   "context length overflow",
        "context window overflow", "maximum context length",            "prompt too long",         "prompt is too long", "too many tokens",
        "too many input tokens",   "reduce the length of the messages",
    });
}

pub fn isQuotaExhausted(code: ?[]const u8, message: []const u8) bool {
    return matches(code, message, &.{
        "insufficient_quota", "quota_exceeded", "billing_hard_limit", "credit_balance", "purchase credits", "no credits", "payment required",
    });
}

pub fn classifyHttpStatus(
    allocator: std.mem.Allocator,
    status: ?u16,
    code: ?[]const u8,
    message: []const u8,
    source: MessageSource,
) std.mem.Allocator.Error!ModelErrorCode {
    const refuses_request = switch (status orelse 0) {
        400, 404, 409, 413, 422 => true,
        else => false,
    };
    if (status == 401 or status == 403) return .authentication;
    if (status == 402) {
        return if (code != null and std.mem.eql(u8, code.?, "out_of_credit")) .out_of_credit else .quota_exceeded;
    }
    const prose = if (refuses_request) try removeQuotedSpans(allocator, message) else null;
    defer if (prose) |bytes| allocator.free(bytes);
    const text = prose orelse message;
    const named = source == .provider;
    const server_failure = if (status) |value| value >= 500 else false;
    if (named and isQuotaExhausted(code, text)) return .quota_exceeded;
    if (!server_failure and matches(code, text, &.{ "authentication", "invalid_api_key", "incorrect_api_key", "permission_denied" }))
        return .authentication;
    if (status == 429 or (named and matches(code, text, &.{ "rate_limit", "usage_limit", "too many requests" }))) return .rate_limited;
    if ((named or !server_failure) and matches(code, text, &.{ "content_policy", "content_filter", "safety", "cyber_security", "cyber_policy", "content was flagged" }))
        return .content_policy;
    if ((named or !server_failure) and isContextOverflow(code, message)) return .context_overflow;
    if (refuses_request or matches(code, text, &.{"invalid_request"})) return .invalid_request;
    if (server_failure or matches(code, text, &.{ "server_error", "internal_error", "overloaded", "service_unavailable" }))
        return .provider_internal;
    return .unknown;
}

fn isQuote(byte: u8) bool {
    return byte == '\'' or byte == '"' or byte == 0x60;
}

fn isWord(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

fn removeQuotedSpans(allocator: std.mem.Allocator, message: []const u8) std.mem.Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var at: usize = 0;
    while (at < message.len) {
        const byte = message[at];
        if (isQuote(byte) and (at == 0 or !isWord(message[at - 1]))) {
            var end = at + 1;
            while (end < message.len and !isQuote(message[end])) end += 1;
            if (end < message.len and message[end] == byte and (end + 1 == message.len or !isWord(message[end + 1]))) {
                try out.append(allocator, ' ');
                at = end + 1;
                continue;
            }
        }
        try out.append(allocator, byte);
        at += 1;
    }
    return out.toOwnedSlice(allocator);
}

test "provider failure classification distinguishes named quotas from opaque gateway bodies" {
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(ModelErrorCode.quota_exceeded, try classifyHttpStatus(allocator, 429, "insufficient_quota", "", .provider));
    try std.testing.expectEqual(ModelErrorCode.rate_limited, try classifyHttpStatus(allocator, 429, "insufficient_quota", "", .@"opaque"));
    try std.testing.expectEqual(ModelErrorCode.out_of_credit, try classifyHttpStatus(allocator, 402, "out_of_credit", "", .provider));
    try std.testing.expectEqual(ModelErrorCode.provider_internal, try classifyHttpStatus(allocator, 503, null, "Authentication unavailable: context overflow, content policy", .@"opaque"));
    try std.testing.expectEqual(ModelErrorCode.invalid_request, try classifyHttpStatus(allocator, 400, null, "Invalid schema for function 'get_rate_limit'", .provider));
    try std.testing.expectEqual(ModelErrorCode.context_overflow, try classifyHttpStatus(allocator, 400, "context_length_exceeded", "", .provider));
}

test "terminal refusals and serialized provider failures retain the public fields" {
    const failure: ModelError = .{ .code = .quota_exceeded, .message = "Account limit", .retryAfterMillis = 1500, .httpStatus = 429 };
    try std.testing.expect(!failure.retryable());
    try std.testing.expect(!failure.isTerminalRefusal());
    try std.testing.expectEqual(Fault.wait, failure.fault());
    const allocator = std.testing.allocator;
    const bytes = try std.json.Stringify.valueAlloc(allocator, failure, .{});
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings("{\"_tag\":\"flows/model/ModelError\",\"code\":\"quota_exceeded\",\"message\":\"Account limit\",\"retryAfterMillis\":1500,\"httpStatus\":429}", bytes);
}
