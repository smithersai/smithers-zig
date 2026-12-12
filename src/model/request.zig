//! Ordered ModelRequest JSON codec for durable request identity and the model proxy.
const std = @import("std");
const canonical = @import("../canonical.zig");
const framing = @import("framing.zig");
const route = @import("route.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Parsed = std.json.Parsed(Json);
const wire_options: canonical.Options = .{ .lone_surrogates = .escape, .object_order = .javascript_insertion };
pub const Error = Allocator.Error || error{ InvalidRequest, RequestTooLarge };
pub const ReasoningEffort = enum { none, minimal, low, medium, high, xhigh, max };
pub const default_max_body_bytes = 1_048_576;

/// The native model view omits absent options. The wire view distinguishes
/// absent keys from keys that carry Effect's JSON representation of undefined.
pub const View = enum { model, wire };

pub fn read(allocator: Allocator, bytes: []const u8, max_bytes: usize, view: View) Error!Parsed {
    if (bytes.len > max_bytes) return error.RequestTooLarge;
    var parsed = canonical.parseDocumentWith(allocator, framing.stripBom(bytes), wire_options) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.CanonicalMalformed => return error.InvalidRequest,
    };
    errdefer parsed.deinit();
    const arena = parsed.arena.allocator();
    parsed.value = try project(arena, parsed.value, view, &request_fields);
    var counter: std.Io.Writer.Discarding = .init(&.{});
    canonical.writeWith(allocator, &counter.writer, parsed.value, wire_options) catch |err| return encodingError(err);
    return parsed;
}

pub fn encode(allocator: Allocator, input: Json, max_bytes: usize) Error![]u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const value = try project(scratch.allocator(), input, .wire, &request_fields);
    var counter: std.Io.Writer.Discarding = .init(&.{});
    canonical.writeWith(allocator, &counter.writer, value, wire_options) catch |err| return encodingError(err);
    if (counter.count > max_bytes) return error.RequestTooLarge;
    const bytes = try allocator.alloc(u8, @intCast(counter.count));
    errdefer allocator.free(bytes);
    var writer: std.Io.Writer = .fixed(bytes);
    canonical.writeWith(allocator, &writer, value, wire_options) catch |err| return encodingError(err);
    return bytes;
}

fn encodingError(err: canonical.CanonicalError) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidRequest,
    };
}

const Shape = enum { text, nonempty_text, boolean, finite, nonnegative_int, json_object, params, system, message, tool, server_tool, user_part, assistant_part, tool_part, stop_reason, effort, none, web_search, user, assistant, tool_role, text_type, thinking, tool_call, tool_result };
const Field = struct {
    name: []const u8,
    shape: Shape,
    presence: enum { required, nullable, optional_key } = .required,
    array: bool = false,
};

const request_fields = [_]Field{
    .{ .name = "modelId", .shape = .text },
    .{ .name = "system", .shape = .system, .array = true },
    .{ .name = "messages", .shape = .message, .array = true },
    .{ .name = "tools", .shape = .tool, .array = true },
    .{ .name = "params", .shape = .params },
    .{ .name = "toolChoice", .shape = .none, .presence = .nullable },
    .{ .name = "cacheKey", .shape = .text, .presence = .nullable },
    .{ .name = "cacheBoundary", .shape = .nonnegative_int, .presence = .nullable },
    .{ .name = "serverTools", .shape = .server_tool, .presence = .nullable, .array = true },
};

const params_fields = [_]Field{
    .{ .name = "maxTokens", .shape = .finite, .presence = .nullable },
    .{ .name = "temperature", .shape = .finite, .presence = .nullable },
    .{ .name = "topP", .shape = .finite, .presence = .nullable },
    .{ .name = "topK", .shape = .finite, .presence = .nullable },
    .{ .name = "stopSequences", .shape = .text, .presence = .nullable, .array = true },
    .{ .name = "thinkingBudget", .shape = .finite, .presence = .nullable },
    .{ .name = "reasoningEffort", .shape = .effort, .presence = .nullable },
};

const tool_fields = [_]Field{
    .{ .name = "name", .shape = .text },
    .{ .name = "description", .shape = .text },
    .{ .name = "parameters", .shape = .json_object },
    .{ .name = "deferred", .shape = .boolean, .presence = .nullable },
    .{ .name = "loader", .shape = .boolean, .presence = .nullable },
};

const server_tool_fields = [_]Field{
    .{ .name = "type", .shape = .web_search },
    .{ .name = "allowedDomains", .shape = .nonempty_text, .presence = .optional_key, .array = true },
};

const user_fields = [_]Field{
    .{ .name = "role", .shape = .user },
    .{ .name = "content", .shape = .user_part, .array = true },
};

const assistant_fields = [_]Field{
    .{ .name = "role", .shape = .assistant },
    .{ .name = "content", .shape = .assistant_part, .array = true },
    .{ .name = "stopReason", .shape = .stop_reason },
    .{ .name = "responseId", .shape = .text, .presence = .nullable },
    .{ .name = "itemIds", .shape = .text, .presence = .nullable, .array = true },
};

const tool_message_fields = [_]Field{
    .{ .name = "role", .shape = .tool_role },
    .{ .name = "content", .shape = .tool_part, .array = true },
};

const text_fields = [_]Field{
    .{ .name = "type", .shape = .text_type },
    .{ .name = "text", .shape = .text },
};

const thinking_fields = [_]Field{
    .{ .name = "type", .shape = .thinking },
    .{ .name = "text", .shape = .text },
    .{ .name = "signature", .shape = .text, .presence = .nullable },
};

const call_fields = [_]Field{
    .{ .name = "type", .shape = .tool_call },
    .{ .name = "id", .shape = .text },
    .{ .name = "name", .shape = .text },
    .{ .name = "arguments", .shape = .text },
};

const result_fields = [_]Field{
    .{ .name = "type", .shape = .tool_result },
    .{ .name = "toolCallId", .shape = .text },
    .{ .name = "content", .shape = .text },
    .{ .name = "addedToolNames", .shape = .text, .array = true },
};

fn project(arena: Allocator, input: Json, view: View, fields: []const Field) Error!Json {
    if (input != .object) return error.InvalidRequest;
    var result: std.json.ObjectMap = .empty;
    for (fields) |field| {
        const raw = input.object.get(field.name) orelse {
            if (field.presence == .required) return error.InvalidRequest;
            continue;
        };
        if (raw == .null and field.presence == .nullable) {
            if (view == .wire) try result.put(arena, field.name, .null);
            continue;
        }
        const member = if (field.array) try array(arena, raw, view, field.shape) else try validate(arena, raw, view, field.shape);
        try result.put(arena, field.name, member);
    }
    return .{ .object = result };
}

fn array(arena: Allocator, input: Json, view: View, shape: Shape) Error!Json {
    if (input != .array) return error.InvalidRequest;
    var result = try std.json.Array.initCapacity(arena, input.array.items.len);
    for (input.array.items) |value| result.appendAssumeCapacity(try validate(arena, value, view, shape));
    return .{ .array = result };
}

fn validate(arena: Allocator, input: Json, view: View, shape: Shape) Error!Json {
    return switch (shape) {
        .text => if (input == .string) input else error.InvalidRequest,
        .nonempty_text => if (input == .string and input.string.len > 0) input else error.InvalidRequest,
        .boolean => if (input == .bool) input else error.InvalidRequest,
        .json_object => if (input == .object) input else error.InvalidRequest,
        .finite, .nonnegative_int => number(input, shape == .nonnegative_int),
        .stop_reason => if (input == .string and std.meta.stringToEnum(route.StopReason, input.string) != null) input else error.InvalidRequest,
        .effort => if (input == .string and std.meta.stringToEnum(ReasoningEffort, input.string) != null) input else error.InvalidRequest,
        .none, .web_search, .user, .assistant, .tool_role, .text_type, .thinking, .tool_call, .tool_result => literal(input, switch (shape) {
            .tool_role => "tool",
            .text_type => "text",
            .tool_call => "tool-call",
            .tool_result => "tool-result",
            else => @tagName(shape),
        }),
        .params => project(arena, input, view, &params_fields),
        .system, .user_part => project(arena, input, view, &text_fields),
        .tool => project(arena, input, view, &tool_fields),
        .server_tool => project(arena, input, view, &server_tool_fields),
        .tool_part => project(arena, input, view, &result_fields),
        .assistant_part => blk: {
            const name = try tag(input, "type");
            if (equal(name, "text")) break :blk project(arena, input, view, &text_fields);
            if (equal(name, "thinking")) break :blk project(arena, input, view, &thinking_fields);
            if (equal(name, "tool-call")) break :blk project(arena, input, view, &call_fields);
            return error.InvalidRequest;
        },
        .message => blk: {
            const name = try tag(input, "role");
            if (equal(name, "user")) break :blk project(arena, input, view, &user_fields);
            if (equal(name, "assistant")) break :blk project(arena, input, view, &assistant_fields);
            if (equal(name, "tool")) break :blk project(arena, input, view, &tool_message_fields);
            return error.InvalidRequest;
        },
    };
}

fn number(input: Json, is_int: bool) Error!Json {
    const value: f64 = switch (input) {
        .integer => |value| @floatFromInt(value),
        .float => |value| value,
        .number_string => |raw| std.fmt.parseFloat(f64, raw) catch return error.InvalidRequest,
        else => return error.InvalidRequest,
    };
    if (!std.math.isFinite(value)) return error.InvalidRequest;
    if (is_int and (value < 0 or value > 9_007_199_254_740_991 or @trunc(value) != value)) return error.InvalidRequest;
    return input;
}

fn literal(input: Json, expected: []const u8) Error!Json {
    if (input != .string or !equal(input.string, expected)) return error.InvalidRequest;
    return input;
}

fn tag(input: Json, key: []const u8) Error![]const u8 {
    if (input != .object) return error.InvalidRequest;
    const value = input.object.get(key) orelse return error.InvalidRequest;
    return if (value == .string) value.string else error.InvalidRequest;
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

test {
    _ = @import("request_conformance.zig");
}
