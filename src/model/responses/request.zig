//! OpenAI Responses request projection for API-key and ChatGPT-plan routes.
const std = @import("std");
const canonical = @import("../../canonical.zig");
const json = @import("../../rpc/json.zig");
const route = @import("../route.zig");
const deferred = @import("request_deferred.zig");
const wire = @import("request_wire.zig");

const Allocator = wire.Allocator;
const Error = wire.Error;
const Json = wire.Json;
const Fields = std.json.ObjectMap;
const StringSet = std.StringHashMapUnmanaged(void);

pub const Continuation = wire.Continuation;
pub const supportsDeferred = deferred.supportsDeferred;
pub const output_cap_path = "params.maxTokens";
pub const output_cap_message = "The ChatGPT-subscription backend rejects max_output_tokens, so this route cannot honor params.maxTokens: omit the budget or use an API-key route";

pub fn rejectsOutputCap(value: Json, continuation: Continuation) bool {
    const params = wire.field(value, "params") orelse return false;
    return continuation == .encrypted and wire.field(params, "maxTokens") != null;
}

/// Allocate the body in the caller's request arena. Borrowed strings and schemas
/// continue to reference the admitted request snapshot.
pub fn lower(allocator: Allocator, value: Json, continuation: Continuation, native: bool) Error!Json {
    if (rejectsOutputCap(value, continuation)) return error.InvalidRequest;
    const model = try wire.string(value, "modelId");
    const messages = try wire.array(value, "messages");
    const declarations = try wire.array(value, "tools");
    const params = wire.field(value, "params") orelse return error.InvalidRequest;
    if (params != .object) return error.InvalidRequest;
    if (wire.field(value, "cacheBoundary")) |raw| {
        const n = json.integer(raw) catch return error.InvalidRequest;
        if (n < 0) return error.InvalidRequest;
    }

    var temp = std.heap.ArenaAllocator.init(allocator);
    defer temp.deinit();
    const scratch = temp.allocator();

    var resolution: deferred.Resolution = .{};
    if (try wire.optionalString(value, "toolChoice")) |choice| {
        if (!wire.equal(choice, "none")) return error.InvalidRequest;
        for (declarations) |item| _ = try deferred.Tool.decode(item);
    } else {
        resolution = try deferred.Resolution.resolve(scratch, declarations, messages, native and supportsDeferred(continuation, model));
    }

    var input: std.json.Array = .init(allocator);
    var dropped: StringSet = .empty;
    for (messages) |message| {
        const role = std.meta.stringToEnum(Role, try wire.string(message, "role")) orelse return error.InvalidRequest;
        const parts = try wire.array(message, "content");
        switch (role) {
            .user => try appendUser(allocator, &input, parts),
            .assistant => try appendAssistant(allocator, scratch, &input, &dropped, message, parts, continuation),
            .tool => for (parts) |part| {
                if (!wire.equal(try wire.string(part, "type"), "tool-result")) return error.InvalidRequest;
                const id = try wire.string(part, "toolCallId");
                const content = try wire.string(part, "content");
                const names = try wire.optionalArray(part, "addedToolNames");
                for (names) |name| _ = try wire.text(name);
                if (dropped.contains(id)) continue;
                try input.append(try wire.object(allocator, .{ .type = "function_call_output", .call_id = id, .output = content }));
                try resolution.loadAt(allocator, scratch, &input, id, names);
            },
        }
    }

    var body = (try wire.object(allocator, .{ .model = model, .input = Json{ .array = input }, .stream = Json{ .bool = true } })).object;
    const instructions = try joinSystem(allocator, try wire.array(value, "system"));
    if (instructions.len != 0) try body.put(allocator, "instructions", .{ .string = instructions });
    if (try wire.optionalString(value, "cacheKey")) |key| try body.put(allocator, "prompt_cache_key", .{ .string = key });
    var tools: std.json.Array = .init(allocator);
    try resolution.declare(allocator, &tools);
    try appendServerTools(allocator, scratch, &tools, try wire.optionalArray(value, "serverTools"));
    if (tools.items.len != 0) try body.put(allocator, "tools", .{ .array = tools });
    try appendParams(allocator, &body, params, continuation);
    if (continuation == .encrypted) {
        var include: std.json.Array = .init(allocator);
        try include.append(.{ .string = "reasoning.encrypted_content" });
        try body.put(allocator, "store", .{ .bool = false });
        try body.put(allocator, "include", .{ .array = include });
    }
    return .{ .object = body };
}

const Role = enum { user, assistant, tool };
const Effort = enum { none, minimal, low, medium, high, xhigh, max };

fn appendParams(allocator: Allocator, body: *Fields, params: Json, continuation: Continuation) Error!void {
    const names = .{ .maxTokens = "max_output_tokens", .temperature = "temperature", .topP = "top_p" };
    inline for (@typeInfo(@TypeOf(names)).@"struct".field_names) |name| {
        if (wire.field(params, name)) |knob| {
            if (!wire.finite(knob)) return error.InvalidRequest;
            try body.put(allocator, @field(names, name), knob);
        }
    }
    inline for (.{ "topK", "thinkingBudget" }) |name| {
        if (wire.field(params, name)) |knob| if (!wire.finite(knob)) return error.InvalidRequest;
    }
    for (try wire.optionalArray(params, "stopSequences")) |stop| _ = try wire.text(stop);

    if (try wire.optionalString(params, "reasoningEffort")) |effort| {
        if (std.meta.stringToEnum(Effort, effort) == null) return error.InvalidRequest;
        var reasoning = try wire.object(allocator, .{ .effort = effort });
        if (continuation == .encrypted) try reasoning.object.put(allocator, "summary", .{ .string = "auto" });
        try body.put(allocator, "reasoning", reasoning);
    }
}

fn joinSystem(allocator: Allocator, parts: []const Json) Error![]const u8 {
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(allocator);
    for (parts, 0..) |part, n| {
        if (!wire.equal(try wire.string(part, "type"), "text")) return error.InvalidRequest;
        if (n != 0) try text.append(allocator, '\n');
        try text.appendSlice(allocator, try wire.string(part, "text"));
    }
    return text.toOwnedSlice(allocator);
}

fn appendUser(allocator: Allocator, input: *std.json.Array, parts: []const Json) Error!void {
    var content: std.json.Array = .init(allocator);
    for (parts) |part| {
        if (!wire.equal(try wire.string(part, "type"), "text")) return error.InvalidRequest;
        try content.append(try wire.object(allocator, .{ .type = "input_text", .text = try wire.string(part, "text") }));
    }
    try input.append(try wire.object(allocator, .{ .role = "user", .content = Json{ .array = content } }));
}

const Kind = enum { text, thinking, @"tool-call" };
const Part = union(Kind) {
    text,
    thinking: ?Thinking,
    @"tool-call": Call,
};
const Call = struct { id: []const u8, name: []const u8, arguments: []const u8 };
const Thinking = struct { signature: []const u8, reasoning: ?Reasoning };
const Reasoning = struct {
    type: []const u8,
    id: ?[]const u8 = null,
    summary: ?std.json.Array = null,
    encrypted_content: ?[]const u8 = null,

    fn decode(allocator: Allocator, signature: []const u8) Error!?Reasoning {
        const limits: json.Limits = .{ .max_frame = 64 * 1024 * 1024, .max_depth = 100 };
        json.preflight(allocator, signature, limits) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        const parsed = std.json.parseFromSlice(Json, allocator, signature, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        // The parsed document is a child of the request arena.
        const value = fromValue(parsed.value) catch {
            parsed.deinit();
            return null;
        };
        return value;
    }

    fn fromValue(value: Json) Error!Reasoning {
        const kind = try wire.string(value, "type");
        if (!wire.equal(kind, "reasoning")) return error.InvalidRequest;
        var result: Reasoning = .{
            .type = kind,
            .id = try wire.optionalString(value, "id"),
            .encrypted_content = try wire.optionalString(value, "encrypted_content"),
        };
        if (wire.field(value, "summary")) |summary| {
            if (summary != .array) return error.InvalidRequest;
            result.summary = summary.array;
        }
        return result;
    }

    fn encode(reasoning: Reasoning, allocator: Allocator) Allocator.Error!Json {
        var value = try wire.object(allocator, .{ .type = reasoning.type });
        if (reasoning.id) |id| try value.object.put(allocator, "id", .{ .string = id });
        if (reasoning.summary) |summary| try value.object.put(allocator, "summary", .{ .array = summary });
        if (reasoning.encrypted_content) |content| try value.object.put(allocator, "encrypted_content", .{ .string = content });
        return value;
    }
};

fn appendAssistant(
    allocator: Allocator,
    scratch: Allocator,
    input: *std.json.Array,
    dropped: *StringSet,
    message: Json,
    parts: []const Json,
    continuation: Continuation,
) Error!void {
    const stop = std.meta.stringToEnum(route.StopReason, try wire.string(message, "stopReason")) orelse return error.InvalidRequest;
    const omitted = stop == .aborted or stop == .@"error";
    const truncated = stop == .length or stop == .@"content-filter";
    const ids = try wire.optionalArray(message, "itemIds");
    for (ids) |id| _ = try wire.text(id);
    _ = try wire.optionalString(message, "responseId");

    const replay = try scratch.alloc(Part, parts.len);
    defer scratch.free(replay);
    var reasoning_ids: StringSet = .empty;
    defer reasoning_ids.deinit(scratch);
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(allocator);
    for (parts, replay) |part, *entry| {
        const kind = std.meta.stringToEnum(Kind, try wire.string(part, "type")) orelse return error.InvalidRequest;
        switch (kind) {
            .text => {
                const segment = try wire.string(part, "text");
                if (!omitted) try text.appendSlice(allocator, segment);
                entry.* = .text;
            },
            .thinking => {
                _ = try wire.string(part, "text");
                const signature = try wire.optionalString(part, "signature");
                entry.* = .{ .thinking = null };
                if (omitted) continue;
                if (signature) |raw| {
                    const reasoning = try Reasoning.decode(allocator, raw);
                    const id = if (reasoning) |decoded| decoded.id orelse raw else raw;
                    if (continuation == .stored) try reasoning_ids.put(scratch, id, {});
                    entry.* = .{ .thinking = .{ .signature = raw, .reasoning = reasoning } };
                }
            },
            .@"tool-call" => {
                const id = try wire.string(part, "id");
                if (omitted) {
                    try dropped.put(scratch, id, {});
                } else {
                    _ = dropped.remove(id);
                }
                entry.* = .{ .@"tool-call" = .{
                    .id = id,
                    .name = try wire.string(part, "name"),
                    .arguments = try wire.string(part, "arguments"),
                } };
            },
        }
    }
    if (omitted) return;

    var referenced: StringSet = .empty;
    defer referenced.deinit(scratch);
    if (continuation == .stored) {
        for (ids) |id| {
            if (!reasoning_ids.contains(id.string)) try appendReference(allocator, scratch, input, &referenced, id.string);
        }
    }
    var text_placed = text.items.len == 0;
    for (replay) |entry| switch (entry) {
        .text => {
            if (text_placed) continue;
            const joined = try text.toOwnedSlice(allocator);
            var content: std.json.Array = .init(allocator);
            try content.append(try wire.object(allocator, .{ .type = "output_text", .text = joined }));
            try input.append(try wire.object(allocator, .{ .role = "assistant", .content = Json{ .array = content } }));
            text_placed = true;
        },
        .thinking => |maybe| {
            const part = maybe orelse continue;
            if (part.reasoning) |reasoning| {
                try input.append(try reasoning.encode(allocator));
                if (continuation == .stored) {
                    if (reasoning.id) |id| try referenced.put(scratch, id, {});
                }
            } else if (continuation == .stored) {
                try appendReference(allocator, scratch, input, &referenced, part.signature);
            }
        },
        .@"tool-call" => |call| {
            if (!truncated) try input.append(try wire.object(allocator, .{
                .type = "function_call",
                .call_id = call.id,
                .name = call.name,
                .arguments = call.arguments,
            }));
        },
    };
}

fn appendReference(allocator: Allocator, scratch: Allocator, input: *std.json.Array, seen: *StringSet, id: []const u8) Error!void {
    const entry = try seen.getOrPut(scratch, id);
    if (!entry.found_existing) try input.append(try wire.object(allocator, .{ .type = "item_reference", .id = id }));
}

fn appendServerTools(allocator: Allocator, scratch: Allocator, tools: *std.json.Array, entries: []const Json) Error!void {
    var seen: StringSet = .empty;
    for (entries) |tool| {
        const kind = try wire.string(tool, "type");
        if (!wire.equal(kind, "web_search")) return error.InvalidRequest;
        var entry = try wire.object(allocator, .{ .type = kind });
        if (wire.field(tool, "allowedDomains")) |domains| {
            if (domains != .array) return error.InvalidRequest;
            for (domains.array.items) |domain| if ((try wire.text(domain)).len == 0) return error.InvalidRequest;
            const filters = try wire.object(allocator, .{ .allowed_domains = domains });
            try entry.object.put(allocator, "filters", filters);
        }
        const key = canonical.serialize(scratch, entry) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRequest,
        };
        if (!(try seen.getOrPut(scratch, key)).found_existing) try tools.append(entry);
    }
}

test {
    _ = @import("request_conformance.zig");
}
