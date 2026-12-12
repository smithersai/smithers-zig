//! OpenAI-compatible Chat Completions request and streaming event protocol.
const std = @import("std");
const route = @import("route.zig");
const failure = @import("failure.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

const text_id = "text-0";
const max_calls = 1024;
const max_arguments = 4 * 1024 * 1024;
const Error = route.ProtocolError;

pub const StructuredOutput = struct {
    name: []const u8,
    schema: std.json.ObjectMap,
    strict: bool = true,
};

pub const Options = struct {
    structured_output: ?StructuredOutput = null,

    pub fn protocol(options: *const Options) route.Protocol {
        return .{ .context = @constCast(options), .id = "openai-chat-completions", .lower = lower, .start = start, .classify = classifyError };
    }
};

pub const standard: Options = .{};

fn lower(context: ?*anyopaque, allocator: Allocator, request: Json) Error!Json {
    const options: *const Options = @ptrCast(@alignCast(context.?));
    const model = try requestString(request, "modelId");
    const systems = try requestArray(request, "system");
    const transcript = try requestArray(request, "messages");
    const tools = try requestArray(request, "tools");
    const parameters = field(request, "params") orelse return error.InvalidRequest;
    if (parameters != .object) return error.InvalidRequest;
    const messages = try lowerMessages(allocator, systems, transcript);
    const stream_options = try object(allocator, .{ .include_usage = Json{ .bool = true } });
    var body = (try object(allocator, .{
        .model = model,
        .messages = messages,
        .stream = Json{ .bool = true },
        .stream_options = stream_options,
    })).object;
    const choice = if (field(request, "toolChoice")) |value| try asString(value) else null;
    if (choice) |value| if (!std.mem.eql(u8, value, "none")) return error.InvalidRequest;
    if (choice == null and tools.len != 0) {
        var lowered = try std.json.Array.initCapacity(allocator, tools.len);
        for (tools) |item| {
            const schema = field(item, "parameters") orelse return error.InvalidRequest;
            if (schema != .object) return error.InvalidRequest;
            const tool = try object(allocator, .{
                .name = try requestString(item, "name"),
                .description = try requestString(item, "description"),
                .parameters = schema,
            });
            lowered.appendAssumeCapacity(try object(allocator, .{ .type = "function", .function = tool }));
        }
        try body.put(allocator, "tools", .{ .array = lowered });
    }
    if (options.structured_output) |config| {
        const schema = try object(allocator, .{
            .name = config.name,
            .schema = Json{ .object = config.schema },
            .strict = Json{ .bool = config.strict },
        });
        try body.put(allocator, "response_format", try object(allocator, .{ .type = "json_schema", .json_schema = schema }));
    }
    for ([_][]const u8{ "maxTokens", "temperature", "topP" }, [_][]const u8{ "max_tokens", "temperature", "top_p" }) |from, to| {
        if (field(parameters, from)) |value| {
            if (value != .integer and (value != .float or !std.math.isFinite(value.float))) return error.InvalidRequest;
            try body.put(allocator, to, value);
        }
    }
    if (field(parameters, "reasoningEffort")) |effort| {
        const text = try asString(effort);
        for ([_][]const u8{ "none", "minimal", "low", "medium", "high", "xhigh", "max" }) |name| {
            if (std.mem.eql(u8, name, text)) break;
        } else return error.InvalidRequest;
        try body.put(allocator, "reasoning_effort", effort);
    }
    if (field(parameters, "stopSequences")) |sequences| {
        if (sequences != .array) return error.InvalidRequest;
        for (sequences.array.items) |sequence| _ = try asString(sequence);
        if (sequences.array.items.len != 0) try body.put(allocator, "stop", sequences);
    }
    return .{ .object = body };
}

fn lowerMessages(allocator: Allocator, system: []const Json, transcript: []const Json) Error!Json {
    var messages: std.json.Array = .init(allocator);
    var dropped: std.StringHashMapUnmanaged(void) = .empty;
    defer dropped.deinit(allocator);
    const system_text = try joinedText(allocator, system, "\n", false);
    if (system_text.len != 0) try messages.append(try object(allocator, .{ .role = "system", .content = system_text }));

    for (transcript) |message| {
        const role = try requestString(message, "role");
        const content = try requestArray(message, "content");
        if (std.mem.eql(u8, role, "user")) {
            try messages.append(try object(allocator, .{ .role = role, .content = try joinedText(allocator, content, "", false) }));
            continue;
        }
        if (std.mem.eql(u8, role, "assistant")) {
            const reason_text = try requestString(message, "stopReason");
            const reason = std.meta.stringToEnum(route.StopReason, reason_text) orelse return error.InvalidRequest;
            const omitted = reason == .aborted or reason == .@"error";
            var calls: std.json.Array = .init(allocator);
            for (content) |part| {
                const kind = try requestString(part, "type");
                if (std.mem.eql(u8, kind, "text") or std.mem.eql(u8, kind, "thinking")) {
                    _ = try requestString(part, "text");
                    continue;
                }
                if (!std.mem.eql(u8, kind, "tool-call")) return error.InvalidRequest;
                const id = try requestString(part, "id");
                const name = try requestString(part, "name");
                const arguments = try requestString(part, "arguments");
                if (omitted) {
                    try dropped.put(allocator, id, {});
                    continue;
                }
                _ = dropped.remove(id);
                if (truncated(reason)) continue;
                const function = try object(allocator, .{ .name = name, .arguments = arguments });
                try calls.append(try object(allocator, .{ .id = id, .type = "function", .function = function }));
            }
            if (omitted) continue;
            const text = try joinedText(allocator, content, "", true);
            const tool_count = calls.items.len;
            var lowered = try object(allocator, .{
                .role = role,
                .content = if (tool_count != 0 and text.len == 0) Json.null else Json{ .string = text },
            });
            if (tool_count != 0) try lowered.object.put(allocator, "tool_calls", .{ .array = calls });
            try messages.append(lowered);
            continue;
        }
        if (!std.mem.eql(u8, role, "tool")) return error.InvalidRequest;
        for (content) |part| {
            const kind = try requestString(part, "type");
            if (!std.mem.eql(u8, kind, "tool-result")) return error.InvalidRequest;
            const id = try requestString(part, "toolCallId");
            if (dropped.contains(id)) continue;
            const text = try requestString(part, "content");
            try messages.append(try object(allocator, .{ .role = role, .tool_call_id = id, .content = text }));
        }
    }
    return .{ .array = messages };
}

fn joinedText(allocator: Allocator, parts: []const Json, delimiter: []const u8, assistant: bool) Error![]const u8 {
    var writer = std.Io.Writer.Allocating.init(allocator);
    defer writer.deinit();
    var begun = false;
    for (parts) |part| {
        const kind = try requestString(part, "type");
        if (!std.mem.eql(u8, kind, "text")) {
            if (!assistant) return error.InvalidRequest;
            continue;
        }
        if (begun) writer.writer.writeAll(delimiter) catch return error.OutOfMemory;
        writer.writer.writeAll(try requestString(part, "text")) catch return error.OutOfMemory;
        begun = true;
    }
    return writer.toOwnedSlice();
}

fn object(allocator: Allocator, fields: anytype) Allocator.Error!Json {
    var result: std.json.ObjectMap = .empty;
    errdefer result.deinit(allocator);
    inline for (@typeInfo(@TypeOf(fields)).@"struct".field_names) |name| {
        const value = @field(fields, name);
        try result.put(allocator, name, if (@TypeOf(value) == Json) value else Json{ .string = value });
    }
    return .{ .object = result };
}

fn field(value: Json, name: []const u8) ?Json {
    return if (value == .object) value.object.get(name) else null;
}

fn asString(value: Json) Error![]const u8 {
    if (value != .string) return error.InvalidRequest;
    return value.string;
}

fn requestString(value: Json, name: []const u8) Error![]const u8 {
    return asString(field(value, name) orelse return error.InvalidRequest);
}

fn requestArray(value: Json, name: []const u8) Error![]const Json {
    const array = field(value, name) orelse return error.InvalidRequest;
    return if (array == .array) array.array.items else error.InvalidRequest;
}

const Chunk = struct {
    id: ?[]const u8 = null,
    service_tier: ?[]const u8 = null,
    choices: []const Choice = &.{},
    usage: ?ChunkUsage = null,
    @"error": ?Json = null,
};

const Choice = struct {
    index: ?f64 = null,
    delta: Delta = .{},
    finish_reason: ?[]const u8 = null,
};

const Delta = struct {
    role: ?[]const u8 = null,
    content: ?[]const u8 = null,
    tool_calls: ?[]const ToolDelta = null,
};

const ToolDelta = struct {
    index: ?f64 = null,
    id: ?[]const u8 = null,
    function: Function = .{},

    const Function = struct {
        name: ?[]const u8 = null,
        arguments: ?[]const u8 = null,
    };
};

const ChunkUsage = struct {
    prompt_tokens: ?f64 = null,
    completion_tokens: ?f64 = null,
    total_tokens: ?f64 = null,
    prompt_tokens_details: ?struct { cached_tokens: ?f64 = null } = null,
    cost: ?f64 = null,

    fn event(usage: ChunkUsage) route.ModelEvent {
        return .{ .usage = .{
            .inputTokens = usage.prompt_tokens,
            .outputTokens = usage.completion_tokens,
            .totalTokens = usage.total_tokens,
            .cachedInputTokens = if (usage.prompt_tokens_details) |details| details.cached_tokens else null,
            .costUsd = usage.cost,
        } };
    }
};

const Call = struct {
    index: u32,
    id: []u8,
    arguments: std.ArrayList(u8) = .empty,

    fn lessThan(_: void, lhs: Call, rhs: Call) bool {
        return lhs.index < rhs.index;
    }
};

const State = struct {
    allocator: Allocator,
    calls: std.ArrayList(Call) = .empty,
    response_id: ?[]u8 = null,
    served_tier: ?[]u8 = null,
    usage: ?ChunkUsage = null,
    text_open: bool = false,
    settled: bool = false,

    fn close(context: ?*anyopaque, allocator: Allocator) void {
        const state: *State = @ptrCast(@alignCast(context.?));
        state.clearCalls();
        state.calls.deinit(state.allocator);
        if (state.response_id) |text| state.allocator.free(text);
        if (state.served_tier) |text| state.allocator.free(text);
        allocator.destroy(state);
    }

    fn clearCalls(state: *State) void {
        for (state.calls.items) |*call| {
            state.allocator.free(call.id);
            call.arguments.deinit(state.allocator);
        }
        state.calls.clearRetainingCapacity();
    }

    fn replace(state: *State, slot: *?[]u8, value: []const u8) Allocator.Error!void {
        const text = try state.allocator.dupe(u8, value);
        if (slot.*) |prior| state.allocator.free(prior);
        slot.* = text;
    }

    fn step(context: ?*anyopaque, allocator: Allocator, bytes: []const u8, sink: route.EventSink) anyerror!route.Step {
        const state: *State = @ptrCast(@alignCast(context.?));
        const parsed = std.json.parseFromSlice(Chunk, allocator, bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidProviderOutput,
        };
        defer parsed.deinit();
        const chunk = parsed.value;
        if (chunk.@"error") |err| return try streamError(allocator, err);
        if (state.settled or chunk.choices.len == 0) {
            if (chunk.usage) |usage| {
                if (state.settled and chunk.choices.len == 0) sink.terminalFrame();
                try sink.receive(sink.context, usage.event());
                if (state.settled and chunk.choices.len == 0) return .terminal;
            }
            return .more;
        }

        const choice = chunk.choices[0];
        if (choice.finish_reason != null and chunk.usage != null) sink.terminalFrame();
        var events: std.ArrayList(route.ModelEvent) = .empty;
        defer events.deinit(allocator);
        if (chunk.id) |id| try state.replace(&state.response_id, id);
        if (chunk.service_tier) |tier| try state.replace(&state.served_tier, tier);
        if (chunk.usage) |usage| state.usage = usage;
        if (choice.delta.content) |text| {
            if (text.len != 0) {
                if (!state.text_open) try events.append(allocator, .{ .@"text-start" = .{ .id = text_id } });
                state.text_open = true;
                try events.append(allocator, .{ .@"text-delta" = .{ .id = text_id, .text = text } });
            }
        }
        for (choice.delta.tool_calls orelse &.{}) |call| try state.stepTool(allocator, call, &events);
        var done = false;
        if (choice.finish_reason) |reason_text| {
            var reason = stopReason(reason_text);
            const cut_short = truncated(reason);
            // Completed calls close in provider index order. Partial history
            // uses their original open order, as the upstream tool accumulator does.
            if (!cut_short) std.mem.sortUnstable(Call, state.calls.items, {}, Call.lessThan);
            for (state.calls.items) |call| {
                const arguments = if (!cut_short and call.arguments.items.len == 0) "{}" else call.arguments.items;
                if (!cut_short) try requireArguments(allocator, arguments);
                try events.append(allocator, .{ .@"tool-call-end" = .{ .id = call.id, .arguments = arguments } });
            }
            if (reason == .stop and state.calls.items.len != 0) reason = .@"tool-calls";
            if (state.text_open) try events.append(allocator, .{ .@"text-end" = .{ .id = text_id } });
            if (state.usage) |usage| try events.append(allocator, usage.event());
            try events.append(allocator, .{ .settle = .{
                .stopReason = reason,
                .responseId = state.response_id,
                .servedTier = state.served_tier,
            } });
            done = true;
        }
        for (events.items) |event| try sink.receive(sink.context, event);
        if (done) {
            state.settled = true;
            state.clearCalls();
            if (chunk.usage != null) return .terminal;
        }
        return .more;
    }

    fn stepTool(state: *State, allocator: Allocator, tool: ToolDelta, events: *std.ArrayList(route.ModelEvent)) Error!void {
        const index = try state.toolIndex(tool);
        for (state.calls.items) |*call| {
            if (call.index != index) continue;
            return state.addArguments(allocator, call, tool.function.arguments, events);
        }
        if (state.calls.items.len >= max_calls) return error.InvalidProviderOutput;
        const name = tool.function.name orelse return error.InvalidProviderOutput;
        const id = if (tool.id) |value| try state.allocator.dupe(u8, value) else try std.fmt.allocPrint(state.allocator, "tool-{d}", .{index});
        var owns_id = true;
        errdefer if (owns_id) state.allocator.free(id);
        try state.calls.append(state.allocator, .{ .id = id, .index = index });
        owns_id = false;
        try events.append(allocator, .{ .@"tool-call-start" = .{ .id = id, .name = name } });
        return state.addArguments(allocator, &state.calls.items[state.calls.items.len - 1], tool.function.arguments, events);
    }

    fn addArguments(state: *State, allocator: Allocator, call: *Call, fragment: ?[]const u8, events: *std.ArrayList(route.ModelEvent)) Error!void {
        const text = fragment orelse return;
        if (text.len == 0) return;
        if (text.len > max_arguments - call.arguments.items.len) return error.InvalidProviderOutput;
        try call.arguments.appendSlice(state.allocator, text);
        try events.append(allocator, .{ .@"tool-call-delta" = .{ .id = call.id, .arguments = text } });
    }

    fn toolIndex(state: *const State, tool: ToolDelta) Error!u32 {
        if (tool.id) |id| {
            for (state.calls.items) |call| if (std.mem.eql(u8, call.id, id)) return call.index;
        }
        if (tool.index) |number| {
            if (!std.math.isFinite(number) or number < 0 or number >= std.math.maxInt(u32) or @trunc(number) != number)
                return error.InvalidProviderOutput;
            const index: u32 = @intFromFloat(number);
            for (state.calls.items) |call| {
                if (call.index == index and tool.id != null) break;
            } else return index;
        }
        var next: u32 = 0;
        for (state.calls.items) |call| next = @max(next, call.index +| 1);
        if (next == std.math.maxInt(u32)) return error.InvalidProviderOutput;
        return next;
    }

    fn finish(context: ?*anyopaque, sink: route.EventSink) anyerror!void {
        const state: *State = @ptrCast(@alignCast(context.?));
        for (state.calls.items) |call|
            try sink.receive(sink.context, .{ .@"tool-call-end" = .{ .id = call.id, .arguments = call.arguments.items } });
        state.clearCalls();
    }
};

fn start(_: ?*anyopaque, allocator: Allocator, _: Json) Error!route.ProtocolSession {
    const state = try allocator.create(State);
    state.* = .{ .allocator = allocator };
    return .{ .context = state, .on_frame = .{ .pure = State.step }, .finish = State.finish, .close = State.close };
}

fn stopReason(reason: []const u8) route.StopReason {
    if (std.mem.eql(u8, reason, "stop")) return .stop;
    if (std.mem.eql(u8, reason, "length")) return .length;
    if (std.mem.eql(u8, reason, "tool_calls")) return .@"tool-calls";
    if (std.mem.eql(u8, reason, "content_filter")) return .@"content-filter";
    return .unknown;
}

fn truncated(reason: route.StopReason) bool {
    return reason == .length or reason == .@"content-filter";
}

fn requireArguments(allocator: Allocator, text: []const u8) Error!void {
    const result = std.json.parseFromSlice(Json, allocator, text, .{
        .duplicate_field_behavior = .use_last,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidProviderOutput,
    };
    defer result.deinit();
    if (result.value != .object) return error.InvalidProviderOutput;
}

fn providerCode(value: Json, buffer: *[32]u8) ?[]const u8 {
    const code = field(value, "code") orelse return null;
    return switch (code) {
        .string => code.string,
        .integer => std.fmt.bufPrint(buffer, "{d}", .{code.integer}) catch |err| switch (err) {
            error.NoSpaceLeft => null,
        },
        else => null,
    };
}

fn streamError(allocator: Allocator, provider: Json) Error!route.Step {
    if (provider != .object and provider != .string) return error.InvalidProviderOutput;
    const message = if (provider == .string) provider.string else getText(provider, "message") orelse "";
    var buffer: [32]u8 = undefined;
    const code = providerCode(provider, &buffer);
    const numeric: ?u16 = if (code) |field_text| numericStatus(field_text) else null;
    return .{ .failure = .{
        .code = try failure.classifyHttpStatus(allocator, numeric, code, message, .provider),
        .message = "Chat Completions stream reported an error",
    } };
}

fn numericStatus(text: []const u8) ?u16 {
    const code = std.fmt.parseInt(u16, text, 10) catch |err| switch (err) {
        error.InvalidCharacter, error.Overflow => return null,
    };
    return if (code >= 400 and code <= 599) code else null;
}

fn getText(value: Json, name: []const u8) ?[]const u8 {
    const entry = field(value, name) orelse return null;
    return if (entry == .string) entry.string else null;
}

fn classifyError(_: ?*anyopaque, allocator: Allocator, status: u16, body: []const u8) Allocator.Error!failure.ModelErrorCode {
    const parsed = std.json.parseFromSlice(
        Json,
        allocator,
        body,
        .{},
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return failure.classifyHttpStatus(allocator, status, null, "", .provider),
    };
    defer parsed.deinit();
    var value = parsed.value;
    if (value == .array) {
        const entries = value.array.items;
        value = if (entries.len == 0) .null else entries[0];
        for (entries) |entry| if (field(entry, "error") != null) {
            value = entry;
            break;
        };
    }
    if (field(value, "error")) |nested| {
        if (nested == .object) value = nested;
    }
    return failure.classifyHttpStatus(allocator, status, getText(value, "code") orelse getText(value, "type"), getText(value, "message") orelse "", .provider);
}

test "Chat Completions lowers deterministic messages and omits forbidden or aborted calls" {
    const canonical = @import("../canonical.zig");
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const request = try std.json.parseFromSliceLeaky(Json, scratch,
        \\{"modelId":"fixture","system":[{"type":"text","text":"first"},{"type":"text","text":"second"}],
        \\ "messages":[
        \\ {"role":"user","content":[{"type":"text","text":"hel"},{"type":"text","text":"lo"}]},
        \\ {"role":"assistant","stopReason":"aborted","content":[{"type":"tool-call","id":"dropped","name":"lookup","arguments":"{"}]},
        \\ {"role":"tool","content":[{"type":"tool-result","toolCallId":"dropped","content":"ignored"}]},
        \\ {"role":"assistant","stopReason":"tool-calls","content":[{"type":"tool-call","id":"stored","name":"lookup","arguments":"{}"}]},
        \\ {"role":"tool","content":[{"type":"tool-result","toolCallId":"stored","content":"done"}]}
        \\ ],"tools":[{"name":"lookup","description":"look up a value","parameters":{}}],"toolChoice":"none",
        \\ "params":{"maxTokens":25,"reasoningEffort":"low","stopSequences":[]}}
    , .{});
    const protocol = standard.protocol();
    const body = try protocol.lower(protocol.context, scratch, request);
    const bytes = try canonical.serialize(scratch, body);
    try std.testing.expectEqualStrings(
        \\{"max_tokens":25,"messages":[{"content":"first\nsecond","role":"system"},{"content":"hello","role":"user"},{"content":null,"role":"assistant","tool_calls":[{"function":{"arguments":"{}","name":"lookup"},"id":"stored","type":"function"}]},{"content":"done","role":"tool","tool_call_id":"stored"}],"model":"fixture","reasoning_effort":"low","stream":true,"stream_options":{"include_usage":true}}
    , bytes);
}

test "Chat Completions streams parallel tool calls with duplicate provider indices and trailing usage" {
    const Capture = struct {
        index: usize = 0,

        fn receive(context: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const expected: []const std.meta.Tag(route.ModelEvent) = &.{
                .@"text-start",      .@"text-delta",    .@"tool-call-start", .@"tool-call-delta", .@"tool-call-start", .@"tool-call-delta",
                .@"tool-call-delta", .@"tool-call-end", .@"tool-call-end",   .@"text-end",        .settle,             .usage,
            };
            try std.testing.expect(self.index < expected.len);
            try std.testing.expectEqual(expected[self.index], std.meta.activeTag(event));
            switch (self.index) {
                7 => try std.testing.expectEqualStrings("{\"x\":1}", event.@"tool-call-end".arguments.?),
                8 => try std.testing.expectEqualStrings("second", event.@"tool-call-end".id),
                10 => {
                    try std.testing.expectEqual(route.StopReason.@"tool-calls", event.settle.stopReason);
                    try std.testing.expectEqualStrings("response", event.settle.responseId.?);
                },
                11 => try std.testing.expectEqual(@as(?f64, 5), event.usage.totalTokens),
                else => {},
            }
            self.index += 1;
        }
    };
    const allocator = std.testing.allocator;
    const session = try start(null, allocator, .null);
    defer session.close(session.context, allocator);
    var capture: Capture = .{};
    const sink: route.EventSink = .{ .context = &capture, .receive = Capture.receive };
    const first =
        \\{"id":"response","choices":[{"delta":{"content":"think","tool_calls":[
        \\ {"id":"first","index":0,"function":{"name":"lookup","arguments":"{\"x\":"}},
        \\ {"id":"second","index":0,"function":{"name":"lookup","arguments":"{}"}}]}}]}
    ;
    try std.testing.expect((try session.step(allocator, std.testing.io, .standard, first, sink)) == .more);
    const second =
        \\{"choices":[{"delta":{"tool_calls":[{"id":"first","index":0,"function":{"arguments":"1}"}}]},"finish_reason":"stop"}]}
    ;
    try std.testing.expect((try session.step(allocator, std.testing.io, .standard, second, sink)) == .more);
    try std.testing.expect((try session.step(allocator, std.testing.io, .standard, "{\"choices\":[],\"usage\":{\"total_tokens\":5}}", sink)) == .terminal);
    try std.testing.expectEqual(@as(usize, 12), capture.index);
}

test "Chat Completions refuses malformed live arguments but preserves truncated history" {
    const Capture = struct {
        closed: usize = 0,
        settled: usize = 0,

        fn receive(context: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            switch (event) {
                .@"tool-call-end" => |call| {
                    try std.testing.expectEqualStrings("{", call.arguments.?);
                    self.closed += 1;
                },
                .settle => |settle| {
                    try std.testing.expectEqual(route.StopReason.length, settle.stopReason);
                    self.settled += 1;
                },
                else => {},
            }
        }
    };
    const allocator = std.testing.allocator;
    var capture: Capture = .{};
    const sink: route.EventSink = .{ .context = &capture, .receive = Capture.receive };
    const invalid = try start(null, allocator, .null);
    defer invalid.close(invalid.context, allocator);
    const open = "{\"choices\":[{\"delta\":{\"tool_calls\":[{\"id\":\"call\",\"index\":0,\"function\":{\"name\":\"lookup\",\"arguments\":\"{\"}}]}}]}";
    _ = try invalid.step(allocator, std.testing.io, .standard, open, sink);
    try std.testing.expectError(error.InvalidProviderOutput, invalid.step(allocator, std.testing.io, .standard, "{\"choices\":[{\"finish_reason\":\"tool_calls\"}]}", sink));
    try std.testing.expectEqual(@as(usize, 0), capture.closed);

    const partial = try start(null, allocator, .null);
    defer partial.close(partial.context, allocator);
    _ = try partial.step(allocator, std.testing.io, .standard, open, sink);
    _ = try partial.step(allocator, std.testing.io, .standard, "{\"choices\":[{\"finish_reason\":\"length\"}]}", sink);
    try std.testing.expectEqual(@as(usize, 1), capture.closed);
    try std.testing.expectEqual(@as(usize, 1), capture.settled);
    const rejected = try partial.step(allocator, std.testing.io, .standard, "{\"error\":{\"code\":429,\"message\":\"slow down\"}}", sink);
    try std.testing.expectEqual(failure.ModelErrorCode.rate_limited, rejected.failure.code);
}
