//! Synthetic transcripts for the pinned Google compatibility deployment.
const std = @import("std");
const gemini = @import("../gemini.zig");
const chat = @import("../openai_chat.zig");
const route = @import("../route.zig");
const retry = @import("../retry.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const expected_url = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions";
const model_id = "gemini-3-flash-preview";
const request_text =
    \\{"modelId":"gemini-3-flash-preview",
    \\"system":[{"type":"text","text":"Answer with one lowercase word and no punctuation."}],
    \\"messages":[{"role":"user","content":[{"type":"text","text":"What colour is a clear midday sky? Answer with one word."}]}],
    \\"tools":[],"params":{"maxTokens":4096,"temperature":0}}
;
const wire_text =
    \\{"max_tokens":4096,"messages":[{"content":"Answer with one lowercase word and no punctuation.","role":"system"},{"content":"What colour is a clear midday sky? Answer with one word.","role":"user"}],"model":"gemini-3-flash-preview","stream":true,"stream_options":{"include_usage":true},"temperature":0}
;

const Fixture = struct {
    status: u16 = 200,
    bytes: []const u8 = "",
    next_byte: usize = 0,
    checks: usize = 0,
    signs: usize = 0,
    sends: usize = 0,
    closes: usize = 0,
    deny: bool = false,
    response_headers: []const route.Header = &.{},
    request_body: ?[]const u8 = wire_text,

    fn services(fixture: *Fixture) gemini.Services {
        return .{
            .permission = .{ .context = fixture, .check = permission },
            .auth = .{ .context = fixture, .sign = sign },
            .transport = .{ .context = fixture, .send = send },
        };
    }

    fn permission(context: ?*anyopaque, _: Io, model: []const u8, url: []const u8) route.RuntimeError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        fixture.checks += 1;
        if (fixture.deny or !std.mem.eql(u8, model, model_id) or !std.mem.eql(u8, url, expected_url))
            return error.PermissionDenied;
    }

    fn sign(context: ?*anyopaque, _: Allocator, _: Io, prepared: *const route.PreparedRequest) route.RuntimeError![]const route.Header {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.Transport));
        if (fixture.checks != 1 or !std.mem.eql(u8, prepared.url, expected_url)) return error.Transport;
        for (prepared.publicHeaders) |header| if (std.ascii.eqlIgnoreCase(header.name, "authorization")) return error.Transport;
        fixture.signs += 1;
        return &.{.{ .name = "authorization", .value = "Bearer fixture-only" }};
    }

    fn send(context: ?*anyopaque, _: Io, request: route.Request, _: Io.Timeout) route.RuntimeError!route.Response {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.Transport));
        if (fixture.signs != 1 or request.signed.len != 1 or request.public.method != .POST or
            !std.ascii.eqlIgnoreCase("authorization", request.signed[0].name) or
            !std.mem.eql(u8, "Bearer fixture-only", request.signed[0].value)) return error.Transport;
        if (fixture.request_body) |expected| {
            if (!std.mem.eql(u8, expected, request.public.body)) return error.Transport;
        }
        fixture.sends += 1;
        fixture.next_byte = 0;
        return .{ .context = fixture, .status = fixture.status, .headers = fixture.response_headers, .read = read, .close = close };
    }

    fn read(context: ?*anyopaque, _: Io, destination: []u8, _: Io.Timeout) route.RuntimeError!usize {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.Transport));
        const left = fixture.bytes[fixture.next_byte..];
        const count = @min(7, destination.len, left.len);
        @memcpy(destination[0..count], left[0..count]);
        fixture.next_byte += count;
        return count;
    }

    fn close(context: ?*anyopaque, _: Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return));
        fixture.closes += 1;
    }

    fn noEvent(_: ?*anyopaque, _: route.ModelEvent) anyerror!void {
        return error.UnexpectedModelEvent;
    }

    fn clock(_: ?*anyopaque, _: Io) i64 {
        return 100;
    }

    fn sleep(_: ?*anyopaque, _: Io, _: u32) Io.Cancelable!void {
        return error.Canceled;
    }

    fn entropy(_: ?*anyopaque, _: Io) f64 {
        return 0;
    }

    const policy: retry.Policy = .{
        .max_retries = 0,
        .clock = .{ .context = null, .now = clock, .sleep = sleep, .random = entropy },
    };
};

test "Gemini prepares the pinned credential-free chat identity and body" {
    var fixture: Fixture = .{};
    var configured = gemini.make(fixture.services(), .{});
    const allocator = std.testing.allocator;
    const input = try std.json.parseFromSlice(std.json.Value, allocator, request_text, .{});
    defer input.deinit();
    var prepared = try configured.prepare(allocator, input.value);
    defer prepared.deinit();
    try std.testing.expectEqualStrings("gemini", prepared.routeId);
    try std.testing.expectEqualStrings("gcp.gemini", configured.model().provider_name);
    try std.testing.expectEqualStrings("openai-chat-completions", prepared.protocolId);
    try std.testing.expectEqualStrings(expected_url, prepared.url);
    try std.testing.expectEqualStrings(wire_text, prepared.body);
    try std.testing.expectEqual(@as(usize, 1), prepared.publicHeaders.len);
    try std.testing.expectEqualStrings("content-type", prepared.publicHeaders[0].name);
    try std.testing.expectEqual(@as(usize, 0), fixture.checks + fixture.signs + fixture.sends);

    for ([_][]const u8{
        "http://generativelanguage.googleapis.com/v1beta/openai",
        "https://example.test/v1beta/openai?key=inert",
        "https://user@example.test/v1beta/openai",
    }) |base_url| {
        const invalid = gemini.make(fixture.services(), .{ .base_url = base_url });
        try std.testing.expectError(error.InvalidRequest, invalid.prepare(allocator, input.value));
    }

    fixture.deny = true;
    const model = configured.model();
    try std.testing.expectError(error.PermissionDenied, model.stream(model.context, allocator, std.testing.io, input.value, .{ .context = null, .receive = Fixture.noEvent }, null));
    try std.testing.expectEqual(@as(usize, 1), fixture.checks);
    try std.testing.expectEqual(@as(usize, 0), fixture.signs + fixture.sends);
}

test "Gemini signs an admitted request and streams a short completion with usage" {
    const Collector = struct {
        phase: usize = 0,
        settles: usize = 0,
        input_tokens: ?f64 = null,
        output_tokens: ?f64 = null,

        fn receive(context: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            switch (event) {
                .@"text-start" => {
                    try std.testing.expectEqual(@as(usize, 0), state.phase);
                    state.phase = 1;
                },
                .@"text-delta" => |delta| {
                    try std.testing.expectEqual(@as(usize, 1), state.phase);
                    try std.testing.expectEqualStrings("blue", delta.text);
                    state.phase = 2;
                },
                .@"text-end" => {
                    try std.testing.expectEqual(@as(usize, 2), state.phase);
                    state.phase = 3;
                },
                .settle => |settle| {
                    try std.testing.expectEqual(@as(usize, 3), state.phase);
                    try std.testing.expectEqual(.stop, settle.stopReason);
                    try std.testing.expectEqualStrings("gemini-text", settle.responseId.?);
                    state.settles += 1;
                },
                .usage => |usage| {
                    state.input_tokens = usage.inputTokens;
                    state.output_tokens = usage.outputTokens;
                },
                else => return error.UnexpectedModelEvent,
            }
        }
    };
    var fixture: Fixture = .{ .bytes = "data: {\"id\":\"gemini-text\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"blue\"}}]}\r\n\r\n" ++
        "data: {\"id\":\"gemini-text\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\r\n\r\n" ++
        "data: {\"id\":\"gemini-text\",\"choices\":[],\"usage\":{\"prompt_tokens\":25,\"completion_tokens\":1,\"total_tokens\":26}}\r\n\r\n" ++
        "data: [DONE]\r\n\r\n" };
    var configured = gemini.make(fixture.services(), .{});
    configured.retries = Fixture.policy;
    const alloc = std.testing.allocator;
    const input = try std.json.parseFromSlice(std.json.Value, alloc, request_text, .{});
    defer input.deinit();
    var collected: Collector = .{};
    const model = configured.model();
    const result = try model.stream(model.context, alloc, std.testing.io, input.value, .{ .context = &collected, .receive = Collector.receive }, null);
    try std.testing.expect(result == null);
    try std.testing.expectEqual(@as(usize, 1), collected.settles);
    try std.testing.expectEqual(@as(?f64, 25), collected.input_tokens);
    try std.testing.expectEqual(@as(?f64, 1), collected.output_tokens);
    try std.testing.expectEqual(@as(usize, 1), fixture.sends);
    try std.testing.expectEqual(fixture.sends, fixture.closes);
}

test "Gemini reassembles streamed tool arguments through the shared protocol session" {
    const Collection = struct {
        argument_deltas: usize = 0,
        completed: bool = false,
        settles: usize = 0,

        fn receive(context: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const collection: *@This() = @ptrCast(@alignCast(context.?));
            switch (event) {
                .@"tool-call-start" => |call| {
                    try std.testing.expectEqualStrings("tool_weather", call.id);
                    try std.testing.expectEqualStrings("get_weather", call.name);
                },
                .@"tool-call-delta" => |delta| {
                    try std.testing.expectEqualStrings("tool_weather", delta.id);
                    collection.argument_deltas += 1;
                },
                .@"tool-call-end" => |call| {
                    try std.testing.expectEqualStrings("tool_weather", call.id);
                    try std.testing.expectEqualStrings("{\"city\":\"Paris\"}", call.arguments.?);
                    collection.completed = true;
                },
                .settle => |settle| {
                    try std.testing.expectEqual(.@"tool-calls", settle.stopReason);
                    collection.settles += 1;
                },
                else => return error.UnexpectedModelEvent,
            }
        }
    };
    const text =
        \\{"modelId":"gemini-3-flash-preview","system":[],"messages":[{"role":"user","content":[{"type":"text","text":"What is the weather in Paris? Use the tool."}]}],
        \\"tools":[{"name":"get_weather","description":"Get the current weather for a city","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}],
        \\"params":{"maxTokens":4096,"temperature":0}}
    ;
    const lowered =
        \\{"max_tokens":4096,"messages":[{"content":"What is the weather in Paris? Use the tool.","role":"user"}],"model":"gemini-3-flash-preview","stream":true,"stream_options":{"include_usage":true},"temperature":0,"tools":[{"function":{"description":"Get the current weather for a city","name":"get_weather","parameters":{"properties":{"city":{"type":"string"}},"required":["city"],"type":"object"}},"type":"function"}]}
    ;
    var fixture: Fixture = .{ .request_body = lowered, .bytes = "data: {\"id\":\"gemini-tool\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tool_weather\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n" ++
        "data: {\"id\":\"gemini-tool\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"Paris\\\"}\"}}]}}]}\n\n" ++
        "data: {\"id\":\"gemini-tool\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" ++
        "data: [DONE]\n\n" };
    var configured = gemini.make(fixture.services(), .{});
    configured.retries = Fixture.policy;
    const alloc = std.testing.allocator;
    const input = try std.json.parseFromSlice(std.json.Value, alloc, text, .{});
    defer input.deinit();
    var collected: Collection = .{};
    const model = configured.model();
    const result = try model.stream(model.context, alloc, std.testing.io, input.value, .{ .context = &collected, .receive = Collection.receive }, null);
    try std.testing.expect(result == null);
    try std.testing.expectEqual(@as(usize, 2), collected.argument_deltas);
    try std.testing.expect(collected.completed);
    try std.testing.expectEqual(@as(usize, 1), collected.settles);
    try std.testing.expectEqual(@as(usize, 1), fixture.closes);
}

test "Gemini classifies the Google array error envelope without retaining its prose" {
    var fixture: Fixture = .{
        .status = 400,
        .bytes = "[{\"ignored\":true},{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"Maximum context length exceeded for fixture-only diagnostic.\"}}]",
        .response_headers = &.{.{ .name = "retry-after", .value = "1.5" }},
    };
    var configured = gemini.make(fixture.services(), .{});
    configured.retries = Fixture.policy;
    const alloc = std.testing.allocator;
    const input = try std.json.parseFromSlice(std.json.Value, alloc, request_text, .{});
    defer input.deinit();
    const model = configured.model();
    const result = (try model.stream(model.context, alloc, std.testing.io, input.value, .{ .context = null, .receive = Fixture.noEvent }, null)).?;
    try std.testing.expectEqual(.context_overflow, result.code);
    try std.testing.expectEqual(@as(?u16, 400), result.httpStatus);
    try std.testing.expectEqual(@as(?f64, 1500), result.retryAfterMillis);
    try std.testing.expectEqual(@as(?f64, 1600), result.resetAtEpochMillis);
    try std.testing.expectEqualStrings("Provider request failed", result.message);
    try std.testing.expectEqual(@as(usize, 1), fixture.closes);
}

test "compatibility presets preserve example paths and accept caller-owned chat configuration" {
    var fixture: Fixture = .{};
    const alloc = std.testing.allocator;
    const input = try std.json.parseFromSlice(std.json.Value, alloc, request_text, .{});
    defer input.deinit();
    const schema = try std.json.parseFromSlice(std.json.Value, alloc, "{\"type\":\"object\"}", .{});
    defer schema.deinit();
    const structured: chat.Options = .{ .structured_output = .{ .name = "answer", .schema = schema.value.object } };
    const cerebras = gemini.compatible(.cerebras, fixture.services(), .{ .chat = &structured });
    var prepared = try cerebras.prepare(alloc, input.value);
    defer prepared.deinit();
    try std.testing.expectEqualStrings("https://api.cerebras.ai/v1/chat/completions", prepared.url);
    try std.testing.expectEqualStrings("cerebras", prepared.routeId);
    try std.testing.expect(std.mem.find(u8, prepared.body, "\"response_format\":{\"json_schema\":{\"name\":\"answer\"") != null);

    const ollama = gemini.compatible(.ollama, fixture.services(), .{});
    var local = try ollama.prepare(alloc, input.value);
    defer local.deinit();
    try std.testing.expectEqualStrings("http://localhost:11434/v1/chat/completions", local.url);
    try std.testing.expectEqualStrings(wire_text, local.body);
}
