const std = @import("std");
const anthropic = @import("../anthropic.zig");
const json = @import("../../rpc/json.zig");
const route = @import("../route.zig");

test "Anthropic lowers signed thinking, tool boundaries, model budget and stable cache prefix" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const input =
        \\{"modelId":"claude-opus-4-6","system":[{"type":"text","text":"fixture policy"}],"cacheBoundary":3,
        \\ "messages":[{"role":"user","content":[{"type":"text","text":"first"}]},
        \\  {"role":"assistant","stopReason":"tool-calls","content":[{"type":"thinking","text":"private","signature":"redacted:fixture-token"},
        \\    {"type":"thinking","text":"unsigned"},{"type":"tool-call","id":"read-1","name":"echo","arguments":"{\"value\":7}"}]},
        \\  {"role":"tool","content":[{"type":"tool-result","toolCallId":"read-1","content":"fixture response"}]},
        \\  {"role":"user","content":[{"type":"text","text":"unstable"}]}],
        \\ "tools":[{"name":"echo","description":"Fixture tool","parameters":{"type":"object"}}],"params":{"reasoningEffort":"xhigh"}}
    ;
    var parsed = try json.parse(allocator, input, .{});
    defer parsed.deinit();
    const protocol = anthropic.standard.protocol();
    const body = (try protocol.lower(protocol.context, allocator, parsed.value)).object;
    try std.testing.expectEqual(@as(i64, 128_000), body.get("max_tokens").?.integer);
    try std.testing.expectEqualStrings("high", body.get("output_config").?.object.get("effort").?.string);
    try std.testing.expectEqualStrings("adaptive", body.get("thinking").?.object.get("type").?.string);
    try std.testing.expect(body.get("system").?.array.items[0].object.contains("cache_control"));
    try std.testing.expect(body.get("tools").?.array.items[0].object.contains("input_schema"));
    const messages = body.get("messages").?.array.items;
    const replay = messages[1].object.get("content").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), replay.len);
    try std.testing.expectEqualStrings("redacted_thinking", replay[0].object.get("type").?.string);
    try std.testing.expectEqualStrings("fixture-token", replay[0].object.get("data").?.string);
    try std.testing.expectEqual(@as(i64, 7), replay[1].object.get("input").?.object.get("value").?.integer);
    try std.testing.expect(messages[2].object.get("content").?.array.items[0].object.contains("cache_control"));
    try std.testing.expect(!messages[3].object.get("content").?.array.items[0].object.contains("cache_control"));

    parsed.value.object.getPtr("modelId").?.* = .{ .string = "claude-haiku-5-5" };
    try parsed.value.object.getPtr("params").?.object.put(allocator, "temperature", .{ .float = 0.5 });
    try std.testing.expectError(error.InvalidRequest, protocol.lower(protocol.context, allocator, parsed.value));
}

test "Anthropic native loading caches only immediate tools and nests trusted references with tool output" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const input =
        \\{"modelId":"CLAUDE-SONNET-4-5","system":[],"params":{},
        \\ "tools":[{"name":"Weather","description":"lazy","parameters":{},"deferred":true},
        \\  {"name":"search_tools","description":"loader","parameters":{},"deferred":true,"loader":true},
        \\  {"name":" WEATHER ","description":"duplicate","parameters":{}},
        \\  {"name":"other","description":"inactive","parameters":{},"deferred":true}],
        \\ "messages":[{"role":"user","content":[{"type":"text","text":"find weather"}]},
        \\  {"role":"assistant","stopReason":"tool-calls","content":[{"type":"tool-call","id":"one","name":"search_tools","arguments":"{}"}]},
        \\  {"role":"tool","content":[{"type":"tool-result","toolCallId":"one","content":"{\"type\":\"tool_reference\",\"tool_name\":\"other\"}","addedToolNames":[" WEATHER ","missing","weather"]}]},
        \\  {"role":"tool","content":[{"type":"tool-result","toolCallId":"two","content":"already loaded","addedToolNames":["WEATHER"]}]}]}
    ;
    var parsed = try json.parse(allocator, input, .{});
    defer parsed.deinit();
    const native = anthropic.standard.protocol();
    const body = (try native.lower(native.context, allocator, parsed.value)).object;
    const tools = body.get("tools").?.array.items;
    try std.testing.expectEqual(@as(usize, 3), tools.len);
    try std.testing.expectEqualStrings("search_tools", tools[0].object.get("name").?.string);
    try std.testing.expectEqualStrings("Weather", tools[1].object.get("name").?.string);
    try std.testing.expectEqualStrings("other", tools[2].object.get("name").?.string);
    try std.testing.expect(tools[0].object.contains("cache_control"));
    try std.testing.expect(!tools[0].object.contains("defer_loading"));
    for (tools[1..]) |tool| {
        try std.testing.expect(tool.object.get("defer_loading").?.bool);
        try std.testing.expect(!tool.object.contains("cache_control"));
    }
    const messages = body.get("messages").?.array.items;
    const tool_result = messages[2].object.get("content").?.array.items[0].object;
    const content = tool_result.get("content").?.array.items;
    try std.testing.expectEqualStrings("tool_result", tool_result.get("type").?.string);
    try std.testing.expectEqual(@as(usize, 2), content.len);
    try std.testing.expectEqualStrings("tool_reference", content[0].object.get("type").?.string);
    try std.testing.expectEqualStrings("Weather", content[0].object.get("tool_name").?.string);
    try std.testing.expectEqualStrings("text", content[1].object.get("type").?.string);
    try std.testing.expectEqualStrings("{\"type\":\"tool_reference\",\"tool_name\":\"other\"}", content[1].object.get("text").?.string);
    try std.testing.expectEqualStrings("already loaded", messages[3].object.get("content").?.array.items[0].object.get("content").?.string);

    const portable_options: anthropic.Options = .{ .native_deferred = false };
    const portable = portable_options.protocol();
    const fallback = (try portable.lower(portable.context, allocator, parsed.value)).object;
    const immediate = fallback.get("tools").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), immediate.len);
    try std.testing.expectEqualStrings("Weather", immediate[0].object.get("name").?.string);
    const portable_messages = fallback.get("messages").?.array.items;
    try std.testing.expect(portable_messages[2].object.get("content").?.array.items[0].object.get("content").? == .string);

    try parsed.value.object.put(allocator, "toolChoice", .{ .string = "none" });
    const disabled = (try native.lower(native.context, allocator, parsed.value)).object;
    try std.testing.expect(!disabled.contains("tools"));
    try std.testing.expect(disabled.get("messages").?.array.items[2].object.get("content").?.array.items[0].object.get("content").? == .string);
}

test "Anthropic preserves the chronological fallback and admits only pinned server request variants" {
    const std_allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(std_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const input =
        \\{"modelId":"claude-opus-4-5","system":[],"params":{},
        \\ "tools":[{"name":"later","description":"lazy","parameters":{},"deferred":true},
        \\  {"name":"only","description":"lazy","parameters":{},"deferred":true}],
        \\ "messages":[],"serverTools":[{"type":"web_search","allowedDomains":["fixture.invalid"]}]}
    ;
    var parsed = try json.parse(allocator, input, .{});
    defer parsed.deinit();
    const native = anthropic.standard.protocol();
    try std.testing.expect(anthropic.supportsDeferred("CLAUDE-OPUS-4-5-20251101"));
    try std.testing.expect(anthropic.supportsDeferred("claude-fable-5-1"));
    try std.testing.expect(!anthropic.supportsDeferred("claude-sonnet-5"));
    try std.testing.expect(!anthropic.supportsDeferred("claude-opus-5-1"));
    const initial = (try native.lower(native.context, allocator, parsed.value)).object;
    try std.testing.expectEqual(@as(usize, 0), initial.get("messages").?.array.items.len);
    const initial_tools = initial.get("tools").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), initial_tools.len);
    try std.testing.expect(!initial_tools[0].object.contains("defer_loading"));
    try std.testing.expect(initial_tools[1].object.contains("cache_control"));
    try std.testing.expect(!initial.contains("serverTools"));

    const messages =
        \\[{"role":"user","content":[{"type":"text","text":"fixture"}]},
        \\ {"role":"assistant","stopReason":"tool-calls","content":[{"type":"tool-call","id":"one","name":"later","arguments":"{}"}]},
        \\ {"role":"tool","content":[{"type":"tool-result","toolCallId":"one","content":"result","addedToolNames":["later"]}]}]
    ;
    var history = try json.parse(allocator, messages, .{});
    defer history.deinit();
    try parsed.value.object.put(allocator, "messages", history.value);
    const continued = (try native.lower(native.context, allocator, parsed.value)).object;
    const continued_tools = continued.get("tools").?.array.items;
    try std.testing.expectEqualStrings("later", continued_tools[0].object.get("name").?.string);
    try std.testing.expect(!continued_tools[0].object.contains("defer_loading"));
    try std.testing.expect(continued_tools[1].object.get("defer_loading").?.bool);
    try std.testing.expect(continued.get("messages").?.array.items[2].object.get("content").?.array.items[0].object.get("content").? == .string);

    try parsed.value.object.put(allocator, "modelId", .{ .string = "claude-haiku" });
    const unsupported = (try native.lower(native.context, allocator, parsed.value)).object;
    try std.testing.expectEqual(@as(usize, 1), unsupported.get("tools").?.array.items.len);
    const server = &parsed.value.object.getPtr("serverTools").?.array.items[0].object;
    try server.put(allocator, "type", .{ .string = "unsupported_fixture" });
    try std.testing.expectError(error.InvalidRequest, native.lower(native.context, allocator, parsed.value));
}

test "Anthropic waits for thinking signatures and settles billed usage and truncated tool evidence" {
    const Fixture = struct {
        events: std.Io.Writer.Allocating,

        fn receive(context: ?*anyopaque, value: route.ModelEvent) !void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            try std.json.Stringify.value(value, .{}, &fixture.events.writer);
            try fixture.events.writer.writeByte('\n');
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{ .events = .init(allocator) };
    defer fixture.events.deinit();
    const protocol = anthropic.standard.protocol();
    const session = try protocol.start(protocol.context, allocator, .null);
    defer session.close(session.context, allocator);
    const sink: route.EventSink = .{ .context = &fixture, .receive = Fixture.receive };
    const initial = [_][]const u8{
        "{\"type\":\"message_start\",\"message\":{\"id\":\"synthetic-call\",\"usage\":{\"input_tokens\":7,\"cache_creation_input_tokens\":3,\"cache_read_input_tokens\":5}}}",
        "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"signature\":\"\",\"thinking\":\"initial\"}}",
        "{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\" reasoning\"}}",
    };
    for (initial) |frame| try std.testing.expect((try session.step(allocator, std.testing.io, .standard, frame, sink)) == .more);
    try std.testing.expect(std.mem.indexOf(u8, fixture.events.written(), "thinking-start") == null);
    const rest = [_][]const u8{
        "{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"signed\"}}",
        "{\"type\":\"content_block_stop\",\"index\":0}",
        "{\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"echo\",\"id\":\"fixture-tool\"}}",
        "{\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\"}}",
        "{\"type\":\"content_block_stop\",\"index\":1}",
        "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":4,\"service_tier\":\"standard\"}}",
    };
    for (rest) |frame| try std.testing.expect((try session.step(allocator, std.testing.io, .standard, frame, sink)) == .more);
    try std.testing.expect((try session.step(allocator, std.testing.io, .standard, "{\"type\":\"message_stop\"}", sink)) == .terminal);
    const length = fixture.events.written().len;
    try session.finish.?(session.context, sink);
    try std.testing.expectEqual(length, fixture.events.written().len);
    const text = fixture.events.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "\"signature\":\"signed\"").? < std.mem.indexOf(u8, text, "\"text\":\"initial\"").?);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"inputTokens\":15") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"totalTokens\":19") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"type\":\"tool-call-end\",\"id\":\"fixture-tool\",\"arguments\":\"{\"") != null);
    try std.testing.expect(std.mem.endsWith(u8, text, "{\"type\":\"settle\",\"stopReason\":\"length\",\"responseId\":\"synthetic-call\",\"servedTier\":\"standard\"}\n"));
}

test "Anthropic rejects incomplete live calls and classifies model overload and spend caps" {
    const Fixture = struct {
        fn receive(_: ?*anyopaque, _: route.ModelEvent) !void {}
    };
    const allocator = std.testing.allocator;
    const protocol = anthropic.standard.protocol();
    const session = try protocol.start(protocol.context, allocator, .null);
    defer session.close(session.context, allocator);
    const sink: route.EventSink = .{ .context = null, .receive = Fixture.receive };
    const frames = [_][]const u8{
        "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"echo\",\"id\":\"fixture\"}}",
        "{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"[1]\"}}",
        "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}",
    };
    for (frames) |frame| try std.testing.expect((try session.step(allocator, std.testing.io, .standard, frame, sink)) == .more);
    try std.testing.expectError(error.InvalidProviderOutput, session.step(allocator, std.testing.io, .standard, "{\"type\":\"message_stop\"}", sink));
    try std.testing.expectEqual(.rate_limited, try protocol.classify.?(protocol.context, allocator, 529, "{\"error\":{\"type\":\"overloaded_error\"}}"));
    try std.testing.expectEqual(.quota_exceeded, try protocol.classify.?(protocol.context, allocator, 429, "{\"error\":{\"details\":{\"error_code\":\"enforced_spend_limit_reached\"}}}"));
    const quota = try protocol.classify_detail.?(protocol.context, allocator, 429, "{\"error\":{\"message\":\"Regain access on 1970-01-02 at 00:01 UTC\",\"details\":{\"error_code\":\"enforced_spend_limit_reached\"}}}", 0);
    try std.testing.expectEqual(@as(?u64, 86_460_000), quota.reset_at_ms);
    try std.testing.expectEqual(.account, quota.quota_scope.?);
    const fallback = try protocol.classify_detail.?(protocol.context, allocator, 429, "{\"error\":{\"message\":\"Regain access on 1970-02-30 at 00:01 UTC\",\"details\":{\"error_code\":\"enforced_spend_limit_reached\"}}}", 0);
    try std.testing.expectEqual(@as(?u64, 2_678_400_000), fallback.reset_at_ms);
}

test "Anthropic server-managed stream blocks cannot become caller-owned tool events" {
    const Fixture = struct {
        events: std.Io.Writer.Allocating,

        fn receive(context: ?*anyopaque, value: route.ModelEvent) !void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            try std.json.Stringify.value(value, .{}, &fixture.events.writer);
            try fixture.events.writer.writeByte('\n');
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{ .events = .init(allocator) };
    defer fixture.events.deinit();
    const protocol = anthropic.standard.protocol();
    const session = try protocol.start(protocol.context, allocator, .null);
    defer session.close(session.context, allocator);
    const sink: route.EventSink = .{ .context = &fixture, .receive = Fixture.receive };
    const frames = [_][]const u8{
        "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"srv_fixture\",\"name\":\"web_search\"}}",
        "{\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"caller_fixture\",\"name\":\"echo\"}}",
        "{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"opaque evidence\"}}",
        "{\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}",
        "{\"type\":\"content_block_stop\",\"index\":0}",
        "{\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"web_search_tool_result\",\"tool_use_id\":\"srv_fixture\",\"content\":[{\"type\":\"fixture\"}]}}",
        "{\"type\":\"content_block_stop\",\"index\":2}",
        "{\"type\":\"content_block_stop\",\"index\":1}",
        "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"pause_turn\"}}",
    };
    for (frames) |frame| try std.testing.expect((try session.step(allocator, std.testing.io, .standard, frame, sink)) == .more);
    try std.testing.expect((try session.step(allocator, std.testing.io, .standard, "{\"type\":\"message_stop\"}", sink)) == .terminal);
    try std.testing.expectEqualStrings(
        "{\"type\":\"tool-call-start\",\"id\":\"caller_fixture\",\"name\":\"echo\"}\n" ++
            "{\"type\":\"tool-call-delta\",\"id\":\"caller_fixture\",\"arguments\":\"{}\"}\n" ++
            "{\"type\":\"tool-call-end\",\"id\":\"caller_fixture\",\"arguments\":\"{}\"}\n" ++
            "{\"type\":\"settle\",\"stopReason\":\"stop\"}\n",
        fixture.events.written(),
    );

    const collided = try protocol.start(protocol.context, allocator, .null);
    defer collided.close(collided.context, allocator);
    try std.testing.expect((try collided.step(allocator, std.testing.io, .standard, frames[0], sink)) == .more);
    try std.testing.expectError(error.InvalidProviderOutput, collided.step(allocator, std.testing.io, .standard, "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"caller_collision\",\"name\":\"echo\"}}", sink));
    try std.testing.expect(std.mem.indexOf(u8, fixture.events.written(), "caller_collision") == null);
}

test "native model route delivers Anthropic SSE through injected access, signing, and transport" {
    const Fixture = struct {
        approved: bool = false,
        received: bool = false,
        closed: bool = false,
        read_count: usize = 0,

        fn check(context: ?*anyopaque, _: std.Io, _: []const u8, url: []const u8) route.RuntimeError!void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Transport));
            if (!std.mem.eql(u8, url, "https://provider.invalid/v1/messages")) return error.PermissionDenied;
            fixture.approved = true;
        }

        fn sign(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, prepared: *const route.PreparedRequest) route.RuntimeError![]const route.Header {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Transport));
            if (!fixture.approved or !std.mem.eql(u8, prepared.protocolId, "anthropic-messages") or
                std.mem.indexOf(u8, prepared.body, "\"max_tokens\":4096") == null or
                std.mem.indexOf(u8, prepared.body, "\"defer_loading\":true") == null) return error.Transport;
            return &.{.{ .name = "x-api-key", .value = "synthetic-anthropic-fixture" }};
        }

        fn send(context: ?*anyopaque, _: std.Io, input: route.Request, _: std.Io.Timeout) route.RuntimeError!route.Response {
            if (input.signed.len != 1 or !std.mem.eql(u8, input.signed[0].value, "synthetic-anthropic-fixture")) return error.Transport;
            return .{ .context = context, .status = 200, .read = read, .close = close };
        }

        fn read(context: ?*anyopaque, _: std.Io, bytes: []u8, _: std.Io.Timeout) route.RuntimeError!usize {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.Transport));
            fixture.read_count += 1;
            const wire = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"fixture\"}}\n\n" ++
                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n" ++ "data: unreachable trailing content\n\n";
            if (fixture.read_count > 1 or bytes.len < wire.len) return error.Transport;
            @memcpy(bytes[0..wire.len], wire);
            return wire.len;
        }

        fn close(context: ?*anyopaque, _: std.Io) void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return));
            fixture.closed = true;
        }

        fn receive(context: ?*anyopaque, event: route.ModelEvent) !void {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.FixtureMissing));
            try std.testing.expect(event == .settle);
            try std.testing.expectEqualStrings("fixture", event.settle.responseId.?);
            fixture.received = true;
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    var proxy: route.Route = .{
        .provider_name = "anthropic",
        .id = "anthropic-fixture",
        .protocol = anthropic.standard.protocol(),
        .endpoint_options = .{ .url = "https://provider.invalid/v1/messages" },
        .permission = .{ .context = &fixture, .check = Fixture.check },
        .auth = .{ .context = &fixture, .sign = Fixture.sign },
        .transport = .{ .context = &fixture, .send = Fixture.send },
    };
    const request =
        \\{"modelId":"claude-sonnet-4-5","system":[],"params":{},
        \\ "tools":[{"name":"search_tools","description":"fixture loader","parameters":{},"loader":true},
        \\  {"name":"echo","description":"fixture echo","parameters":{},"deferred":true}],
        \\ "messages":[{"role":"user","content":[{"type":"text","text":"fixture"}]}]}
    ;
    var input = try json.parse(allocator, request, .{});
    defer input.deinit();
    const model = proxy.model();
    const refusal = try model.stream(model.context, allocator, std.testing.io, input.value, .{ .context = &fixture, .receive = Fixture.receive }, null);
    try std.testing.expect(refusal == null and fixture.received and fixture.closed);
    try std.testing.expectEqual(@as(usize, 1), fixture.read_count);
}
