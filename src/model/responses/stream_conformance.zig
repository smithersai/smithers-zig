const std = @import("std");
const route = @import("../route.zig");
const stream = @import("stream.zig");
const responses = @import("../openai_responses.zig");

const Events = struct {
    arena: std.heap.ArenaAllocator,
    items: std.ArrayList([]const u8) = .empty,

    fn append(context: ?*anyopaque, value: route.ModelEvent) anyerror!void {
        const events: *Events = @ptrCast(@alignCast(context.?));
        const allocator = events.arena.allocator();
        try events.items.append(allocator, try std.json.Stringify.valueAlloc(allocator, value, .{}));
    }
};

test "Responses settles stored reasoning and final tool output in provider order" {
    const allocator = std.testing.allocator;
    var events: Events = .{ .arena = .init(allocator) };
    defer events.arena.deinit();
    const session = try stream.start(allocator, false);
    defer session.close(session.context, allocator);
    const sink: route.EventSink = .{ .context = &events, .receive = Events.append };
    const initial = [_][]const u8{
        \\{"type":"response.created","response":{"id":"initial","service_tier":"ignored"}}
        ,
        \\{"type":"response.reasoning_summary_text.delta","item_id":"rs_1","delta":"first"}
        ,
        \\{"type":"response.reasoning_summary_text.done","item_id":"rs_1"}
        ,
        \\{"type":"response.reasoning_summary_text.delta","item_id":"rs_1","delta":"second"}
        ,
        \\{"type":"response.output_text.delta","delta":"answer"}
        ,
        \\{"type":"response.output_text.done"}
        ,
        \\{"type":"response.output_item.added","item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup"}}
        ,
    };
    for (initial) |frame| try std.testing.expect((try session.step(allocator, std.testing.io, .standard, frame, sink)) == .more);
    const terminal =
        \\{"type":"response.completed","response":{"id":"final","service_tier":"priority","usage":{"input_tokens":15,"output_tokens":3,"total_tokens":18,"input_tokens_details":{"cached_tokens":7},"output_tokens_details":{"reasoning_tokens":2}},"output":[{"id":"fc_1","type":"function_call","arguments":"{\"key\":1}"}]}}
    ;
    try std.testing.expect((try session.step(allocator, std.testing.io, .standard, terminal, sink)) == .terminal);
    try session.finish.?(session.context, sink);
    const expected = [_][]const u8{
        "{\"type\":\"thinking-start\",\"id\":\"rs_1\",\"signature\":\"rs_1\"}",
        "{\"type\":\"thinking-delta\",\"id\":\"rs_1\",\"text\":\"first\"}",
        "{\"type\":\"thinking-delta\",\"id\":\"rs_1\",\"text\":\"\\n\\nsecond\"}",
        "{\"type\":\"text-start\",\"id\":\"output-0\"}",
        "{\"type\":\"text-delta\",\"id\":\"output-0\",\"text\":\"answer\"}",
        "{\"type\":\"text-end\",\"id\":\"output-0\"}",
        "{\"type\":\"tool-call-start\",\"id\":\"call_1\",\"name\":\"lookup\"}",
        "{\"type\":\"thinking-end\",\"id\":\"rs_1\"}",
        "{\"type\":\"usage\",\"inputTokens\":15,\"outputTokens\":3,\"reasoningTokens\":2,\"cachedInputTokens\":7,\"totalTokens\":18}",
        "{\"type\":\"tool-call-end\",\"id\":\"call_1\",\"arguments\":\"{\\\"key\\\":1}\"}",
        "{\"type\":\"settle\",\"stopReason\":\"tool-calls\",\"responseId\":\"final\",\"servedTier\":\"priority\",\"itemIds\":[\"rs_1\"]}",
    };
    try std.testing.expectEqual(expected.len, events.items.items.len);
    for (expected, events.items.items) |want, got| try std.testing.expectEqualStrings(want, got);
}

test "Responses frames a ChatGPT encrypted item and preserves aborted tool text" {
    const allocator = std.testing.allocator;
    var events: Events = .{ .arena = .init(allocator) };
    defer events.arena.deinit();
    const session = try stream.start(allocator, true);
    defer session.close(session.context, allocator);
    const sink: route.EventSink = .{ .context = &events, .receive = Events.append };
    const frames = [_][]const u8{
        "{\"type\":\"response.reasoning_text.delta\",\"item_id\":\"rs\",\"delta\":\"summary\"}",
        "{\"type\":\"response.output_item.done\",\"item\":{\"id\":\"rs\",\"type\":\"reasoning\",\"encrypted_content\":\"opaque-fixture\",\"summary\":[]}}",
        "{\"type\":\"response.output_item.added\",\"item\":{\"id\":\"call\",\"type\":\"function_call\",\"name\":\"read\"}}",
        "{\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"call\",\"delta\":\"{\\\"key\\\":\"}",
    };
    for (frames) |frame| try std.testing.expect((try session.step(allocator, std.testing.io, .standard, frame, sink)) == .more);
    const terminal = "{\"type\":\"response.incomplete\",\"response\":{\"incomplete_details\":{\"reason\":\"content_filter\"},\"id\":\"r\"}}";
    try std.testing.expect((try session.step(allocator, std.testing.io, .standard, terminal, sink)) == .terminal);
    try session.finish.?(session.context, sink);
    try std.testing.expectEqual(@as(usize, 9), events.items.items.len);
    try std.testing.expectEqualStrings("{\"type\":\"thinking-start\",\"id\":\"rs\"}", events.items.items[0]);
    try std.testing.expectEqualStrings(
        "{\"type\":\"thinking-start\",\"id\":\"rs:encrypted\",\"signature\":\"{\\\"encrypted_content\\\":\\\"opaque-fixture\\\",\\\"id\\\":\\\"rs\\\",\\\"summary\\\":[],\\\"type\\\":\\\"reasoning\\\"}\"}",
        events.items.items[3],
    );
    try std.testing.expectEqualStrings("{\"type\":\"tool-call-end\",\"id\":\"call\",\"arguments\":\"{\\\"key\\\":\"}", events.items.items[7]);
    try std.testing.expectEqualStrings("{\"type\":\"settle\",\"stopReason\":\"content-filter\",\"responseId\":\"r\"}", events.items.items[8]);
}

test "Responses validates every pending call before publishing a completed turn" {
    const allocator = std.testing.allocator;
    var events: Events = .{ .arena = .init(allocator) };
    defer events.arena.deinit();
    const session = try stream.start(allocator, false);
    defer session.close(session.context, allocator);
    const sink: route.EventSink = .{ .context = &events, .receive = Events.append };
    const frames = [_][]const u8{
        "{\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc_a\",\"type\":\"function_call\",\"call_id\":\"a\",\"name\":\"one\",\"arguments\":\"{}\"}}",
        "{\"type\":\"response.output_item.added\",\"item\":{\"id\":\"fc_b\",\"type\":\"function_call\",\"call_id\":\"b\",\"name\":\"two\"}}",
    };
    for (frames) |frame| try std.testing.expect((try session.step(allocator, std.testing.io, .standard, frame, sink)) == .more);
    const terminal = "{\"type\":\"response.completed\",\"response\":{\"id\":\"r\",\"usage\":{\"input_tokens\":1}}}";
    try std.testing.expectError(error.InvalidProviderOutput, session.step(allocator, std.testing.io, .standard, terminal, sink));
    try std.testing.expectEqual(@as(usize, 3), events.items.items.len);
}

test "ChatGPT route refuses an output cap before signing and classifies a timed stream error" {
    const Fixture = struct {
        signs: u8 = 0,
        reads: u8 = 0,
        closes: u8 = 0,
        clocks: u8 = 0,

        fn get(context: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(context.?));
        }
        fn sign(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, prepared: *const route.PreparedRequest) route.RuntimeError![]const route.Header {
            get(context).signs += 1;
            try assertWire(prepared);
            return &.{.{ .name = "authorization", .value = "Bearer synthetic" }};
        }
        fn assertWire(prepared: *const route.PreparedRequest) route.RuntimeError!void {
            if (!std.mem.eql(u8, prepared.url, "https://fixture.invalid/backend-api/codex/responses")) return error.Transport;
            for (prepared.publicHeaders) |header| {
                if (std.mem.eql(u8, header.name, "session-id") and std.mem.eql(u8, header.value, "conversation")) return;
            }
            return error.Transport;
        }
        fn check(_: ?*anyopaque, _: std.Io, _: []const u8, _: []const u8) route.RuntimeError!void {}
        fn send(context: ?*anyopaque, _: std.Io, input: route.Request, _: std.Io.Timeout) route.RuntimeError!route.Response {
            if (input.signed.len != 1) return error.Transport;
            return .{ .context = context, .status = 200, .read = read, .close = close };
        }
        fn read(context: ?*anyopaque, _: std.Io, buffer: []u8, _: std.Io.Timeout) route.RuntimeError!usize {
            const state = get(context);
            state.reads += 1;
            if (state.reads != 1) return error.Transport;
            const frame = "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"type\":\"usage_limit_reached\",\"message\":\"sensitive fixture\",\"resets_in_seconds\":12}}}\n\ndata: trailing input\n\n";
            @memcpy(buffer[0..frame.len], frame);
            return frame.len;
        }
        fn close(context: ?*anyopaque, _: std.Io) void {
            get(context).closes += 1;
        }
        fn now(context: ?*anyopaque, _: std.Io) i64 {
            get(context).clocks += 1;
            return 720_000;
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    var model_route = responses.chatgptRoute(.{
        .auth = .{ .context = &fixture, .sign = Fixture.sign },
        .permission = .{ .context = null, .check = Fixture.check },
        .transport = .{ .context = &fixture, .send = Fixture.send },
    }, "https://fixture.invalid/backend-api");
    model_route.retries.clock.context = &fixture;
    model_route.retries.clock.now = Fixture.now;
    const model = model_route.model();
    var events: Events = .{ .arena = .init(allocator) };
    defer events.arena.deinit();
    const sink: route.EventSink = .{ .context = &events, .receive = Events.append };
    const parse = std.json.parseFromSlice;
    const capped = try parse(std.json.Value, allocator, "{\"modelId\":\"test\",\"messages\":[],\"tools\":[],\"system\":[],\"params\":{\"maxTokens\":10}}", .{});
    defer capped.deinit();
    const rejected = (try model.stream(model.context, allocator, std.testing.io, capped.value, sink, null)).?;
    try std.testing.expectEqualStrings("params.maxTokens", rejected.path.?);
    try std.testing.expectEqual(@as(u8, 0), fixture.signs);
    const input = try parse(std.json.Value, allocator, "{\"modelId\":\"test\",\"messages\":[],\"tools\":[],\"system\":[],\"params\":{},\"cacheKey\":\"conversation\"}", .{});
    defer input.deinit();
    const failed = (try model.stream(model.context, allocator, std.testing.io, input.value, sink, null)).?;
    try std.testing.expectEqual(@TypeOf(failed.code).rate_limited, failed.code);
    try std.testing.expectEqualStrings("usage_limit_reached", failed.providerCode.?);
    try std.testing.expectEqualStrings("OpenAI Responses stream failed", failed.message);
    try std.testing.expectEqual(@as(?u64, 732_000), failed.resetAtEpochMillis);
    try std.testing.expectEqual(@as(?u64, 12_000), failed.retryAfterMillis);
    try std.testing.expectEqual(@as(u8, 1), fixture.signs);
    try std.testing.expectEqual(@as(u8, 1), fixture.reads);
    try std.testing.expectEqual(@as(u8, 1), fixture.closes);
    try std.testing.expect(fixture.clocks > 1);
    try std.testing.expectEqual(@as(usize, 0), events.items.items.len);
}

test "ChatGPT affinity replays a turn token only for its signed account and conversation" {
    const affinity = @import("../affinity.zig");
    const Fixture = struct {
        alternate: bool = false,
        expected: ?[]const u8 = null,
        returned: []const u8 = "turn-a",
        header: route.Header = .{ .name = "X-Codex-Turn-State", .value = "" },
        closes: usize = 0,

        fn sign(context: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: *const route.PreparedRequest) route.RuntimeError![]const route.Header {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            return if (state.alternate)
                &.{.{ .name = "authorization", .value = "Bearer second-fixture" }}
            else
                &.{.{ .name = "Authorization", .value = "Bearer first-fixture" }};
        }
        fn check(_: ?*anyopaque, _: std.Io, _: []const u8, _: []const u8) route.RuntimeError!void {}
        fn send(context: ?*anyopaque, _: std.Io, input: route.Request, _: std.Io.Timeout) route.RuntimeError!route.Response {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            const token = affinity.returned(input.signed, affinity.codex_header);
            if ((token == null) != (state.expected == null)) return error.Transport;
            if (state.expected) |expected| {
                if (!std.mem.eql(u8, expected, token.?)) return error.Transport;
            }
            state.header.value = state.returned;
            return .{ .context = context, .status = 200, .headers = (&state.header)[0..1], .read = read, .close = close };
        }
        fn read(_: ?*anyopaque, _: std.Io, buffer: []u8, _: std.Io.Timeout) route.RuntimeError!usize {
            const frame = "data: {\"type\":\"response.completed\"}\n\n";
            @memcpy(buffer[0..frame.len], frame);
            return frame.len;
        }
        fn close(context: ?*anyopaque, _: std.Io) void {
            const state: *@This() = @ptrCast(@alignCast(context.?));
            state.closes += 1;
        }
    };
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{};
    var memory: affinity.Memory = .{ .allocator = allocator };
    defer memory.deinit();
    var model_route = responses.chatgptRoute(.{
        .auth = .{ .context = &fixture, .sign = Fixture.sign },
        .permission = .{ .context = null, .check = Fixture.check },
        .transport = .{ .context = &fixture, .send = Fixture.send },
        .affinity_store = memory.service(),
    }, "https://fixture.invalid");
    const model = model_route.model();
    var events: Events = .{ .arena = .init(allocator) };
    defer events.arena.deinit();
    const sink: route.EventSink = .{ .context = &events, .receive = Events.append };
    const input = try std.json.parseFromSlice(std.json.Value, allocator, "{\"modelId\":\"fixture\",\"messages\":[],\"tools\":[],\"system\":[],\"params\":{},\"cacheKey\":\"conversation\"}", .{});
    defer input.deinit();
    try std.testing.expect(try model.stream(model.context, allocator, std.testing.io, input.value, sink, null) == null);
    fixture.expected = "turn-a";
    fixture.returned = "turn-a-next";
    try std.testing.expect(try model.stream(model.context, allocator, std.testing.io, input.value, sink, null) == null);
    fixture.alternate = true;
    fixture.expected = null;
    fixture.returned = "turn-b";
    try std.testing.expect(try model.stream(model.context, allocator, std.testing.io, input.value, sink, null) == null);
    fixture.alternate = false;
    fixture.expected = "turn-a-next";
    try std.testing.expect(try model.stream(model.context, allocator, std.testing.io, input.value, sink, null) == null);
    try std.testing.expectEqual(@as(usize, 4), fixture.closes);
    try std.testing.expectEqual(fixture.closes, events.items.items.len);
    model_route.headers = &.{.{ .name = "X-Codex-Turn-State", .value = "caller-supplied" }};
    try std.testing.expectError(error.InvalidRequest, model_route.prepare(allocator, input.value));
}
