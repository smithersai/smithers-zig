const std = @import("std");
const request = @import("request.zig");

test "model request codec preserves pinned field order, nested JSON enumeration and optional undefined keys" {
    const allocator = std.testing.allocator;
    const input = "\xef\xbb\xbf" ++
        \\{"unknown":"strip","params":{"reasoningEffort":"xhigh","topK":2,"topP":null,"temperature":0.25},"tools":[{"deferred":true,"loader":null,"parameters":{"z":"\ud800","2":2,"a":{},"1":1},"description":"Tool","name":"echo","extra":1}],"messages":[{"content":[{"text":"hello","type":"text","unknown":false}],"role":"user"},{"content":[{"text":"think","type":"thinking","signature":null},{"name":"echo","arguments":"{ }","id":"c1","type":"tool-call"}],"itemIds":["rs_1"],"responseId":null,"stopReason":"tool-calls","role":"assistant"},{"role":"tool","content":[{"addedToolNames":["next"],"content":"result","type":"tool-result","toolCallId":"c1"}]}],"system":[{"text":"sys","type":"text"}],"serverTools":[{"allowedDomains":["example.invalid"],"type":"web_search"}],"cacheBoundary":9007199254740991,"cacheKey":null,"toolChoice":"none","modelId":"example"}
    ;
    const expected =
        \\{"modelId":"example","system":[{"type":"text","text":"sys"}],"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]},{"role":"assistant","content":[{"type":"thinking","text":"think","signature":null},{"type":"tool-call","id":"c1","name":"echo","arguments":"{ }"}],"stopReason":"tool-calls","responseId":null,"itemIds":["rs_1"]},{"role":"tool","content":[{"type":"tool-result","toolCallId":"c1","content":"result","addedToolNames":["next"]}]}],"tools":[{"name":"echo","description":"Tool","parameters":{"1":1,"2":2,"z":"\ud800","a":{}},"deferred":true,"loader":null}],"params":{"temperature":0.25,"topP":null,"topK":2,"reasoningEffort":"xhigh"},"toolChoice":"none","cacheKey":null,"cacheBoundary":9007199254740991,"serverTools":[{"type":"web_search","allowedDomains":["example.invalid"]}]}
    ;
    const wire = try request.read(allocator, input, input.len, .wire);
    defer wire.deinit();
    const body = try request.encode(allocator, wire.value, expected.len);
    defer allocator.free(body);
    try std.testing.expectEqualStrings(expected, body);
    try std.testing.expectError(error.RequestTooLarge, request.encode(allocator, wire.value, expected.len - 1));

    const model = try request.read(allocator, input, input.len, .model);
    defer model.deinit();
    try std.testing.expect(!model.value.object.contains("cacheKey"));
    try std.testing.expect(!model.value.object.get("params").?.object.contains("topP"));
    const assistant = model.value.object.get("messages").?.array.items[1].object;
    try std.testing.expect(!assistant.contains("responseId"));
    try std.testing.expect(!assistant.get("content").?.array.items[0].object.contains("signature"));
    const tool = model.value.object.get("tools").?.array.items[0].object;
    try std.testing.expect(!tool.contains("loader"));
    try std.testing.expectEqualStrings("\xed\xa0\x80", tool.get("parameters").?.object.get("z").?.string);
}

test "model request enforces message roles, finite parameters, exact tool kinds and raw byte admission" {
    const allocator = std.testing.allocator;
    const base = "{\"modelId\":\"fixture\",\"system\":[],\"messages\":[],\"tools\":[],\"params\":{}";
    const cases = [_][]const u8{
        "{}",
        base ++ ",\"cacheBoundary\":9007199254740992}",
        base ++ ",\"cacheBoundary\":-1}",
        base ++ ",\"cacheBoundary\":1.25}",
        base ++ ",\"toolChoice\":\"auto\"}",
        base ++ ",\"serverTools\":[{\"type\":\"web_search\",\"allowedDomains\":null}]}",
        base ++ ",\"serverTools\":[{\"type\":\"web_search\",\"allowedDomains\":[\"\"]}]}",
        base ++ ",\"serverTools\":[{\"type\":\"caller-tool\"}]}",
        base ++ ",\"params\":{\"topP\":1e400}}",
        base ++ ",\"params\":{\"reasoningEffort\":\"very_high\"}}",
        base ++ ",\"tools\":[{\"name\":\"t\",\"description\":\"\",\"parameters\":[]}]}",
        base ++ ",\"tools\":[{\"name\":\"t\",\"description\":\"\",\"parameters\":{\"v\":1e400}}]}",
        base ++ ",\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"thinking\",\"text\":\"no\"}]}]}",
        base ++ ",\"messages\":[{\"role\":\"assistant\",\"content\":[],\"stopReason\":\"provider-only\"}]}",
        base ++ ",\"messages\":[{\"role\":\"tool\",\"content\":[{\"type\":\"tool-result\",\"toolCallId\":\"c\",\"content\":\"ok\"}]}]}",
        base ++ ",\"system\":[{\"type\":\"text\",\"text\":\"\xff\"}]}",
    };
    for (cases) |fixture| try std.testing.expectError(error.InvalidRequest, request.read(allocator, fixture, fixture.len, .model));
    try std.testing.expectError(error.RequestTooLarge, request.read(allocator, base ++ "}", base.len, .model));
    const valid = try request.read(allocator, base ++ ",\"modelId\":\"\",\"cacheBoundary\":1e2}", 1000, .model);
    defer valid.deinit();
    try std.testing.expectEqualStrings("", valid.value.object.get("modelId").?.string);
    const encoded = try request.encode(allocator, valid.value, 1000);
    defer allocator.free(encoded);
    try std.testing.expectEqualStrings("{\"modelId\":\"\",\"system\":[],\"messages\":[],\"tools\":[],\"params\":{},\"cacheBoundary\":100}", encoded);
}

test "model request releases interrupted allocation paths for its parse and encode arenas" {
    const Fixture = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const decoded = try request.read(allocator,
                \\{"params":{},"modelId":"m","system":[{"text":"\ud800 terse","type":"text"}],"messages":[],"tools":[{"name":"n","description":"d","parameters":{"x":[{},true]}}]}
            , request.default_max_body_bytes, .wire);
            defer decoded.deinit();
            const encoded = try request.encode(allocator, decoded.value, request.default_max_body_bytes);
            defer allocator.free(encoded);
            try std.testing.expect(std.mem.find(u8, encoded, "\\ud800 terse") != null);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.run, .{});
}
