//! Synthetic conformance checks drawn from the pinned Responses adapter.
const std = @import("std");
const canonical = @import("../../canonical.zig");
const request = @import("request.zig");
const wire = @import("request_wire.zig");

test "Responses request matches the pinned prepared-body fixture" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fixture =
        \\{"modelId":"golden-model","system":[{"type":"text","text":"Be terse."}],
        \\"messages":[{"role":"user","content":[{"type":"text","text":"What is the weather in Paris?"}]},
        \\{"role":"assistant","stopReason":"tool-calls","content":[{"type":"tool-call","id":"call_1","name":"weather","arguments":"{\"city\":\"Paris\"}"}]},
        \\{"role":"tool","content":[{"type":"tool-result","toolCallId":"call_1","content":"Sunny","addedToolNames":[]}]}],
        \\"tools":[{"name":"weather","description":"Current weather for a city","parameters":{"properties":{"city":{"type":"string"}},"type":"object"}}],
        \\"params":{"maxTokens":2048,"temperature":0.2,"topP":0.9,"topK":12,"reasoningEffort":"medium","stopSequences":["stop"],"thinkingBudget":128}}
    ;
    const value = try std.json.parseFromSliceLeaky(wire.Json, alloc, fixture, .{});
    const body = try request.lower(alloc, value, .stored, true);
    const expected =
        \\{"input":[{"content":[{"text":"What is the weather in Paris?","type":"input_text"}],"role":"user"},{"arguments":"{\"city\":\"Paris\"}","call_id":"call_1","name":"weather","type":"function_call"},{"call_id":"call_1","output":"Sunny","type":"function_call_output"}],"instructions":"Be terse.","max_output_tokens":2048,"model":"golden-model","reasoning":{"effort":"medium"},"stream":true,"temperature":0.2,"tools":[{"description":"Current weather for a city","name":"weather","parameters":{"properties":{"city":{"type":"string"}},"type":"object"},"type":"function"}],"top_p":0.9}
    ;
    try std.testing.expectEqualStrings(expected, try canonical.serialize(alloc, body));
}

test "Responses reasoning replays in order with distinct stored and encrypted continuations" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fixture =
        \\{"modelId":"gpt-6-sol","system":[],"tools":[],"cacheKey":"conversation","params":{"reasoningEffort":"max"},
        \\"messages":[{"role":"assistant","stopReason":"stop","responseId":"resp_ignored","itemIds":["rs_saved","rs_saved","rs_encrypted"],
        \\"content":[{"type":"thinking","text":"reasoning","signature":"{\"type\":\"reasoning\",\"id\":\"rs_encrypted\",\"encrypted_content\":\"inert\",\"summary\":[{\"text\":\"short\"}],\"ignored\":true}"},
        \\{"type":"text","text":"one"},{"type":"thinking","text":"other","signature":"rs_legacy"},{"type":"text","text":" two"},
        \\{"type":"thinking","text":"unsigned"},{"type":"thinking","text":"legacy duplicate","signature":"rs_legacy"}]}]}
    ;
    const value = try std.json.parseFromSliceLeaky(wire.Json, alloc, fixture, .{});
    const stored = try request.lower(alloc, value, .stored, false);
    const encrypted = try request.lower(alloc, value, .encrypted, false);
    const stored_expected =
        \\{"input":[{"id":"rs_saved","type":"item_reference"},{"encrypted_content":"inert","id":"rs_encrypted","summary":[{"text":"short"}],"type":"reasoning"},{"content":[{"text":"one two","type":"output_text"}],"role":"assistant"},{"id":"rs_legacy","type":"item_reference"}],"model":"gpt-6-sol","prompt_cache_key":"conversation","reasoning":{"effort":"max"},"stream":true}
    ;
    const encrypted_expected =
        \\{"include":["reasoning.encrypted_content"],"input":[{"encrypted_content":"inert","id":"rs_encrypted","summary":[{"text":"short"}],"type":"reasoning"},{"content":[{"text":"one two","type":"output_text"}],"role":"assistant"}],"model":"gpt-6-sol","prompt_cache_key":"conversation","reasoning":{"effort":"max","summary":"auto"},"store":false,"stream":true}
    ;
    try std.testing.expectEqualStrings(stored_expected, try canonical.serialize(alloc, stored));
    try std.testing.expectEqualStrings(encrypted_expected, try canonical.serialize(alloc, encrypted));
}

test "Responses deferred search follows activation chronology and separate route allowlists" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fixture =
        \\{"modelId":"GPT-5.4","system":[],"params":{},"tools":[
        \\{"name":"load_tools","description":"Find a tool","parameters":{},"deferred":true,"loader":true},
        \\{"name":"read_file","description":"Read a fixture","parameters":{},"deferred":true},
        \\{"name":" READ_FILE ","description":"Duplicate","parameters":{}},
        \\{"name":"unused","description":"Unused tool","parameters":{},"deferred":true}],
        \\"messages":[{"role":"assistant","stopReason":"tool-calls","content":[{"type":"tool-call","id":"call_loader","name":"load_tools","arguments":"{}"}]},
        \\{"role":"tool","content":[{"type":"tool-result","toolCallId":"call_loader","content":"Loaded","addedToolNames":[" READ_FILE ","unknown","read_file"]}]},
        \\{"role":"tool","content":[{"type":"tool-result","toolCallId":"next","content":"Already loaded","addedToolNames":["read_file"]}]}]}
    ;
    const value = try std.json.parseFromSliceLeaky(wire.Json, alloc, fixture, .{});
    try std.testing.expect(request.supportsDeferred(.stored, "GPT-5.4"));
    try std.testing.expect(!request.supportsDeferred(.encrypted, "GPT-5.4"));
    try std.testing.expect(request.supportsDeferred(.encrypted, "gpt-6-luna"));
    try std.testing.expect(!request.supportsDeferred(.stored, "gpt-999"));
    const body = try request.lower(alloc, value, .stored, true);
    const input = try wire.array(body, "input");
    try std.testing.expectEqual(@as(usize, 5), input.len);
    try std.testing.expectEqualStrings("tool_search_call", try wire.string(input[2], "type"));
    try std.testing.expectEqualStrings("pi_tool_load_dm2dwtfpjn6h", try wire.string(input[2], "call_id"));
    try std.testing.expectEqualStrings("{\"limit\":1,\"query\":\"read_file\"}", try canonical.serialize(alloc, input[2].object.get("arguments").?));
    try std.testing.expectEqualStrings("tool_search_output", try wire.string(input[3], "type"));
    const loaded = try wire.array(input[3], "tools");
    try std.testing.expectEqual(@as(usize, 1), loaded.len);
    try std.testing.expect(try wire.flag(loaded[0], "defer_loading"));
    try std.testing.expectEqual(@as(usize, 1), (try wire.array(body, "tools")).len);

    const fallback = try request.lower(alloc, value, .encrypted, true);
    const immediate = try wire.array(fallback, "tools");
    try std.testing.expectEqual(@as(usize, 1), immediate.len);
    try std.testing.expectEqualStrings("read_file", try wire.string(immediate[0], "name"));
    try std.testing.expectEqual(@as(usize, 3), (try wire.array(fallback, "input")).len);
}

test "Responses preserves provider-run tool scope when the request forbids declared tools" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fixture =
        \\{"modelId":"gpt-6-luna","system":[{"type":"text","text":"first"},{"type":"text","text":"second"}],
        \\"toolChoice":"none","params":{},"tools":[{"name":"hidden","description":"Hidden","parameters":{}}],
        \\"serverTools":[{"type":"web_search","allowedDomains":["example.test"]},{"allowedDomains":["example.test"],"type":"web_search"},{"type":"web_search"}],
        \\"messages":[{"role":"tool","content":[{"type":"tool-result","toolCallId":"earlier","content":"ok","addedToolNames":["hidden"]}]}]}
    ;
    const value = try std.json.parseFromSliceLeaky(wire.Json, alloc, fixture, .{});
    const body = try request.lower(alloc, value, .stored, true);
    try std.testing.expectEqualStrings("first\nsecond", try wire.string(body, "instructions"));
    try std.testing.expectEqual(@as(usize, 1), (try wire.array(body, "input")).len);
    try std.testing.expectEqualStrings("[{\"filters\":{\"allowed_domains\":[\"example.test\"]},\"type\":\"web_search\"},{\"type\":\"web_search\"}]", try canonical.serialize(alloc, body.object.get("tools").?));
}

test "Responses retains valid reuse of a dropped call and suppresses truncated calls" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fixture =
        \\{"modelId":"fixture","system":[],"tools":[],"params":{"maxTokens":0},"messages":[
        \\{"role":"assistant","stopReason":"aborted","content":[{"type":"tool-call","id":"same","name":"fixture","arguments":"{"}]},
        \\{"role":"tool","content":[{"type":"tool-result","toolCallId":"same","content":"dropped","addedToolNames":[]}]},
        \\{"role":"assistant","stopReason":"tool-calls","content":[{"type":"tool-call","id":"same","name":"fixture","arguments":"{ \"keep\":1 }"}]},
        \\{"role":"tool","content":[{"type":"tool-result","toolCallId":"same","content":"kept","addedToolNames":[]}]},
        \\{"role":"assistant","stopReason":"content-filter","content":[{"type":"text","text":"partial"},{"type":"tool-call","id":"other","name":"fixture","arguments":"{"}]}]}
    ;
    const value = try std.json.parseFromSliceLeaky(wire.Json, alloc, fixture, .{});
    try std.testing.expect(request.rejectsOutputCap(value, .encrypted));
    try std.testing.expect(!request.rejectsOutputCap(value, .stored));
    try std.testing.expectError(error.InvalidRequest, request.lower(alloc, value, .encrypted, true));
    try std.testing.expectEqualStrings("params.maxTokens", request.output_cap_path);
    const body = try request.lower(alloc, value, .stored, true);
    const input = try wire.array(body, "input");
    try std.testing.expectEqual(@as(usize, 3), input.len);
    try std.testing.expectEqualStrings("{ \"keep\":1 }", try wire.string(input[0], "arguments"));
    try std.testing.expectEqualStrings("kept", try wire.string(input[1], "output"));
    try std.testing.expectEqualStrings("assistant", try wire.string(input[2], "role"));
}

test "Responses decodes reasoning with JSON.parse last-member precedence" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fixture =
        \\{"modelId":"fixture","system":[],"params":{},"tools":[],"messages":[
        \\{"role":"assistant","stopReason":"stop","itemIds":["rs_1"],
        \\"content":[{"type":"thinking","text":"replay","signature":"{\"type\":\"reasoning\",\"id\":10,\"id\":\"rs_1\",\"summary\":[{\"text\":\"old\",\"text\":\"new\"}]}"},
        \\{"type":"thinking","text":"without an id","signature":"{\"type\":\"reasoning\",\"summary\":[]}"},
        \\{"type":"thinking","text":"fallback","signature":"{\"type\":\"reasoning\",\"summary\":null}"}]}]}
    ;
    const value = try std.json.parseFromSliceLeaky(wire.Json, alloc, fixture, .{});
    const body = try request.lower(alloc, value, .stored, false);
    const replay = try wire.array(body, "input");
    try std.testing.expectEqual(@as(usize, 3), replay.len);
    try std.testing.expectEqualStrings("{\"id\":\"rs_1\",\"summary\":[{\"text\":\"new\"}],\"type\":\"reasoning\"}", try canonical.serialize(alloc, replay[0]));
    try std.testing.expectEqualStrings("{\"summary\":[],\"type\":\"reasoning\"}", try canonical.serialize(alloc, replay[1]));
    try std.testing.expectEqualStrings("item_reference", try wire.string(replay[2], "type"));
}

test "Responses search identifiers preserve UTF-16 load identity" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const fixture =
        \\{"modelId":"gpt-6-luna","system":[],"params":{},"tools":[
        \\{"name":"load_tools","description":"Find a tool","parameters":{},"loader":true},
        \\{"name":" FILE🦎 ","description":"Read a fixture","parameters":{},"deferred":true}],
        \\"messages":[{"role":"tool","content":[{"type":"tool-result","toolCallId":"activator🦊","content":"ok","addedToolNames":["file🦎"]}]}]}
    ;
    const value = try std.json.parseFromSliceLeaky(wire.Json, alloc, fixture, .{});
    const body = try request.lower(alloc, value, .encrypted, true);
    const replay = try wire.array(body, "input");
    try std.testing.expectEqual(@as(usize, 3), replay.len);
    try std.testing.expectEqualStrings("pi_tool_load_cg5fb910jrefr", try wire.string(replay[1], "call_id"));
    try std.testing.expectEqualStrings("pi_tool_load_cg5fb910jrefr", try wire.string(replay[2], "call_id"));
}
