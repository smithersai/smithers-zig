const std = @import("std");
const canonical = @import("../canonical.zig");
const context = @import("context_window.zig");
const compaction = @import("compaction.zig");
const wire = @import("../model/responses/request_wire.zig");

const Json = std.json.Value;
const services: context.Services = .{ .digest = .standard };

test "pinned Harness context, compaction and Effect schema agree on stable wire identities" {
    const allocator = std.testing.allocator;
    var input = try canonical.parseDocument(allocator,
        \\[
        \\  [{"type":"text","text":"steady"}],
        \\  [
        \\    {"name":"İΣ","description":"original","parameters":{"10":true,"2":false}},
        \\    {"name":"spare","description":"always","deferred":true,"parameters":{}},
        \\    {"name":" i̇ς ","description":"replacement","parameters":{}}
        \\  ],
        \\  [{"role":"assistant","content":[{"type":"thinking","text":"ponder","signature":"ATT"},{"type":"text","text":"visible"}],"stopReason":"stop"}],
        \\  [{"role":"user","content":[{"type":"text","text":"second"}]}],
        \\  [{"role":"user","content":[{"type":"text","text":"tail"}]}],
        \\  [{"role":"assistant","content":[{"type":"text","text":"summary"}],"stopReason":"stop"}],
        \\  {"temperature":0,"reasoningEffort":"xhigh"}
        \\]
    );
    defer input.deinit();
    const items = input.value.array.items;
    var window = try context.ContextWindow.make(allocator, services, .{
        .model_id = "fixture",
        .segments = &.{
            .{ .kind = .system, .zone = .prefix, .content = items[0].array.items },
            .{ .kind = .tools, .zone = .prefix, .content = items[1].array.items, .declared_digest = "identity" },
            .{ .kind = .transcript, .zone = .tail, .content = items[2].array.items },
            .{ .kind = .transcript, .zone = .tail, .content = items[3].array.items, .tokens = .{ .value = 10, .estimated = false } },
            .{ .kind = .steering, .zone = .tail, .content = items[4].array.items },
        },
        .active_tools = &.{ "\u{feff}İΣ ", "i̇ς", "\u{00a0}" },
        .replaced = "prior",
    });
    defer window.deinit();

    try std.testing.expectEqualStrings("6dc30535b00c043c5f72728fb53c611a3127775a0e09ffdb32141964618d4a47", &window.digest);
    const identities = [_][]const u8{
        "2b85199b6ab824e1301e8610f64e7d7708b577486babd99b11af01ab71574bbc",
        "c63f9978fa86bc3e91a2225e75bc7827b5fbe29d5a4a1431a2d59dd96b1d7f6b",
        "f13aaf74b3e2e034ef0817ef8c81106f57cc98c3423d2d5d1e6b33eae3106138",
        "6cf0a708ac52b6b3a54afa9ccd885951a9399bc53b442ec55f8feb975503ef70",
        "b0aeb8243226a6bdef119fd63546f502646f0214736c9b6cceea46812b604f8d",
    };
    for (window.segments, identities, [_]u53{ 9, 55, 33, 10, 17 }) |segment, expected, count| {
        try std.testing.expectEqualStrings(expected, &segment.digest);
        try std.testing.expectEqual(count, segment.tokens.value);
    }
    try std.testing.expectEqual(@as(usize, 1), window.active_tools.len);
    try std.testing.expectEqualStrings("\u{feff}İΣ ", window.active_tools[0]);
    try std.testing.expectEqual(@as(u53, 64), window.tokens.prefix.value);
    try std.testing.expectEqual(@as(u53, 124), window.tokens.total.value);
    try std.testing.expectEqualStrings(
        "44c344bd98260d7eb1b1e8a71d7949064983a79ea2db8d8c796fc58858d36dc7",
        &(try window.prefixDigest(allocator, .standard, 3)),
    );
    try std.testing.expectError(error.invalid_compaction_prefix, window.prefixDigest(allocator, .standard, 4));

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const request = try window.render(temporary);
    const tools = try wire.array(request, "tools");
    try std.testing.expectEqual(@as(usize, 2), tools.len);
    try std.testing.expectEqualStrings("replacement", try wire.string(tools[0], "description"));
    try std.testing.expectEqualStrings("spare", try wire.string(tools[1], "name"));

    const summary = items[5].array.items;
    var compacted = (try window.compactMarked(allocator, services, 3, &.{ .keep, .squash, .remove }, summary));
    defer compacted.deinit();
    try std.testing.expectEqualStrings("7685fd6a1573ef01cbda8a706396820d96951f8c185db74e50b4a5f3a9a3f005", &compacted.digest);
    try std.testing.expectEqual(@as(usize, 4), compacted.segments.len);
    try std.testing.expectEqual(context.SegmentKind.summary, compacted.segments[2].kind);
    try std.testing.expectEqual(window.segments[2], compacted.segments[3]);
    try std.testing.expectEqual(context.Role.user, context.role((try compacted.segments[2].items(temporary))[0]).?);

    const declared = try compaction.declare(&window, allocator, .standard, 2, .{
        .identity = "bound",
        .model_id = "summary-fixture",
        .params = items[6],
    }, &.{ .keep, .squash });
    try std.testing.expect(declared == .ok);
    var declaration = declared.ok;
    defer declaration.deinit();
    const step = declaration.step;
    try std.testing.expectEqualStrings("456626c4929465aa29a961fad6fea4582ce191e859f852e736bd1c72a3c9a53f", &step.replaced_prefix_digest);
    try std.testing.expectEqualStrings("09951b0b91c88868a7d734e54073e1582cd69d025d932db9c083edcf03e39e55", &step.marks_digest.?);
    const summary_request = try compaction.summaryRequest(&window, temporary, .standard, step);
    try std.testing.expect(summary_request == .ok);
    try std.testing.expectEqualStrings("summary-fixture", try wire.string(summary_request.ok, "modelId"));
    const prompts = try wire.array(summary_request.ok, "messages");
    try std.testing.expectEqual(@as(usize, 2), prompts.len);
    try std.testing.expectEqualStrings("second", try wire.string((try wire.array(prompts[0], "content"))[0], "text"));
    try std.testing.expectEqualStrings(compaction.summary_turn, try wire.string((try wire.array(prompts[1], "content"))[0], "text"));
    const applied = try compaction.apply(&window, allocator, services, step, summary);
    try std.testing.expect(applied == .ok);
    var projected = applied.ok;
    defer projected.deinit();
    try std.testing.expectEqualStrings("e77ded9f3406271d3ad79faf6d4bcbee82f4158767d4a09c3e33b48adb6f8062", &projected.digest);
}

test "model context detaches caller bytes, shares stable prefixes, and excludes only thinking signatures from counts" {
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    var signature = [_]u8{ 'o', 'l', 'd' };
    var parts = std.json.Array.init(temporary);
    try parts.append(try wire.object(temporary, .{ .type = "thinking", .text = "visible", .signature = &signature }));
    const assistant = try wire.object(temporary, .{ .role = "assistant", .content = Json{ .array = parts }, .stopReason = "stop" });
    var original = try context.ContextWindow.make(allocator, services, .{
        .model_id = "model",
        .segments = &.{.{ .kind = .transcript, .zone = .tail, .content = &.{assistant} }},
    });
    defer original.deinit();
    @memcpy(&signature, "new");
    var appended = try original.appendTurn(allocator, services, assistant);
    defer appended.deinit();
    try std.testing.expectEqual(original.segments[0], appended.segments[0]);
    try std.testing.expectEqual(original.segments[0].tokens, appended.segments[1].tokens);
    try std.testing.expect(!std.mem.eql(u8, &original.segments[0].digest, &appended.segments[1].digest));
    const rendered = try appended.render(temporary);
    const messages = try wire.array(rendered, "messages");
    try std.testing.expectEqualStrings("old", try wire.string((try wire.array(messages[0], "content"))[0], "signature"));
    try std.testing.expectEqualStrings("new", try wire.string((try wire.array(messages[1], "content"))[0], "signature"));
    (try wire.array(messages[0], "content"))[0].object.values()[0] = .{ .string = "edited" };
    const fresh = try appended.render(temporary);
    const fresh_messages = try wire.array(fresh, "messages");
    try std.testing.expectEqualStrings("old", try wire.string((try wire.array(fresh_messages[0], "content"))[0], "signature"));
    try std.testing.expectError(error.invalid_compaction_marks, appended.compactMarked(allocator, services, 1, &.{.remove}, &.{}));
    var unchanged = try appended.compactPrefix(allocator, services, 0, &.{});
    defer unchanged.deinit();
    try std.testing.expectEqual(appended.digest, unchanged.digest);
}

test "sealed compaction refuses split, unmatched, changed and tampered evidence before producing requests" {
    const allocator = std.testing.allocator;
    var input = try canonical.parseDocument(allocator,
        \\[
        \\  {"role":"assistant","content":[{"type":"tool-call","id":"fixture","name":"tool","arguments":"{}"}],"stopReason":"tool-calls"},
        \\  {"role":"user","content":[{"type":"text","text":"between"}]},
        \\  {"role":"tool","content":[{"type":"tool-result","toolCallId":"fixture","toolName":"tool","output":"ok"}]},
        \\  {"role":"assistant","content":[{"type":"text","text":"keep"}],"stopReason":"stop"},
        \\  {"unknown":true}
        \\]
    );
    defer input.deinit();
    const items = input.value.array.items;
    var window = try context.ContextWindow.make(allocator, services, .{
        .model_id = "fixture",
        .segments = &.{
            .{ .kind = .transcript, .zone = .tail, .content = items[0..1], .tokens = .{ .value = 16, .estimated = false } },
            .{ .kind = .transcript, .zone = .tail, .content = items[1..2], .tokens = .{ .value = 16, .estimated = false } },
            .{ .kind = .transcript, .zone = .tail, .content = items[2..3], .tokens = .{ .value = 16, .estimated = false } },
            .{ .kind = .transcript, .zone = .tail, .content = items[3..4], .tokens = .{ .value = 16, .estimated = false } },
        },
    });
    defer window.deinit();
    const summarizer: compaction.Summarizer = .{ .identity = "summarizer" };
    try std.testing.expectEqual(@as(usize, 3), try compaction.selectPrefix(&window, allocator, 16));
    try std.testing.expectEqual(@as(usize, 0), try compaction.selectPrefix(&window, allocator, 17));
    try std.testing.expectEqual(@as(usize, 4), try compaction.selectPrefix(&window, allocator, 0));
    try std.testing.expectEqual(compaction.InvalidStep.split_exchange, (try compaction.declare(&window, allocator, .standard, 1, summarizer, null)).invalid);
    try std.testing.expectEqual(compaction.InvalidStep.exchange_marks, (try compaction.declare(&window, allocator, .standard, 3, summarizer, &.{ .squash, .keep, .squash })).invalid);

    var declaration = (try compaction.declare(&window, allocator, .standard, 3, summarizer, &.{ .squash, .squash, .squash })).ok;
    defer declaration.deinit();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    var tampered = declaration.step;
    tampered.marks = &.{ .remove, .remove, .remove };
    try std.testing.expectEqual(compaction.InvalidStep.mark_digest, (try compaction.summaryRequest(&window, temporary, .standard, tampered)).invalid);
    tampered = declaration.step;
    tampered.replaced_prefix_digest[0] ^= 1;
    try std.testing.expectEqual(compaction.InvalidStep.changed_prefix, (try compaction.apply(&window, allocator, services, tampered, items[3..4])).invalid);
    tampered = declaration.step;
    tampered.summarizer.params = items[4];
    try std.testing.expectEqual(compaction.InvalidStep.invalid_params, (try compaction.summaryRequest(&window, temporary, .standard, tampered)).invalid);
    try std.testing.expectEqual(compaction.InvalidStep.missing_summary, (try compaction.apply(&window, allocator, services, declaration.step, null)).invalid);

    var lone = try context.ContextWindow.make(allocator, services, .{
        .model_id = "fixture",
        .segments = &.{.{ .kind = .transcript, .zone = .tail, .content = items[0..1] }},
    });
    defer lone.deinit();
    try std.testing.expectEqual(compaction.InvalidStep.unmatched_exchange, (try compaction.declare(&lone, allocator, .standard, 1, summarizer, null)).invalid);
    var remove = (try compaction.declare(&lone, allocator, .standard, 1, summarizer, &.{.remove})).ok;
    defer remove.deinit();
    try std.testing.expectEqual(compaction.InvalidStep.no_summary_request, (try compaction.summaryRequest(&lone, temporary, .standard, remove.step)).invalid);
    try std.testing.expectEqual(compaction.InvalidStep.unexpected_summary, (try compaction.apply(&lone, allocator, services, remove.step, items[3..4])).invalid);

    try std.testing.expect(!compaction.shouldCompact(.{ .total = 84_000, .context_window = 100_000 }, .{}));
    try std.testing.expect(compaction.shouldCompact(.{ .total = 84_001, .context_window = 100_000 }, .{}));
    try std.testing.expect(!compaction.consultsJudge(200_000));
    try std.testing.expect(compaction.consultsJudge(200_001));
}

test "context and summary release every partial allocation and preserve previously retained identities" {
    const Fixture = struct {
        fn exercise(allocator: std.mem.Allocator) !void {
            var input: std.heap.ArenaAllocator = .init(allocator);
            defer input.deinit();
            const arena = input.allocator();
            var parts = std.json.Array.init(arena);
            try parts.append(try wire.object(arena, .{ .type = "text", .text = "original" }));
            const message = try wire.object(arena, .{ .role = "assistant", .content = Json{ .array = parts }, .stopReason = "stop" });
            var empty = try context.ContextWindow.empty(allocator, services, "fixture");
            defer empty.deinit();
            var original = try empty.appendTurn(allocator, services, message);
            var retained = original.retain();
            original.deinit();
            defer retained.deinit();
            var declaration = (try compaction.declare(&retained, allocator, .standard, 1, .{ .identity = "fixture" }, null)).ok;
            defer declaration.deinit();
            const recorded = try compaction.apply(&retained, allocator, services, declaration.step, &.{message});
            var projected = recorded.ok;
            defer projected.deinit();
            const rendered = try projected.render(arena);
            const prompts = try wire.array(rendered, "messages");
            try std.testing.expectEqualStrings("original", try wire.string((try wire.array(prompts[0], "content"))[0], "text"));
            try std.testing.expectEqualStrings("assistant", try wire.string((try retained.segments[0].items(arena))[0], "role"));
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.exercise, .{});
}
