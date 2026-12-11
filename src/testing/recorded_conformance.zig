//! Synthetic conformance for portable fixture keys and one-shot recorded replay.
const std = @import("std");
const recorded = @import("recorded_model.zig");
const route = @import("../model/route.zig");
const scope = @import("../scope.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const Json = std.json.Value;

const request_a =
    \\{"modelId":"a","system":[],"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}],"tools":[],"params":{}}
;
const request_b =
    \\{"modelId":"b","system":[],"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}],"tools":[],"params":{}}
;
const different =
    \\{"modelId":"a","system":[],"messages":[{"role":"user","content":[{"type":"text","text":"world"}]}],"tools":[],"params":{}}
;

test "fixture request identity projects provider hints and uses numeric JavaScript property order" {
    const encoded =
        \\{"modelId":"test","cacheKey":"ephemeral","system":[{"type":"text","text":"system","cacheHint":true}],"messages":[{"role":"assistant","content":[{"type":"thinking","text":"think","signature":"sig"},{"type":"tool-call","id":"id","name":"tool","arguments":"{}"}],"responseId":"resp","stopReason":"tool-calls"},{"role":"tool","content":[{"type":"tool-result","toolCallId":"id","content":"done","addedToolNames":[]}]}],"tools":[{"name":"tool","description":"test","parameters":{"10":"ten","2":"two","β":false,"a":true},"deferred":true,"cacheHint":true}],"params":{"temperature":0,"thinkingBudget":512,"provider":"hidden"},"toolChoice":"none","serverTools":[{"type":"web_search","allowedDomains":["example.test"]}]}
    ;
    const source = try std.json.parseFromSlice(Json, allocator, encoded, .{});
    defer source.deinit();
    const key = try recorded.canonicalRequestDigest(allocator, source.value);
    defer allocator.free(key);
    try std.testing.expectEqualStrings(
        \\{"messages":[{"content":[{"signature":"sig","text":"think","type":"thinking"},{"arguments":"{}","id":"id","name":"tool","type":"tool-call"}],"responseId":"resp","role":"assistant","stopReason":"tool-calls"},{"content":[{"addedToolNames":[],"content":"done","toolCallId":"id","type":"tool-result"}],"role":"tool"}],"modelId":"test","params":{"temperature":0,"thinkingBudget":512},"serverTools":[{"allowedDomains":["example.test"],"type":"web_search"}],"system":[{"text":"system","type":"text"}],"toolChoice":"none","tools":[{"deferred":true,"description":"test","name":"tool","parameters":{"2":"two","10":"ten","a":true,"β":false}}]}
    , key);
}

test "memory fixture snapshots events and matches the first full cache key" {
    const a = try std.json.parseFromSlice(Json, allocator, request_a, .{});
    defer a.deinit();
    const b = try std.json.parseFromSlice(Json, allocator, request_b, .{});
    defer b.deinit();
    var display = "first".*;
    var reason = "refusal".*;
    const first = [_]route.ModelEvent{.{ .@"text-delta" = .{ .id = "out", .text = &display } }};
    var fixture = try recorded.Fixture.init(allocator, &.{
        .{ .request = a.value, .model = "a", .events = &first, .failure = .{ .code = .quota_exceeded, .message = &reason } },
        .{ .request = a.value, .model = "a", .events = &.{.{ .@"text-delta" = .{ .id = "out", .text = "second" } }} },
        .{ .request = b.value, .model = "b", .events = &.{} },
    }, .{});
    defer fixture.deinit();
    @memset(&display, '_');
    @memset(&reason, '_');
    const found = (try fixture.find(allocator, a.value)).?;
    try std.testing.expectEqualStrings("first", found.events[0].@"text-delta".text);
    try std.testing.expectEqualStrings("refusal", found.failure.?.message);
    try std.testing.expectEqualStrings("b", (try fixture.find(allocator, b.value)).?.model);
    try std.testing.expectError(error.InvalidFixture, recorded.Fixture.init(allocator, &.{
        .{ .request = a.value, .model = "b", .events = &.{} },
    }, .{}));
}

test "unordered replay prefers the requested model and reports mismatches without consuming" {
    const a = try std.json.parseFromSlice(Json, allocator, request_a, .{});
    defer a.deinit();
    const b = try std.json.parseFromSlice(Json, allocator, request_b, .{});
    defer b.deinit();
    const miss = try std.json.parseFromSlice(Json, allocator, different, .{});
    defer miss.deinit();
    var fixture = try recorded.Fixture.init(allocator, &.{
        .{ .request = a.value, .model = "a", .events = &.{} },
        .{ .request = b.value, .model = "b", .events = &.{} },
    }, .{});
    defer fixture.deinit();
    var replay = try recorded.RecordedModel.init(allocator, io, &fixture, .{});
    defer replay.close();
    try std.testing.expectEqualStrings("b", (try replay.claim(allocator, b.value)).call.model);
    const wrong = (try replay.claim(allocator, b.value)).mismatch;
    try std.testing.expectEqualStrings("a", wrong.expected);
    try std.testing.expectEqualStrings("b", wrong.actual);
    try std.testing.expect((try replay.claim(allocator, miss.value)) == .unscripted);
    const open = try replay.unconsumed(allocator);
    defer allocator.free(open);
    try std.testing.expectEqualSlices(usize, &.{0}, open);
    try std.testing.expectEqualStrings("a", (try replay.claim(allocator, a.value)).call.model);
    try std.testing.expect((try replay.claim(allocator, a.value)) == .unscripted);
}

test "strict replay uses the next fixture slot and scopes release its controller" {
    const a = try std.json.parseFromSlice(Json, allocator, request_a, .{});
    defer a.deinit();
    const b = try std.json.parseFromSlice(Json, allocator, request_b, .{});
    defer b.deinit();
    const miss = try std.json.parseFromSlice(Json, allocator, different, .{});
    defer miss.deinit();
    var fixture = try recorded.Fixture.init(allocator, &.{
        .{ .request = miss.value, .model = "a", .events = &.{} },
        .{ .request = b.value, .model = "b", .events = &.{} },
    }, .{});
    defer fixture.deinit();
    var replay = try recorded.RecordedModel.init(allocator, io, &fixture, .{ .strict_request_order = true });
    defer replay.close();
    var lifetime = scope.Scope.init(allocator, io, .sequential);
    defer {
        var fallback = lifetime.close(.success);
        fallback.deinit();
    }
    try replay.bindScope(&lifetime);
    try std.testing.expect((try replay.claim(allocator, b.value)) == .unscripted);
    try std.testing.expect((try replay.claim(allocator, miss.value)) == .call);
    try std.testing.expect((try replay.claim(allocator, a.value)) == .mismatch);
    try std.testing.expect((try replay.claim(allocator, b.value)) == .call);
    var report = lifetime.close(.{ .failure = error.TestFinished });
    defer report.deinit();
    var cursor: usize = 0;
    try std.testing.expect(report.nextFailure(&cursor) == null);
    try std.testing.expectError(error.FixtureClosed, replay.unconsumed(allocator));
    try std.testing.expectError(error.FixtureClosed, replay.claim(allocator, a.value));
}

test "recorded stream delivers ordered events before typed failure and claims before interruption" {
    const Sink = struct {
        delivered: usize = 0,
        stop: bool = false,

        fn receive(context: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const sink: *@This() = @ptrCast(@alignCast(context.?));
            if (sink.stop) return error.Canceled;
            switch (sink.delivered) {
                0 => try std.testing.expect(event == .@"text-start"),
                1 => try std.testing.expectEqualStrings("offline", event.@"text-delta".text),
                else => return error.UnexpectedEvent,
            }
            sink.delivered += 1;
        }
    };
    const a = try std.json.parseFromSlice(Json, allocator, request_a, .{});
    defer a.deinit();
    var fixture = try recorded.Fixture.init(allocator, &.{
        .{ .request = a.value, .model = "a", .events = &.{
            .{ .@"text-start" = .{ .id = "s" } },
            .{ .@"text-delta" = .{ .id = "s", .text = "offline" } },
        }, .failure = .{ .code = .quota_exceeded, .message = "fixture failure", .quotaScope = .model } },
        .{ .request = a.value, .model = "a", .events = &.{.{ .@"text-start" = .{ .id = "other" } }} },
    }, .{});
    defer fixture.deinit();
    var replay = try recorded.RecordedModel.init(allocator, io, &fixture, .{});
    defer replay.close();
    const service = replay.service();
    var sink: Sink = .{};
    const target: route.EventSink = .{ .context = &sink, .receive = Sink.receive };
    const first = (try service.stream(service.context, allocator, io, a.value, target, null)).?;
    try std.testing.expectEqual(@as(usize, 2), sink.delivered);
    try std.testing.expectEqual(.quota_exceeded, first.code);
    try std.testing.expectEqual(.model, first.quotaScope.?);
    sink.stop = true;
    try std.testing.expectError(error.Canceled, service.stream(service.context, allocator, io, a.value, target, null));
    try std.testing.expectError(error.UnscriptedModelError, service.stream(service.context, allocator, io, a.value, target, null));
}

test "concurrent callers claim a recorded call at most once" {
    const Caller = struct {
        selection: recorded.Error!recorded.Selection = .unscripted,

        fn invoke(caller: *@This(), replay: *recorded.RecordedModel, request: Json) void {
            caller.selection = replay.claim(allocator, request);
        }
    };
    const a = try std.json.parseFromSlice(Json, allocator, request_a, .{});
    defer a.deinit();
    var fixture = try recorded.Fixture.init(allocator, &.{.{ .request = a.value, .model = "a", .events = &.{} }}, .{});
    defer fixture.deinit();
    var replay = try recorded.RecordedModel.init(allocator, io, &fixture, .{});
    defer replay.close();
    var callers: [8]Caller = @splat(.{});
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    for (&callers) |*caller| group.async(io, Caller.invoke, .{ caller, &replay, a.value });
    try group.await(io);
    var selected: usize = 0;
    for (callers) |caller| {
        switch (try caller.selection) {
            .call => selected += 1,
            .unscripted => {},
            .mismatch => return error.UnexpectedModel,
        }
    }
    try std.testing.expectEqual(@as(usize, 1), selected);
}

test "fixture validation rejects malformed request variants and allocation failures release snapshots" {
    const Fixture = struct {
        fn init(gpa: std.mem.Allocator) !void {
            const request = try std.json.parseFromSlice(Json, gpa, request_a, .{});
            defer request.deinit();
            var fixture = try recorded.Fixture.init(gpa, &.{
                .{ .request = request.value, .model = "a", .events = &.{.{ .@"text-delta" = .{ .id = "out", .text = "stable" } }} },
            }, .{});
            defer fixture.deinit();
            var replay = try recorded.RecordedModel.init(gpa, io, &fixture, .{});
            defer replay.close();
            try std.testing.expect((try replay.claim(gpa, request.value)) == .call);
        }
    };
    const wrong =
        \\{"modelId":"a","system":[],"messages":[{"role":"assistant","content":[{"type":"text","text":"hello"}]}],"tools":[],"params":{}}
    ;
    const parse = try std.json.parseFromSlice(Json, allocator, wrong, .{});
    defer parse.deinit();
    try std.testing.expectError(error.FixtureEncodingError, recorded.canonicalRequestDigest(allocator, parse.value));
    try std.testing.checkAllAllocationFailures(allocator, Fixture.init, .{});
}
