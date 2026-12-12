const std = @import("std");
const route = @import("route.zig");
const messages = @import("settled_message.zig");
const host = @import("../model_host.zig");

test "settled messages keep ordered parts and durable provider names but discard superseded attempts" {
    const allocator = std.testing.allocator;
    var response = [_]u8{ 'r', 'e', 's', 'p' };
    var result = try messages.settledMessage(allocator, &.{
        .{ .@"text-delta" = .{ .id = "text", .text = "abandoned" } },
        .{ .usage = .{ .inputTokens = 99, .costUsd = 8 } },
        .{ .settle = .{ .stopReason = .length, .responseId = "discarded" } },
        .{ .retry = .{ .attempt = 2, .code = "transport", .delayMillis = 80 } },
        .{ .@"thinking-start" = .{ .id = "reason", .signature = "original" } },
        .{ .@"thinking-delta" = .{ .id = "reason", .text = "consider" } },
        .{ .@"thinking-start" = .{ .id = "reason", .signature = "final" } },
        .{ .@"thinking-start" = .{ .id = "reason" } },
        .{ .@"text-delta" = .{ .id = "text", .text = "hello" } },
        .{ .@"tool-call-delta" = .{ .id = "call", .arguments = "{\"first\":" } },
        .{ .@"tool-call-start" = .{ .id = "call", .name = "too-late" } },
        .{ .@"text-delta" = .{ .id = "text", .text = " again" } },
        .{ .@"text-delta" = .{ .id = "reason", .text = "different kind" } },
        .{ .@"tool-call-end" = .{ .id = "call", .arguments = "{\"all\":true}" } },
        .{ .@"tool-result" = .{ .id = "call", .output = "not part of the assistant message" } },
        .{ .settle = .{ .stopReason = .@"tool-calls", .responseId = &response, .itemIds = &.{"encrypted-reasoning"} } },
        .{ .settle = .{ .stopReason = .stop, .responseId = "ignored" } },
        .{ .usage = .{ .inputTokens = 10, .outputTokens = 7 } },
        .{ .usage = .{ .cachedInputTokens = 3, .outputTokens = 8 } },
    }, .{});
    defer result.deinit();
    @memcpy(&response, "edit");
    try std.testing.expectEqual(route.StopReason.@"tool-calls", result.message.stopReason);
    try std.testing.expectEqualStrings("resp", result.message.responseId.?);
    try std.testing.expectEqualStrings("encrypted-reasoning", result.message.itemIds.?[0]);
    try std.testing.expectEqual(@as(usize, 3), result.message.content.len);
    try std.testing.expectEqualStrings("consider", result.message.content[0].thinking.text);
    try std.testing.expectEqualStrings("final", result.message.content[0].thinking.signature.?);
    try std.testing.expectEqualStrings("hello again", result.message.content[1].text.text);
    try std.testing.expectEqualStrings("unknown", result.message.content[2].@"tool-call".name);
    try std.testing.expectEqualStrings("{\"all\":true}", result.message.content[2].@"tool-call".arguments);
    try std.testing.expectEqual(@as(f64, 10), result.usage.inputTokens.?);
    try std.testing.expectEqual(@as(f64, 8), result.usage.outputTokens.?);
    try std.testing.expectEqual(@as(f64, 3), result.usage.cachedInputTokens.?);
    try std.testing.expect(result.usage.costUsd == null);
    const sink = try std.json.Stringify.valueAlloc(allocator, result.message, .{});
    defer allocator.free(sink);
    try std.testing.expectEqualStrings(
        "{\"role\":\"assistant\",\"content\":[{\"type\":\"thinking\",\"text\":\"consider\",\"signature\":\"final\"},{\"type\":\"text\",\"text\":\"hello again\"},{\"type\":\"tool-call\",\"id\":\"call\",\"name\":\"unknown\",\"arguments\":\"{\\\"all\\\":true}\"}],\"stopReason\":\"tool-calls\",\"responseId\":\"resp\",\"itemIds\":[\"encrypted-reasoning\"]}",
        sink,
    );
}

test "unsettled message projection keeps partial evidence and applies a bounded retained attempt" {
    const allocator = std.testing.allocator;
    const partial: []const route.ModelEvent = &.{
        .{ .@"text-delta" = .{ .id = "item", .text = "incomplete" } },
    };
    var orphan = try messages.settledMessage(allocator, partial, .{});
    defer orphan.deinit();
    try std.testing.expectEqual(route.StopReason.aborted, orphan.message.stopReason);
    try std.testing.expectEqualStrings("incomplete", orphan.message.content[0].text.text);
    const tiny: messages.Limits = .{ .max_bytes = 10 };
    try std.testing.expectError(error.ResourceLimit, messages.settledMessage(allocator, partial, tiny));
    var reset = try messages.settledMessage(allocator, &.{
        .{ .@"text-delta" = .{ .id = "1", .text = "first" } },
        .{ .retry = .{ .attempt = 2, .code = "fixture" } },
        .{ .@"text-delta" = .{ .id = "1", .text = "second" } },
    }, tiny);
    defer reset.deinit();
    try std.testing.expectEqualStrings("second", reset.message.content[0].text.text);
}

test "safe model owns its redaction window across retries and checks timing identifiers" {
    const Probe = struct {
        seen: std.ArrayList(route.ModelEvent) = .empty,
        arena: std.mem.Allocator,
        compromised: bool = false,

        fn send(pointer: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: std.json.Value, sink: route.EventSink, _: ?route.Liveness) anyerror!?routeFailure {
            const probe: *@This() = @ptrCast(@alignCast(pointer.?));
            try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "text", .text = "SECRET" } });
            try sink.receive(sink.context, .{ .retry = .{ .attempt = 2, .code = "transport" } });
            try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "text", .text = "-VALUE" } });
            const failure = if (probe.compromised) "SECRET-VALUE" else "provider_internal";
            try sink.receive(sink.context, .{ .settle = .{
                .stopReason = .stop,
                .timing = &.{ .failedTries = &.{.{ .failedMs = 17, .code = failure }} },
            } });
            return null;
        }

        fn capture(pointer: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const probe: *@This() = @ptrCast(@alignCast(pointer.?));
            switch (event) {
                .@"text-delta" => |part| try probe.seen.append(probe.arena, .{ .@"text-delta" = .{
                    .id = try probe.arena.dupe(u8, part.id),
                    .text = try probe.arena.dupe(u8, part.text),
                } }),
                .retry => try probe.seen.append(probe.arena, event),
                else => {},
            }
        }
    };
    const allocator = std.testing.allocator;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    var probe: Probe = .{ .arena = scratch.allocator() };
    var source: host.Source = .{
        .model = .{ .context = &probe, .provider_name = "fixture", .stream = Probe.send },
        .credentials = &.{.init("SECRET-VALUE")},
    };
    const model = source.safeModel();
    const sink: route.EventSink = .{ .context = &probe, .receive = Probe.capture };
    try std.testing.expect((try model.stream(model.context, allocator, std.testing.io, .null, sink, null)) == null);
    var projected = try messages.settledMessage(allocator, probe.seen.items, .{});
    defer projected.deinit();
    try std.testing.expectEqualStrings("-VALUE", projected.message.content[0].text.text);
    probe.compromised = true;
    const failure = (try model.stream(model.context, allocator, std.testing.io, .null, sink, null)).?;
    try std.testing.expectEqual(routeFailureCode.invalid_provider_output, failure.code);
    try std.testing.expect(std.mem.find(u8, failure.message, "SECRET") == null);
}

const routeFailure = @import("failure.zig").ModelError;
const routeFailureCode = @import("failure.zig").ModelErrorCode;
