const std = @import("std");
const trace = @import("wire_trace.zig");
const canonical = @import("../canonical.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

test "wire trace hashes the exact pinned UTF-16 input and counts serialized body bytes" {
    const hashes = [_]struct { bytes: []const u8, hash: []const u8 }{
        .{ .bytes = "", .hash = "k4n83c7h0j2b" },
        .{ .bytes = "hi", .hash = "nvmilkdk05dj" },
        .{ .bytes = "héllo 世界 🎉", .hash = "aruier1nx9d8m" },
        .{ .bytes = "e\u{0301}", .hash = "1rr184m1efd1ir" },
        .{ .bytes = "\xed\xa0\x80", .hash = "sjkthq29gslh" },
    };
    for (hashes) |fixture| {
        const computed = try trace.shortHash(fixture.bytes);
        try std.testing.expectEqualStrings(fixture.hash, computed.text());
    }

    var history = trace.History.init(std.testing.allocator, std.testing.io);
    defer history.deinit();
    var mem: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer mem.deinit();
    const allocator = mem.allocator();
    var request: trace.Request = .{
        .routeId = "fixture",
        .protocolId = "fixture/proto",
        .session_id = "k",
        .body = "{\"instructions\":\"teach\",\"input\":[{\"role\":\"user\",\"content\":\"begin\"}],\"prompt_cache_key\":\"k\"}",
    };
    const first = try trace.requestLine(&history, allocator, request, 0, null);
    try std.testing.expectEqual(@as(i64, 91), first.object.get("bytes").?.integer);
    try std.testing.expectEqualStrings("1f8z5sqizy3bn", first.object.get("instructions").?.string);
    try std.testing.expectEqualStrings("1ap05ssa30td7", first.object.get("items").?.array.items[0].string);
    try std.testing.expectEqualStrings("1970-01-01T00:00:00.000Z", first.object.get("at").?.string);

    request.affinity = true;
    request.body = "{\"instructions\":\"teach\",\"input\":[{\"role\":\"user\",\"content\":\"begin\"},{\"type\":\"reasoning\",\"encrypted_content\":\"private-synthetic\"}],\"prompt_cache_key\":\"k\"}";
    const second = try trace.requestLine(&history, allocator, request, 0, 2);
    try std.testing.expectEqual(@as(i64, 152), second.object.get("bytes").?.integer);
    try std.testing.expectEqual(@as(i64, 1), second.object.get("commonPrefixItems").?.integer);
    try std.testing.expectEqual(@as(i64, 1), second.object.get("previousItems").?.integer);
    try std.testing.expectEqual(@as(i64, 2), second.object.get("call").?.integer);
    try std.testing.expect(second.object.get("affinity").?.bool);
    try std.testing.expectEqualStrings("14v9jms1cluos6", second.object.get("items").?.array.items[1].string);
    try std.testing.expectEqualStrings("reasoning", second.object.get("kinds").?.array.items[1].string);
    const bytes = try canonical.serialize(allocator, second);
    try std.testing.expect(std.mem.find(u8, bytes, "private-synthetic") == null);
    try std.testing.expect(std.mem.find(u8, bytes, "begin") == null);
    try std.testing.expect(std.mem.find(u8, bytes, "teach") == null);

    request.session_id = null;
    request.body = "{\"input\":null,\"messages\":[{\"role\":\"user\"},null]}";
    const chat = try trace.requestLine(&history, allocator, request, 0, null);
    try std.testing.expect(chat.object.get("cacheKey").? == .null);
    try std.testing.expect(chat.object.get("sessionIdHeader").? == .null);
    try std.testing.expectEqualStrings("undefined", chat.object.get("kinds").?.array.items[1].string);
}

test "wire trace history refreshes the exact key before evicting its oldest slot" {
    const allocator = std.testing.allocator;
    var history = trace.History.init(allocator, std.testing.io);
    defer history.deinit();
    const base: trace.Request = .{ .routeId = "fixture", .protocolId = "fixture", .body = "{\"input\":[{\"role\":\"user\"}]}" };
    for (0..1024) |index| {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        var request = base;
        request.routeId = try std.fmt.allocPrint(arena.allocator(), "key-{d}", .{index});
        _ = try trace.requestLine(&history, arena.allocator(), request, 0, null);
    }
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var request = base;
    request.routeId = "key-0";
    const restored = try trace.requestLine(&history, arena.allocator(), request, 0, null);
    try std.testing.expectEqual(@as(i64, 1), restored.object.get("commonPrefixItems").?.integer);
    request.routeId = "added";
    _ = try trace.requestLine(&history, arena.allocator(), request, 0, null);
    try std.testing.expectEqual(@as(usize, 1024), history.rows.count());
    try std.testing.expect(history.rows.contains("key-0"));
    try std.testing.expect(!history.rows.contains("key-1"));
    try std.testing.expect(history.rows.contains("key-2"));
}

test "wire trace responses preserve status, stages and only the pinned provider headers" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const value = try trace.responseLine(allocator, 4, .{
        .routeId = "openai-chatgpt",
        .protocolId = "openai-responses-chatgpt",
        .outcome = "settled",
        .stopReason = .@"tool-calls",
        .status = 200,
        .responseId = "resp_1",
        .servedTier = "priority",
        .timing = .{ .startedAt = 1000, .attempts = 1, .headersMs = 900, .firstOutputMs = 7400 },
        .usage = .{ .inputTokens = 12, .outputTokens = 3 },
        .headers = &.{
            .{ .name = "X-Request-ID", .value = "req_1" },
            .{ .name = "openai-processing-ms", .value = "812" },
            .{ .name = "cf-ray", .value = "ray-1" },
            .{ .name = "authorization", .value = "Bearer private-credential" },
            .{ .name = "set-cookie", .value = "session=private-session" },
            .{ .name = "x-codex-turn-state", .value = "private-routing" },
        },
    }, 9400);
    const result = try canonical.serializeWith(allocator, value, .{ .object_order = .javascript_insertion });
    try std.testing.expectEqualStrings(
        "{\"at\":\"1970-01-01T00:00:09.400Z\",\"kind\":\"response\",\"call\":4,\"routeId\":\"openai-chatgpt\",\"protocolId\":\"openai-responses-chatgpt\",\"outcome\":\"settled\",\"stopReason\":\"tool-calls\",\"status\":200,\"responseId\":\"resp_1\",\"servedTier\":\"priority\",\"timing\":{\"startedAt\":1000,\"attempts\":1,\"headersMs\":900,\"firstOutputMs\":7400},\"usage\":{\"inputTokens\":12,\"outputTokens\":3},\"headers\":{\"x-request-id\":\"req_1\",\"cf-ray\":\"ray-1\",\"openai-processing-ms\":\"812\"}}",
        result.ok,
    );
}

test "wire trace appends paired lines and isolates failed and timed out writes" {
    const Fixture = struct {
        allocator: Allocator,
        output: std.ArrayList(u8) = .empty,
        mode: enum { capture, fail, wait } = .capture,
        blocked: Io.Event = .unset,
        diagnostics: [2]?trace.Diagnostic.Stage = @splat(null),
        count: usize = 0,
        time: i64 = 0,

        fn now(pointer: ?*anyopaque, _: Io) i64 {
            return state(pointer).time;
        }

        fn append(pointer: ?*anyopaque, io: Io, bytes: []const u8) anyerror!void {
            const fixture = state(pointer);
            switch (fixture.mode) {
                .capture => try fixture.output.appendSlice(fixture.allocator, bytes),
                .fail => return error.SyntheticBrokenDiagnostic,
                .wait => try fixture.blocked.wait(io),
            }
        }

        fn report(pointer: ?*anyopaque, _: Io, stage: trace.Diagnostic.Stage, _: anyerror) void {
            const fixture = state(pointer);
            if (fixture.count < fixture.diagnostics.len) fixture.diagnostics[fixture.count] = stage;
            fixture.count += 1;
        }

        fn state(pointer: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(pointer.?));
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{ .allocator = allocator };
    defer fixture.output.deinit(allocator);
    try fixture.output.appendSlice(allocator, "preserved line\n");
    var history = trace.History.init(allocator, io);
    defer history.deinit();
    var append: trace.LineAppender = .{ .allocator = allocator, .context = &fixture, .append = Fixture.append };
    var service: trace.Trace = .{
        .history = &history,
        .sink = append.sink(1000),
        .clock = .{ .context = &fixture, .now = Fixture.now },
        .diagnostic = .{ .context = &fixture, .report = Fixture.report },
    };
    const request: trace.Request = .{ .routeId = "test", .protocolId = "test", .body = "{\"input\":[{\"role\":\"user\"}]}" };
    const answer: trace.Answered = .{ .routeId = "test", .protocolId = "test", .outcome = "ended", .timing = .{}, .usage = .{} };
    const first = (try service.record(allocator, io, request)).?;
    fixture.time += 1000;
    const second = (try service.record(allocator, io, request)).?;
    try first.response(allocator, io, answer, 9400);
    try std.testing.expectEqual(@as(u64, 1), first.id);
    try std.testing.expectEqual(@as(u64, 2), second.id);
    var lines = std.mem.splitScalar(u8, fixture.output.items, '\n');
    try std.testing.expectEqualStrings("preserved line", lines.next().?);
    try std.testing.expect(std.mem.find(u8, lines.next().?, "\"kind\":\"request\",\"call\":1") != null);
    try std.testing.expect(std.mem.find(u8, lines.next().?, "\"kind\":\"request\",\"call\":2") != null);
    try std.testing.expect(std.mem.find(u8, lines.next().?, "\"kind\":\"response\",\"call\":1") != null);

    fixture.mode = .fail;
    try std.testing.expect((try service.record(allocator, io, request)) != null);
    fixture.mode = .wait;
    service.sink = append.sink(10);
    const call: trace.TracedCall = .{ .id = first.id, .trace = service };
    try call.response(allocator, io, answer, 9400);
    try std.testing.expectEqual(@as(usize, 2), fixture.count);
    try std.testing.expectEqual(.write, fixture.diagnostics[0].?);
    try std.testing.expectEqual(.timeout, fixture.diagnostics[1].?);
}

test "wire trace can append to a caller-opened native file without replacing it" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Native = struct {
        fn append(pointer: ?*anyopaque, io: Io, bytes: []const u8) anyerror!void {
            const file: *Io.File = @ptrCast(@alignCast(pointer.?));
            const write = @import("../platform_node/private_append.zig").Write.native;
            var offset: usize = 0;
            while (offset < bytes.len) {
                const count = try write.chunk(write.context, io, file.*, bytes[offset..]);
                if (count == 0 or count > bytes.len - offset) return error.InvalidTestAppend;
                offset += count;
            }
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const opener = @import("../platform_node/private_append.zig").Opener.native;
    var file = try opener.open(opener.context, io, temp.dir, "trace.jsonl");
    defer file.close(io);
    try Native.append(&file, io, "existing line\n");
    var history = trace.History.init(allocator, io);
    defer history.deinit();
    var appender: trace.LineAppender = .{ .allocator = allocator, .context = &file, .append = Native.append };
    const service: trace.Trace = .{ .history = &history, .sink = appender.sink(1000), .clock = .realtime };
    const recorded = (try service.record(allocator, io, .{ .routeId = "fixture", .protocolId = "fixture", .body = "{}" })) orelse return error.MissingTrace;
    try recorded.response(allocator, io, .{ .routeId = "fixture", .protocolId = "fixture", .outcome = "ended", .timing = .{}, .usage = .{} }, 0);
    const bytes = try temp.dir.readFileAlloc(io, "trace.jsonl", allocator, .limited(8192));
    defer allocator.free(bytes);
    try std.testing.expect(std.mem.startsWith(u8, bytes, "existing line\n"));
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, bytes, "\n"));
    try std.testing.expect(std.mem.find(u8, bytes, "\"kind\":\"response\",\"call\":1") != null);
}
