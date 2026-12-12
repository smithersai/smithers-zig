const std = @import("std");
const relay = @import("otlp_relay.zig");
const Io = std.Io;
const Json = std.json.Value;

const Capture = struct {
    arena: std.mem.Allocator,
    logs: std.ArrayList([]const u8) = .empty,
    counts: ?relay.Counts = null,

    fn emit(context: ?*anyopaque, _: Io, line: relay.Line) error{RelayLogFailed}!void {
        const capture: *Capture = @ptrCast(@alignCast(context.?));
        const value = .{ .level = line.level.durable(), .message = line.message, .annotations = Json{ .object = line.annotations } };
        const encoded = std.json.Stringify.valueAlloc(capture.arena, value, .{}) catch return error.RelayLogFailed;
        capture.logs.append(capture.arena, encoded) catch return error.RelayLogFailed;
    }

    fn update(context: ?*anyopaque, _: Io, counts: relay.Counts) error{RelayMetricFailed}!void {
        const capture: *Capture = @ptrCast(@alignCast(context.?));
        capture.counts = counts;
    }

    fn services(capture: *Capture) relay.Services {
        return .{ .redactor = .structural, .logger = .{ .context = capture, .emit = emit }, .metrics = .{ .context = capture, .update = update } };
    }
};

test "OTLP relay projects logs, spans and metrics into the injected server logger" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var storage: std.heap.ArenaAllocator = .init(allocator);
    defer storage.deinit();
    var capture: Capture = .{ .arena = storage.allocator() };
    const services = capture.services();
    var logs = Io.Reader.fixed(
        \\{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"web"}}]},
        \\"scopeLogs":[{"logRecords":[{"severityNumber":17,"severityText":"Debug","traceId":"trace-a",
        \\"body":{"kvlistValue":{"values":[{"key":"event","value":{"stringValue":"click"}}]}},
        \\"attributes":[{"key":"user","value":{"kvlistValue":{"values":[{"key":"id","value":{"intValue":"0x2a"}},
        \\{"key":"authorization","value":{"stringValue":"private-attribute"}}]}}},
        \\{"key":"labels","value":{"arrayValue":{"values":[{"boolValue":false},{"bytesValue":"YWJj"}]}}}]}]}]}]}
    );
    const logged = try relay.serve(allocator, io, .{}, .{ .method = "POST", .url = "/api/browser/v1/logs?tenant=a", .body = &logs }, services);
    try std.testing.expectEqual(.ok, logged.status);
    try std.testing.expectEqualDeep(relay.Counts{ .signal = .logs, .relayed = 1, .not_allowed = 0, .over_limit = 0 }, capture.counts.?);
    const first = try std.json.parseFromSliceLeaky(Json, capture.arena, capture.logs.items[0], .{});
    const annotations = first.object.get("annotations").?.object;
    try std.testing.expectEqualStrings("Error", first.object.get("level").?.string);
    try std.testing.expectEqualStrings("click", first.object.get("message").?.object.get("event").?.string);
    try std.testing.expectEqualStrings("web", annotations.get("service.name").?.string);
    try std.testing.expectEqualStrings("Debug", annotations.get("otlp.severity").?.string);
    try std.testing.expectEqualStrings("trace-a", annotations.get("trace_id").?.string);
    try std.testing.expectEqual(42, annotations.get("user.id").?.integer);
    try std.testing.expect(!annotations.contains("user.authorization"));
    const labels = annotations.get("labels").?.array.items;
    try std.testing.expectEqual(false, labels[0].bool);
    try std.testing.expectEqualStrings("YWJj", labels[1].string);
    try std.testing.expect(std.mem.find(u8, capture.logs.items[0], "private-attribute") == null);

    var spans = Io.Reader.fixed(
        \\{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"failed request","startTimeUnixNano":"1000000",
        \\"endTimeUnixNano":"4500000","spanId":"span-a","parentSpanId":"parent-a",
        \\"status":{"code":2,"message":"provider Bearer example-fixture-token-not-a-secret"}}]}]}]}
    );
    const traced = try relay.serve(allocator, io, .{}, .{ .method = "POST", .url = "/v1/traces", .body = &spans }, services);
    try std.testing.expectEqual(.ok, traced.status);
    const second = try std.json.parseFromSliceLeaky(Json, capture.arena, capture.logs.items[1], .{});
    try std.testing.expectEqualStrings("Error", second.object.get("level").?.string);
    try std.testing.expectEqualStrings("parent-a", second.object.get("annotations").?.object.get("otlp.parent_span_id").?.string);
    try std.testing.expectEqual(3.5, second.object.get("annotations").?.object.get("otlp.duration_ms").?.float);
    try std.testing.expect(std.mem.find(u8, capture.logs.items[1], "example-fixture-token-not-a-secret") == null);

    var metrics = Io.Reader.fixed(
        \\{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"meter","unit":"ms","gauge":{"dataPoints":[
        \\{"asDouble":"NaN","sum":"Infinity"},{"asInt":"7","count":"32"},{"asDouble":3.5,"asInt":2} ]}}]}]}]}
    );
    const metered = try relay.serve(allocator, io, .{}, .{ .method = "POST", .url = "/v1/metrics", .body = &metrics }, services);
    try std.testing.expectEqual(.ok, metered.status);
    try std.testing.expectEqualDeep(relay.Counts{ .signal = .metrics, .relayed = 3, .not_allowed = 0, .over_limit = 0 }, capture.counts.?);
    try std.testing.expectEqual(5, capture.logs.items.len);
    const no_value = (try std.json.parseFromSliceLeaky(Json, capture.arena, capture.logs.items[2], .{})).object.get("annotations").?.object;
    try std.testing.expect(!no_value.contains("otlp.value") and !no_value.contains("otlp.sum"));
    const integer = (try std.json.parseFromSliceLeaky(Json, capture.arena, capture.logs.items[3], .{})).object.get("annotations").?.object;
    try std.testing.expectEqual(7, integer.get("otlp.value").?.integer);
    try std.testing.expectEqual(32, integer.get("otlp.count").?.integer);
    const real = (try std.json.parseFromSliceLeaky(Json, capture.arena, capture.logs.items[4], .{})).object.get("annotations").?.object;
    try std.testing.expectEqual(3.5, real.get("otlp.value").?.float);
}

test "OTLP relay applies admission limits before emitting and returns exact partial-success wire bytes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var storage: std.heap.ArenaAllocator = .init(allocator);
    defer storage.deinit();
    var capture: Capture = .{ .arena = storage.allocator() };
    const services = capture.services();
    var input = Io.Reader.fixed(
        \\{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"drop"}},
        \\{"body":{"stringValue":"keep"},"traceId":"trace-a"},{"body":{"stringValue":"keep"}},
        \\{"body":{}},{"body":{"stringValue":"keep"}}]}]}]}
    );
    const options: relay.Options = .{ .max_records = 2, .allow = .{ .records = &.{"keep"}, .fields = &.{"trace_id"} } };
    const accepted = try relay.serve(allocator, io, options, .{ .method = "POST", .url = "/v1/logs", .body = &input }, services);
    try std.testing.expectEqual(.ok, accepted.status);
    try std.testing.expectEqualDeep(relay.Counts{ .signal = .logs, .relayed = 2, .not_allowed = 2, .over_limit = 1 }, capture.counts.?);
    try std.testing.expectEqual(2, capture.logs.items.len);
    try std.testing.expectEqualStrings("{\"level\":\"Info\",\"message\":\"keep\",\"annotations\":{\"trace_id\":\"trace-a\"}}", capture.logs.items[0]);
    var output: Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    try accepted.writeBody(&output.writer);
    try std.testing.expectEqualStrings(
        \\{"partialSuccess":{"rejectedLogRecords":3,"errorMessage":"dropped 2 records off the allowlist; relayed the first 2 records"}}
    , output.written());

    var large = Io.Reader.fixed("0123456789");
    const overflow = try relay.serve(allocator, io, .{ .max_body_bytes = 5 }, .{ .method = "POST", .url = "/v1/logs", .body = &large }, services);
    try std.testing.expectEqual(.payload_too_large, overflow.status);
    try std.testing.expectEqual(6, large.seek);

    var bad = Io.Reader.fixed(
        \\{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"keep"}},{"attributes":[{}]}]}]}]}
    );
    const malformed = try relay.serve(allocator, io, options, .{ .method = "POST", .url = "/v1/logs", .body = &bad }, services);
    try std.testing.expectEqual(.bad_request, malformed.status);
    try std.testing.expectEqual(2, capture.logs.items.len);

    var unused = Io.Reader.fixed("unread");
    const get = try relay.serve(allocator, io, .{}, .{ .method = "GET", .url = "/v1/traces", .body = &unused }, services);
    try std.testing.expectEqual(.method_not_allowed, get.status);
    try std.testing.expectEqualStrings("POST", get.allow().?);
    const missing = try relay.serve(allocator, io, .{}, .{ .method = "POST", .url = "/v1/logs/other", .body = &unused }, services);
    try std.testing.expectEqual(.not_found, missing.status);
    try std.testing.expectEqual(0, unused.seek);
}

test "OTLP relay stops an unending reader and bounds JSON nesting outside strings" {
    const Stream = struct {
        reader: Io.Reader = .{ .vtable = &.{ .stream = next }, .buffer = &.{}, .seek = 0, .end = 0 },
        consumed: usize = 0,
        pulls: usize = 0,

        fn next(reader: *Io.Reader, writer: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const stream: *@This() = @fieldParentPtr("reader", reader);
            const chunk = limit.sliceConst(&@as([51]u8, @splat(' ')));
            stream.pulls += 1;
            if (stream.pulls > 3) return error.ReadFailed;
            try writer.writeAll(chunk);
            stream.consumed += chunk.len;
            return chunk.len;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var storage: std.heap.ArenaAllocator = .init(allocator);
    defer storage.deinit();
    var capture: Capture = .{ .arena = storage.allocator() };
    const services = capture.services();
    var unending: Stream = .{};
    const body = try relay.serve(allocator, io, .{ .max_body_bytes = 100 }, .{
        .method = "POST",
        .url = "/v1/metrics",
        .body = &unending.reader,
    }, services);
    try std.testing.expectEqual(.payload_too_large, body.status);
    try std.testing.expectEqual(2, unending.pulls);
    try std.testing.expectEqual(101, unending.consumed);
    try std.testing.expect(capture.counts == null);

    for ([_]usize{ relay.max_nesting - 1, relay.max_nesting }) |arrays| {
        const openings: [relay.max_nesting]u8 = @splat('[');
        const closings: [relay.max_nesting]u8 = @splat(']');
        const document = try std.fmt.allocPrint(capture.arena, "{{\"ignored\":{s}0{s},\"string\":\"{s}\"}}", .{
            openings[0..arrays], closings[0..arrays], &openings,
        });
        var reader = Io.Reader.fixed(document);
        const decoded = try relay.serve(allocator, io, .{}, .{ .method = "POST", .url = "/v1/logs", .body = &reader }, services);
        try std.testing.expectEqual(if (arrays == relay.max_nesting) relay.Status.bad_request else .ok, decoded.status);
    }

    var repaired = Io.Reader.fixed("\xef\xbb\xbf{\"resourceLogs\":[{\"scopeLogs\":[{\"logRecords\":[{\"body\":{\"stringValue\":\"a\xffb\"}}]}]}]}");
    const decoded = try relay.serve(allocator, io, .{}, .{ .method = "POST", .url = "/v1/logs", .body = &repaired }, services);
    try std.testing.expectEqual(.ok, decoded.status);
    const line = try std.json.parseFromSliceLeaky(Json, capture.arena, capture.logs.items[0], .{});
    try std.testing.expectEqualStrings("a\xef\xbf\xbdb", line.object.get("message").?.string);
}
