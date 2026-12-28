const std = @import("std");

pub fn effectPrinting(comptime observation: type) !void {
    const Output = struct {
        bytes: std.Io.Writer.Allocating,
        count: usize = 0,

        fn write(context: *anyopaque, _: std.Io, event: observation.console.Event) anyerror!void {
            const capture: *@This() = @ptrCast(@alignCast(context));
            const writer = &capture.bytes.writer;
            if (capture.count != 0) try writer.writeByte(',');
            capture.count += 1;
            const method = switch (event.method) {
                .group_collapsed => "groupCollapsed",
                .group_end => "groupEnd",
                else => @tagName(event.method),
            };
            try writer.writeByte('[');
            try std.json.Stringify.encodeJsonString(method, .{}, writer);
            for (event.arguments) |argument| {
                try writer.writeByte(',');
                try std.json.Stringify.value(argument, .{}, writer);
            }
            try writer.writeByte(']');
        }

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 1234;
        }
    };
    const allocator = std.testing.allocator;
    var output: Output = .{ .bytes = .init(allocator) };
    defer output.bytes.deinit();
    var input = try std.json.parseFromSlice(std.json.Value, allocator,
        \\{"message":["safe",{"z":1,"10":"ten","2":"two","a":2}],
        \\ "annotations":{"z":7,"trace_id":"callers-trace","zone":"fixture"},
        \\ "failure":{"name":"FixtureError","message":"bad state","stack":"FixtureError: bad state\n    at fixture (fixture.js:2:3)\n    at Generator.next\n    at internal","cause":{"message":"nested\nagain"}}}
    , .{});
    defer input.deinit();
    const runtime: observation.Runtime = .{
        .allocator = allocator,
        .io = std.testing.io,
        .clock = .{ .context = null, .now_fn = Output.now, .sleep_fn = observation.Clock.standard.sleep_fn },
        .redactor = .structural,
    };
    const event: observation.Log = .{
        .level = .warn,
        .message = .null,
        .message_parts = input.value.object.get("message").?.array.items,
        .annotations = input.value.object.get("annotations").?.object,
        .cause = &.{ .{ .interrupt = 9 }, .{ .fail = input.value.object.get("failure").? }, .{ .die = .{ .bool = false } } },
        .fiber_id = 42,
        .span = .{ .trace_id = @splat(2), .span_id = @splat(3) },
        .spans = &.{ .{ .label = "phase \u{a0}=\"", .started_ms = 1100 }, .{ .label = "phase \u{a0}=\"", .started_ms = 1250 } },
        .log_to_stderr = true,
    };
    const cause = "FixtureError: bad state\\n    at fixture (fixture.js:2:3) {\\n  [cause]: Error: nested\\n  again\\n}\\nError: Unknown error: false";
    const structured = try observation.snapshot(runtime, event, .structured, 4096);
    defer allocator.free(structured);
    try std.testing.expectEqualStrings(
        "{\"message\":[\"safe\",{\"2\":\"two\",\"10\":\"ten\",\"z\":1,\"a\":2}],\"level\":\"WARN\",\"timestamp\":\"1970-01-01T00:00:01.234Z\",\"cause\":\"" ++
            cause ++ "\",\"annotations\":{\"trace_id\":\"callers-trace\",\"span_id\":\"0303030303030303\",\"z\":7,\"zone\":\"fixture\"},\"spans\":{\"phase \u{a0}=\\\"\":-16},\"fiberId\":\"#42\"}",
        structured,
    );

    var logger: observation.ConsoleLogger = .{ .runtime = runtime, .sink = .{ .context = &output, .write = Output.write } };
    try std.testing.expect(try logger.log(event));
    try std.testing.expectStringStartsWith(output.bytes.written(), "[\"log\",\"{");
    output.bytes.clearRetainingCapacity();
    output.count = 0;

    logger.style = .{ .pretty = .{ .timezone_offset_minutes = 60 } };
    try std.testing.expect(try logger.log(event));
    try std.testing.expectEqualStrings(
        "[\"error\",\"[01:00:01.234] WARN (#42) phase____=134ms phase____=-16ms: safe\"],[\"group\"],[\"error\",\"" ++ cause ++
            "\"],[\"error\",{\"2\":\"two\",\"10\":\"ten\",\"z\":1,\"a\":2}],[\"error\",\"z:\",7],[\"error\",\"trace_id:\",\"callers-trace\"],[\"error\",\"zone:\",\"fixture\"],[\"groupEnd\"]",
        output.bytes.written(),
    );
    output.bytes.clearRetainingCapacity();
    output.count = 0;

    logger.style = .{ .pretty = .{ .mode = .browser, .colors = true, .timezone_offset_minutes = 60 } };
    try std.testing.expect(try logger.log(event));
    try std.testing.expectEqualStrings(
        "[\"groupCollapsed\",\"%c[01:00:01.234] %cWARN%c (#42) phase____=134ms phase____=-16ms: %csafe\",\"color:gray\",\"color:orange\",\"\",\"color:deepskyblue\"],[\"error\",\"" ++ cause ++
            "\"],[\"log\",{\"2\":\"two\",\"10\":\"ten\",\"z\":1,\"a\":2}],[\"log\",\"%cz:\",\"color:gray\",7],[\"log\",\"%ctrace_id:\",\"color:gray\",\"callers-trace\"],[\"log\",\"%czone:\",\"color:gray\",\"fixture\"],[\"groupEnd\"]",
        output.bytes.written(),
    );

    var interrupted = event;
    interrupted.cause = &.{ .{ .interrupt = 9 }, .{ .interrupt = null } };
    const line = try observation.snapshot(runtime, interrupted, .structured, 4096);
    defer allocator.free(line);
    try std.testing.expect(std.mem.find(u8, line, "InterruptError: All fibers interrupted without error {\\n  [cause]: InterruptCause: The fiber was interrupted by:\\n      at fiber (#9)\\n      at fiber (unknown)\\n}") != null);

    const durable = try observation.snapshot(runtime, event, .durable, 4096);
    defer allocator.free(durable);
    try std.testing.expect(std.mem.find(u8, durable, "\"cause\":{\"reasons\":[{\"_tag\":\"Interrupt\",\"fiberId\":9}") != null);
}

pub fn effectPrivacy(comptime observation: type) !void {
    const Harness = struct {
        calls: usize = 0,

        fn notify(context: *anyopaque, _: std.Io, call: observation.console.Event) anyerror!void {
            const capture: *@This() = @ptrCast(@alignCast(context));
            capture.calls += 1;
            var serialized: std.Io.Writer.Allocating = .init(std.testing.allocator);
            defer serialized.deinit();
            try std.json.Stringify.value(call.arguments, .{}, &serialized.writer);
            try std.testing.expect(std.mem.find(u8, serialized.written(), "fixture-sensitive") == null);
        }
    };
    var harness: Harness = .{};
    var logger: observation.ConsoleLogger = .{
        .runtime = .{ .allocator = std.testing.allocator, .io = std.testing.io, .clock = .standard, .redactor = .structural },
        .sink = .{ .context = &harness, .write = Harness.notify },
    };
    var input = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"authorization\":\"fixture-sensitive\"}", .{});
    defer input.deinit();
    var event: observation.Log = .{
        .level = .debug,
        .message = .{ .string = "Bearer fixture-sensitive" },
        .cause = &.{.{ .die = .{ .string = "Bearer fixture-sensitive" } }},
        .annotations = input.value.object,
    };
    try std.testing.expect(!try logger.log(event));
    try std.testing.expectEqual(@as(usize, 0), harness.calls);
    event.level = .err;
    try std.testing.expect(try logger.log(event));
    try std.testing.expectEqual(@as(usize, 1), harness.calls);
    logger.style = .{ .pretty = .{ .tty_groups = false } };
    try std.testing.expect(try logger.log(event));
    try std.testing.expectEqual(@as(usize, 4), harness.calls);
}

pub fn durableSink(comptime observation: type, comptime journal: type) !void {
    const allocator = std.testing.allocator;
    var memory: journal.MemoryStore = .init(allocator);
    defer memory.deinit();
    const stream: journal.Journal = .{
        .io = std.testing.io,
        .store = memory.store(),
        .redactor = .structural,
        .digest = .standard,
    };
    var adaptor: observation.DurableJournalSink = .{ .journal = stream, .allocator = allocator, .fence = .unfenced };
    var metrics: observation.metric.Registry = .{};
    var forward = try observation.JournalLogger.init(.{
        .io = std.testing.io,
        .allocator = allocator,
        .clock = .standard,
        .redactor = .structural,
    }, adaptor.delivery(), &metrics, .{ .run_id = "observed-run" });
    defer forward.deinit();
    const log: observation.Log = .{ .level = .info, .message = .{
        .string = "same",
    }, .fiber_id = 7 };
    _ = try forward.offer(log);
    _ = try forward.offer(log);
    try std.testing.expectEqual(@as(usize, 2), (try forward.drain(2)).accepted);
    var entries = try stream.entries(allocator, .{ .run_id = "observed-run", .limit = 2 });
    defer entries.deinit();
    try std.testing.expectEqual(@as(usize, 2), entries.entries.len);
    try std.testing.expectEqualStrings("telemetry.log", entries.entries[0].event_type);
    try std.testing.expectEqual(@as(u64, 0), entries.entries[0].source_seq);
    try std.testing.expectEqual(@as(u64, 1), entries.entries[1].source_seq);
}

pub fn journalQueue(comptime observation: type) !void {
    const metric = observation.metric;
    const JournalDelivery = observation.JournalDelivery;
    const JournalLogger = observation.JournalLogger;
    const Log = observation.Log;
    const allocator = std.testing.allocator;
    var metrics: metric.Registry = .{};
    const Harness = struct {
        calls: usize = 0,

        fn emit(context: *anyopaque, _: std.Io, event: JournalDelivery.Event) anyerror!JournalDelivery.Receipt {
            const harness: *@This() = @ptrCast(@alignCast(context));
            harness.calls += 1;
            try std.testing.expectEqualStrings("run-42", event.run_id);
            try std.testing.expectEqualStrings("flows/observability/logger", event.source_id);
            try std.testing.expectEqualStrings("telemetry.log", event.event_type);
            try std.testing.expect(std.mem.find(u8, event.payload_json, "\"_tag\":\"Fail\"") != null);
            try std.testing.expect(std.mem.find(u8, event.payload_json, "\"_tag\":\"Interrupt\"") != null);
            try std.testing.expect(std.mem.find(u8, event.payload_json, "[REDACTED]") != null);
            try std.testing.expect(std.mem.find(u8, event.payload_json, "sensitive-marker") == null);
            return .accepted;
        }
    };
    var harness: Harness = .{};
    var forward = try JournalLogger.init(.{
        .io = std.testing.io,
        .allocator = allocator,
        .clock = .standard,
        .redactor = .structural,
    }, .{ .context = &harness, .emit = Harness.emit }, &metrics, .{ .run_id = "run-42", .capacity = 1 });
    defer forward.deinit();
    const event: Log = .{
        .level = .warn,
        .message = .{ .string = "{\"api_key\":\"sensitive-marker\"}" },
        .cause = &.{ .{ .fail = .{ .string = "declared" } }, .{ .interrupt = null } },
    };
    try std.testing.expectEqual(JournalLogger.Offer.accepted, try forward.offer(event));
    try std.testing.expectEqual(JournalLogger.Offer.dropped, try forward.offer(event));
    const drained = try forward.drain(1);
    try std.testing.expectEqual(@as(usize, 1), drained.accepted);
    try std.testing.expectEqual(@as(usize, 1), harness.calls);
    try std.testing.expectEqual(@as(u64, 1), metrics.count(.observability_log_dropped));
}

pub fn otlpRetry(comptime observation: type, comptime journal: type) !void {
    const metric = observation.metric;
    const otlp = observation.otlp;
    const resource = observation.resource;
    const Json = std.json.Value;
    const allocator = std.testing.allocator;
    const Harness = struct {
        calls: usize = 0,
        sleeps: usize = 0,
        second_status: u16 = 503,

        fn post(
            context: *anyopaque,
            _: std.Io,
            request: otlp.Transport.Request,
        ) otlp.Transport.SendError!otlp.Transport.Answer {
            const harness: *@This() = @ptrCast(@alignCast(context));
            defer harness.calls += 1;
            if (!std.mem.eql(u8, request.url, "https://collector.test/otel/v1/logs") or request.timeout != .deadline) {
                return error.Failed;
            }
            const body = std.json.parseFromSlice(Json, std.testing.allocator, request.body, .{}) catch
                return error.Failed;
            defer body.deinit();
            if (body.value.object.get("resourceLogs") == null) return error.Failed;
            if (std.mem.find(u8, request.body, "sensitive-marker") != null or
                std.mem.find(u8, request.body, "[REDACTED]") == null) return error.Failed;
            const expected_id: []const u8 = if (harness.calls == 0) "first-id" else "second-id";
            if (std.mem.find(u8, request.body, expected_id) == null) return error.Failed;
            return .{ .status = if (harness.calls == 1) harness.second_status else 200 };
        }

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 0;
        }

        fn sleep(context: ?*anyopaque, _: std.Io, _: u32) std.Io.Cancelable!void {
            const harness: *@This() = @ptrCast(@alignCast(context orelse return error.Canceled));
            harness.sleeps += 1;
        }
    };
    var harness: Harness = .{};
    var registry: metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const configured = try resource.Resource.make(allocator, .{ .service_name = "flow-test" });
    defer configured.deinit(allocator);
    var exporter = try otlp.Exporter.init(allocator, .{
        .base_url = "https://collector.test/otel/",
        .max_records = 1,
        .max_bytes = 1024,
    }, configured, observation.exporterPrivacy(&redactor), .{ .context = &harness, .post = Harness.post }, .{
        .context = &harness,
        .now_fn = Harness.now,
        .sleep_fn = Harness.sleep,
    }, &registry);
    defer exporter.deinit();
    const input = try std.json.parseFromSlice(Json, allocator,
        \\[{"id":"first-id","attributes":[{"key":"api_key","value":{"stringValue":"sensitive-marker"}}]},
        \\{"id":"second-id","attributes":[{"key":"api_key","value":{"stringValue":"sensitive-marker"}}]}]
    , .{});
    defer input.deinit();
    const result = try exporter.exportRecords(std.testing.io, .logs, input.value.array.items);
    try std.testing.expectEqual(@as(usize, 2), result.records_sent);
    try std.testing.expectEqual(@as(usize, 0), result.records_dropped);
    try std.testing.expectEqual(@as(usize, 3), harness.calls);
    try std.testing.expectEqual(@as(usize, 1), harness.sleeps);
    try std.testing.expectEqual(@as(u64, 0), registry.count(.observability_otlp_records_dropped));

    // Discard one oversized record, send the first split, then lose the refused split and its tail.
    harness = .{ .second_status = 403 };
    const pair = input.value.array.items;
    const oversized: [1200]u8 = @splat('x');
    const mixed = [_]Json{ .{ .string = &oversized }, pair[0], pair[1], pair[1], pair[1] };
    const refused = try exporter.exportRecords(std.testing.io, .logs, &mixed);
    try std.testing.expectEqual(@as(usize, 2), harness.calls);
    try std.testing.expectEqual(@as(usize, 1), refused.records_sent);
    try std.testing.expectEqual(@as(usize, 4), refused.records_dropped);
    try std.testing.expectEqual(@as(u64, 4), registry.count(.observability_otlp_records_dropped));
    try std.testing.expectEqual(@as(u64, 2), registry.count(.observability_otlp_dropped));

    // Model all four permits held. No request is attempted for the saturated batch.
    exporter.in_flight.store(4, .monotonic);
    const saturated = try exporter.exportRecords(std.testing.io, .logs, pair);
    exporter.in_flight.store(0, .monotonic);
    try std.testing.expectEqual(@as(usize, 2), harness.calls);
    try std.testing.expectEqual(@as(usize, 2), saturated.records_dropped);
    try std.testing.expectEqual(@as(u64, 6), registry.count(.observability_otlp_records_dropped));
    try std.testing.expectEqual(@as(u64, 3), registry.count(.observability_otlp_dropped));
}
