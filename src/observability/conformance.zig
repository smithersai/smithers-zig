const std = @import("std");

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
            return .{ .status = if (harness.calls == 1) 503 else 200 };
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
}
