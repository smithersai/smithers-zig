const std = @import("std");
const trace = @import("trace.zig");
const worker = @import("otlp_scope.zig");
const canonical = @import("../canonical.zig");
const scope_api = @import("../scope.zig");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const barrier: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } };

const TimeAndIds = struct {
    timestamp: u64 = 0,
    next: u8 = 10,

    fn clock(fixture: *TimeAndIds) trace.Clock {
        return .{ .context = fixture, .now = now };
    }

    fn ids(fixture: *TimeAndIds) trace.IdSource {
        return .{ .context = fixture, .fill = fill };
    }

    fn now(context: ?*anyopaque, _: std.Io) error{InvalidSpanTimestamp}!u64 {
        const self: *TimeAndIds = @ptrCast(@alignCast(context.?));
        return self.timestamp;
    }

    fn fill(context: ?*anyopaque, _: std.Io, bytes: []u8) void {
        const self: *TimeAndIds = @ptrCast(@alignCast(context.?));
        @memset(bytes, self.next);
        self.next += 1;
    }
};

const Collector = struct {
    count: usize = 0,
    last_status: i64 = -1,
    last_dropped_attributes: i64 = -1,
    last_dropped_events: i64 = -1,
    last_attribute: i64 = -1,

    fn service(collector: *Collector) trace.Sink {
        return .{ .context = collector, .offer = offer };
    }

    fn offer(context: *anyopaque, _: std.Io, row: Json) (Allocator.Error || std.Io.Cancelable)!worker.Offer {
        const self: *Collector = @ptrCast(@alignCast(context));
        self.count += 1;
        self.last_status = row.object.get("status").?.object.get("code").?.integer;
        self.last_dropped_attributes = row.object.get("droppedAttributesCount").?.integer;
        self.last_dropped_events = row.object.get("droppedEventsCount").?.integer;
        const attrs = row.object.get("attributes").?.array.items;
        if (attrs.len != 0 and attrs[0].object.get("value").?.object.get("intValue") != null) {
            self.last_attribute = attrs[0].object.get("value").?.object.get("intValue").?.integer;
        }
        return .queued;
    }
};

pub fn scopeAndCapacity() !void {
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: TimeAndIds = .{ .timestamp = 5 };
    var collector: Collector = .{};
    const tracer: trace.Tracer = .{
        .allocator = allocator,
        .io = io,
        .clock = fixture.clock(),
        .ids = fixture.ids(),
        .sink = collector.service(),
        .options = .{ .limits = .{ .attributes = 1, .events = 0, .links = 0, .bytes = 11 } },
    };

    var span = try tracer.begin(null, .{ .name = "scope-owned" });
    defer span.deinit();
    var scope: scope_api.Scope = .init(allocator, io, .sequential);
    defer {
        var close = scope.close(.success);
        close.deinit();
    }
    try span.bindScope(&scope);
    try testing.expectEqual(.recorded, try span.attribute(.{ .key = "count", .value = .{ .integer = 1000 } }));
    try testing.expectEqual(.recorded, try span.attribute(.{ .key = "count", .value = .{ .integer = 200000 } }));
    try testing.expectEqual(.dropped, try span.attribute(.{ .key = "other", .value = .{ .integer = 4 } }));
    try testing.expectEqual(.dropped, try span.attribute(.{ .key = "count", .value = .{ .string = "rejected update" } }));
    try testing.expectEqual(.dropped, try span.event(.{ .name = "bounded", .timestamp_ns = 7 }));
    try testing.expectEqual(.dropped, try span.link(.{ .context = span.current() }));
    fixture.timestamp = 90;
    var closed = scope.close(.{ .failure = error.SyntheticFailure });
    defer closed.deinit();
    var cursor: usize = 0;
    try testing.expectEqual(@as(?anyerror, null), closed.nextFailure(&cursor));
    try testing.expectEqual(@as(usize, 1), collector.count);
    try testing.expectEqual(@as(i64, 2), collector.last_status);
    try testing.expectEqual(@as(i64, 2), collector.last_dropped_attributes);
    try testing.expectEqual(@as(i64, 2), collector.last_dropped_events);
    try testing.expectEqual(@as(i64, 200000), collector.last_attribute);
    const ended = span.readStatus().ended;
    try testing.expectEqual(@as(u64, 90), ended.end_ns);
    try testing.expectEqual(.failure, ended.outcome);
    try testing.expectEqual(.already_ended, try span.end(.success));
    try testing.expectEqual(.ignored, try span.attribute(.{ .key = "", .value = .null }));
    try testing.expectEqual(.ignored, try span.event(.{ .name = "", .timestamp_ns = 7 }));
    try testing.expectEqual(.ignored, try span.link(.{ .context = span.current() }));
    try testing.expectEqual(@as(usize, 1), collector.count);
}

pub fn samplingAndContext() !void {
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: TimeAndIds = .{};
    var collector: Collector = .{};
    const tracer: trace.Tracer = .{
        .allocator = allocator,
        .io = io,
        .clock = fixture.clock(),
        .ids = fixture.ids(),
        .sink = collector.service(),
        .options = .{ .minimum = .{ .level = .warn }, .timing = false },
    };
    const remote = try trace.Context.external("11111111111111111111111111111111", "2222222222222222", false);
    var inherited = try tracer.begin(remote, .{ .name = "no-sample", .level = .warn });
    defer inherited.deinit();
    try testing.expect(!inherited.current().sampled);
    try testing.expectEqualSlices(u8, &remote.ids.trace_id, &inherited.current().ids.trace_id);
    try testing.expectEqual(.suppressed, try inherited.end(.success));
    var explicit = try tracer.begin(remote, .{ .name = "force-sample", .sampled = true, .parent = .{ .external = inherited.current() } });
    defer explicit.deinit();
    try testing.expect(explicit.current().sampled);
    try testing.expectEqualSlices(u8, &inherited.current().ids.span_id, &explicit.parent.?.ids.span_id);
    fixture.timestamp = 100;
    try testing.expectEqual(.queued, try explicit.end(.interrupted));
    try testing.expectEqual(@as(u64, 0), explicit.readStatus().ended.end_ns);
    var fresh = try tracer.begin(remote, .{ .name = "a-new-root", .level = .warn, .parent = .root });
    defer fresh.deinit();
    try testing.expect(fresh.parent == null);
    try testing.expect(fresh.current().sampled);
    try testing.expect(!std.mem.eql(u8, &remote.ids.trace_id, &fresh.current().ids.trace_id));
    const entry = fresh.current().log(.{ .level = .warn, .message = .{ .string = "fixture" } });
    try testing.expectEqual(fresh.current().ids, entry.span.?);
    try testing.expectError(error.InvalidSpanIdentity, trace.Context.external("wrong", "2222222222222222", true));
    try testing.expectError(error.InvalidSpanIdentity, trace.Context.external("00000000000000000000000000000000", "2222222222222222", true));
}

const golden =
    \\[
    \\ {"name":"child","kind":3,"startTimeUnixNano":"7","endTimeUnixNano":"11","attributes":[
    \\  {"key":"api_key","value":{"stringValue":"[REDACTED]"}},
    \\  {"key":"inputTokens","value":{"intValue":42}},
    \\  {"key":"nested","value":{"stringValue":"{\"items\":[{\"token\":\"[REDACTED]\",\"safe\":\"keep\"}]}"}},
    \\  {"key":"integerAsFloat","value":{"intValue":7}},
    \\  {"key":"array","value":{"arrayValue":{"values":[{"intValue":1},{"stringValue":"x"},{"boolValue":true},{"stringValue":"null"}]}}}],
    \\ "droppedAttributesCount":0,"events":[
    \\  {"name":"fixture.event","timeUnixNano":"8","attributes":[{"key":"cookie","value":{"stringValue":"[REDACTED]"}},{"key":"safe","value":{"stringValue":"visible"}}],"droppedAttributesCount":0},
    \\  {"name":"exception","timeUnixNano":"11","droppedAttributesCount":0,"attributes":[
    \\   {"key":"exception.type","value":{"stringValue":"SyntheticFailure"}},
    \\   {"key":"exception.message","value":{"stringValue":"synthetic failure"}},
    \\   {"key":"exception.stacktrace","value":{"stringValue":"SyntheticFailure: synthetic failure\n    at fixture (fixture.ts:1:1)"}}]}],
    \\ "droppedEventsCount":0,"status":{"code":2,"message":"synthetic failure"},
    \\ "links":[{"traceId":"11111111111111111111111111111111","spanId":"2222222222222222","attributes":[{"key":"linkNote","value":{"stringValue":"portable"}}],"droppedAttributesCount":0}],"droppedLinksCount":0},
    \\ {"name":"canceled","kind":1,"startTimeUnixNano":"12","endTimeUnixNano":"13","attributes":[{"key":"effect.fiber.interrupted","value":{"boolValue":true}}],"droppedAttributesCount":0,"events":[],"droppedEventsCount":0,"status":{"code":0},"links":[],"droppedLinksCount":0},
    \\ {"name":"success","kind":2,"startTimeUnixNano":"20","endTimeUnixNano":"23","attributes":[{"key":"opaque","value":{"stringValue":"{  \"z\" : 1, \"a\": 9007199254740993 }"}}],"droppedAttributesCount":0,"events":[],"droppedEventsCount":0,"status":{"code":1},"links":[],"droppedLinksCount":0}
    \\]
;

pub fn collectorOracle(comptime observation: type, comptime journal: type) !void {
    const Transport = struct {
        allocator: Allocator,
        body: ?[]const u8 = null,
        calls: usize = 0,
        mutex: std.Io.Mutex = .init,

        fn post(context: *anyopaque, io: std.Io, request: observation.otlp.Transport.Request) observation.otlp.Transport.SendError!observation.otlp.Transport.Answer {
            const self: *@This() = @ptrCast(@alignCast(context));
            try self.mutex.lock(io);
            defer self.mutex.unlock(io);
            if (!std.mem.eql(u8, request.url, "https://fixture.invalid/v1/traces") or request.timeout != .deadline) return error.Failed;
            self.calls += 1;
            if (self.body != null) return error.Failed;
            self.body = self.allocator.dupe(u8, request.body) catch return error.Failed;
            return .{ .status = 204 };
        }

        fn now(_: ?*anyopaque, _: std.Io) i64 {
            return 0;
        }
    };
    const allocator = testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(3) });
    defer threaded.deinit();
    const io = threaded.io();
    var transport: Transport = .{ .allocator = allocator };
    defer if (transport.body) |bytes| allocator.free(bytes);
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const resource = try observation.resource.Resource.make(allocator, .{ .service_name = "test fixture" });
    defer resource.deinit(allocator);
    var exporter = try observation.otlp.Exporter.init(allocator, .{
        .base_url = "https://fixture.invalid",
        .scope_name = "effect",
        .scope_version = "4.1.1",
    }, resource, observation.exporterPrivacy(&redactor), .{
        .context = &transport,
        .post = Transport.post,
    }, .{ .context = null, .now_fn = Transport.now, .sleep_fn = observation.Clock.standard.sleep_fn }, &registry);
    defer exporter.deinit();
    var queue = try observation.otlp_scope.ScopedExporter.init(io, &exporter, .{ .batch_size = 16, .export_interval_ms = 60_000 });
    defer queue.deinit();
    try queue.start();
    var fixture: TimeAndIds = .{ .timestamp = 5 };
    const tracer: trace.Tracer = .{
        .allocator = allocator,
        .io = io,
        .clock = fixture.clock(),
        .ids = fixture.ids(),
        .sink = trace.Sink.otlp(&queue),
        .options = .{ .spans = &.{ "child", "canceled", "success" } },
    };
    const external = try trace.Context.external("11111111111111111111111111111111", "2222222222222222", true);
    var hidden = try tracer.begin(external, .{ .name = "filtered-parent" });
    defer hidden.deinit();
    fixture.timestamp = 7;

    const data = try std.json.parseFromSlice(Json, allocator,
        \\{"nested":{"items":[{"token":"synthetic-nested-marker","safe":"keep"}]},
        \\ "array":[1,"x",true,null],"event":{"cookie":"synthetic-event-marker","safe":"visible"},
        \\ "link":{"linkNote":"portable"}}
    , .{});
    var data_live = true;
    defer if (data_live) data.deinit();
    const fields = data.value.object;
    var child = try tracer.begin(hidden.current(), .{
        .name = "child",
        .kind = .client,
        .attributes = &.{
            .{ .key = "api_key", .value = .{ .string = "synthetic-key-marker" } },
            .{ .key = "inputTokens", .value = .{ .integer = 42 } },
            .{ .key = "nested", .value = fields.get("nested").? },
        },
    });
    defer child.deinit();
    try testing.expectEqual(.recorded, try child.attribute(.{ .key = "integerAsFloat", .value = .{ .float = 7.0 } }));
    try testing.expectEqual(.recorded, try child.attribute(.{ .key = "array", .value = fields.get("array").? }));
    try testing.expectEqual(.recorded, try child.event(.{ .name = "fixture.event", .timestamp_ns = 8, .attributes = fields.get("event").?.object }));
    try testing.expectEqual(.recorded, try child.link(.{ .context = external, .attributes = fields.get("link").?.object }));
    data.deinit();
    data_live = false;
    fixture.timestamp = 11;
    try testing.expectEqual(.queued, try child.end(.{ .failure = &.{.{
        .name = "SyntheticFailure",
        .message = "synthetic failure",
        .stack = "SyntheticFailure: synthetic failure\n    at fixture (fixture.ts:1:1)",
    }} }));
    try testing.expectEqual(.ignored, try child.attribute(.{ .key = "late", .value = .{ .string = "ignored" } }));
    fixture.timestamp = 22;
    try testing.expectEqual(.already_ended, try child.end(.success));
    fixture.timestamp = 12;
    var canceled = try tracer.begin(external, .{ .name = "canceled" });
    defer canceled.deinit();
    fixture.timestamp = 13;
    try testing.expectEqual(.queued, try canceled.end(.interrupted));
    fixture.timestamp = 20;
    var successful = try tracer.begin(external, .{ .name = "success", .kind = .server, .parent = .root });
    defer successful.deinit();
    try testing.expectEqual(.recorded, try successful.attribute(.{ .key = "opaque", .value = .{ .string = "{  \"z\" : 1, \"a\": 9007199254740993 }" } }));
    fixture.timestamp = 23;
    try testing.expectEqual(.queued, try successful.end(.success));
    var unsampled = try tracer.begin(external, .{ .name = "child", .sampled = false });
    defer unsampled.deinit();
    try testing.expectEqual(.suppressed, try unsampled.end(.success));
    fixture.timestamp = 40;
    try testing.expectEqual(.suppressed, try hidden.end(.success));
    try queue.flush(barrier);
    try testing.expectEqual(.drained, try queue.shutdown());
    try testing.expectEqual(@as(usize, 3), queue.stats(.traces).records_sent);
    try testing.expectEqual(@as(usize, 1), transport.calls);
    const body = transport.body orelse return error.TestMissingBatch;
    try testing.expect(std.mem.find(u8, body, "synthetic-key-marker") == null);
    try testing.expect(std.mem.find(u8, body, "synthetic-nested-marker") == null);
    try testing.expect(std.mem.find(u8, body, "synthetic-event-marker") == null);

    const parsed = try std.json.parseFromSlice(Json, allocator, body, .{});
    defer parsed.deinit();
    const scope = parsed.value.object.get("resourceSpans").?.array.items[0].object.get("scopeSpans").?.array.items[0].object;
    const instrumentation = scope.get("scope").?.object;
    try testing.expectEqualStrings("effect", instrumentation.get("name").?.string);
    try testing.expectEqualStrings("4.1.1", instrumentation.get("version").?.string);
    const spans = scope.get("spans").?.array;
    try testing.expectEqual(@as(usize, 3), spans.items.len);
    const root_context = hidden.current();
    try testing.expectEqualStrings(&std.fmt.bytesToHex(root_context.ids.trace_id, .lower), spans.items[0].object.get("traceId").?.string);
    try testing.expectEqualStrings(&std.fmt.bytesToHex(root_context.ids.span_id, .lower), spans.items[0].object.get("parentSpanId").?.string);
    for (spans.items) |*value| {
        _ = value.object.orderedRemove("traceId");
        _ = value.object.orderedRemove("spanId");
        _ = value.object.orderedRemove("parentSpanId");
    }
    const expected = try std.json.parseFromSlice(Json, allocator, golden, .{});
    defer expected.deinit();
    const frozen = try canonical.serialize(allocator, expected.value);
    defer allocator.free(frozen);
    const actual = try canonical.serialize(allocator, .{ .array = spans });
    defer allocator.free(actual);
    try testing.expectEqualStrings(frozen, actual);

    const private = try std.json.parseFromSlice(Json, allocator,
        \\{"status":{"code":2,"message":"synthetic failure Bearer fixture-span-secret"},
        \\ "events":[{"attributes":[{"key":"exception.stacktrace","value":{"stringValue":"Bearer fixture-stack-secret"}}]}],
        \\ "ordinary":{"key":"fixture-ordinary-secret","value":false},"args":["--password","fixture-arg-secret"]}
    , .{});
    defer private.deinit();
    const safe = (try exporter.capture(io, .traces, private.value, exporter.recordBudget(.traces))) orelse return error.TestMissingBatch;
    defer allocator.free(safe.bytes);
    try testing.expect(std.mem.find(u8, safe.bytes, "fixture-span-secret") == null);
    try testing.expect(std.mem.find(u8, safe.bytes, "fixture-stack-secret") == null);
    try testing.expect(std.mem.find(u8, safe.bytes, "fixture-ordinary-secret") == null);
    try testing.expect(std.mem.find(u8, safe.bytes, "fixture-arg-secret") == null);
    try testing.expect(std.mem.find(u8, safe.bytes, "exception.stacktrace") != null);
}

pub fn failureOwnership() !void {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(allocator: Allocator) !void {
            var fixture: TimeAndIds = .{};
            var capture: Collector = .{};
            const tracer: trace.Tracer = .{
                .allocator = allocator,
                .io = testing.io,
                .clock = fixture.clock(),
                .ids = fixture.ids(),
                .sink = capture.service(),
            };
            var span = try tracer.begin(null, .{ .name = "allocation-fixture" });
            defer span.deinit();
            _ = try span.attribute(.{ .key = "start", .value = .{ .integer = 42 } });
            _ = try span.event(.{ .name = "visited", .timestamp_ns = 1 });
            _ = try span.link(.{ .context = span.current() });
            _ = try span.end(.{ .failure = &.{.{ .name = "SyntheticFailure", .message = "failed" }} });
            try testing.expectEqual(@as(usize, 1), capture.count);
        }
    }.run, .{});
}
