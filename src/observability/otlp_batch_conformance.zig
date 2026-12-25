//! Request partitions come from the pinned internal/split.ts over the same
//! metrics (@smthrs/observability at 22e35152356d4d1a9f46e8e93a26be620af7a1a6).
const std = @import("std");
const observability = @import("../observability.zig");
const common = @import("common.zig");
const metric = @import("metric.zig");
const otlp = @import("otlp.zig");
const resource = @import("resource.zig");
const scoped = @import("otlp_scope.zig");
const wire = @import("wire.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Redactor = @FieldType(observability.Runtime, "redactor");
const redactor: Redactor = .structural;

/// Records each request as `metric:points` words. A point's `asInt` names it.
const Collector = struct {
    storage: Allocator,
    shapes: std.ArrayList([]const u8) = .empty,
    points: usize = 0,
    largest: usize = 0,
    refuse_after: usize = std.math.maxInt(usize),
    stall_after: usize = std.math.maxInt(usize),
    private_seen: bool = false,

    fn post(context: *anyopaque, io: Io, request: otlp.Transport.Request) otlp.Transport.SendError!otlp.Transport.Answer {
        const collector: *Collector = @ptrCast(@alignCast(context));
        if (collector.shapes.items.len >= collector.stall_after) {
            io.sleep(.fromSeconds(60), .awake) catch return error.Canceled;
        }
        if (collector.shapes.items.len >= collector.refuse_after) return .{ .status = 403 };
        collector.read(request.body) catch return error.Failed;
        return .{ .status = 200 };
    }

    fn read(collector: *Collector, body: []const u8) !void {
        collector.largest = @max(collector.largest, body.len);
        if (std.mem.find(u8, body, "made-up-secret") != null) collector.private_seen = true;
        const parsed = try std.json.parseFromSlice(Json, collector.storage, body, .{});
        defer parsed.deinit();
        const batch = parsed.value.object.get("resourceMetrics").?.array.items[0];
        const scope = batch.object.get("scopeMetrics").?.array.items[0];
        var shape: Io.Writer.Allocating = .init(collector.storage);
        errdefer shape.deinit();
        for (scope.object.get("metrics").?.array.items, 0..) |item, index| {
            if (index != 0) try shape.writer.writeByte(' ');
            try shape.writer.print("{s}:", .{item.object.get("name").?.string});
            const data = item.object.get("sum") orelse item.object.get("gauge") orelse continue;
            for (data.object.get("dataPoints").?.array.items) |point| {
                try shape.writer.writeAll(point.object.get("asInt").?.string);
                collector.points += 1;
            }
        }
        try collector.shapes.append(collector.storage, try shape.toOwnedSlice());
    }

    fn deinit(collector: *Collector) void {
        for (collector.shapes.items) |shape| collector.storage.free(shape);
        collector.shapes.deinit(collector.storage);
    }

    fn expectShapes(collector: *const Collector, expected: []const []const u8) !void {
        try testing.expectEqual(expected.len, collector.shapes.items.len);
        for (expected, collector.shapes.items) |want, got| try testing.expectEqualStrings(want, got);
    }
};

fn instantSleep(_: ?*anyopaque, _: Io, _: u32) Io.Cancelable!void {}

const clock: common.Clock = .{ .context = null, .now_fn = common.Clock.standard.now_fn, .sleep_fn = instantSleep };

fn makeExporter(allocator: Allocator, collector: *Collector, registry: *metric.Registry, limits: struct { bytes: usize = otlp.max_request_bytes, records: usize = 1000 }) !otlp.Exporter {
    const described = try resource.Resource.make(allocator, .{ .service_name = "fixture" });
    defer described.deinit(allocator);
    return .init(allocator, .{
        .base_url = "http://127.0.0.1:4318",
        .max_bytes = limits.bytes,
        .max_records = limits.records,
    }, described, observability.exporterPrivacy(&redactor), .{ .context = collector, .post = Collector.post }, clock, registry);
}

fn parse(arena: Allocator, source: []const u8) ![]const Json {
    return (try std.json.parseFromSliceLeaky(Json, arena, source, .{})).array.items;
}

const fixture =
    \\[{"name":"a","sum":{"aggregationTemporality":2,"isMonotonic":true,"dataPoints":[
    \\{"asInt":"0"},{"asInt":"1","attributes":[{"key":"api_key","value":{"stringValue":"made-up-secret"}}]},{"asInt":"2"},{"asInt":"3"},{"asInt":"4"}]}},
    \\{"name":"b","gauge":{"dataPoints":[{"asInt":"5"},{"asInt":"6"}]}},
    \\{"name":"empty","sum":{"dataPoints":[]}},{"name":"c","gauge":{"dataPoints":[{"asInt":"7"}]}}]
;

test "OTLP metric points share the record limit and split like the pin" {
    const cases = [_]struct { usize, []const []const u8 }{
        .{ 1, &.{ "a:0", "a:1", "a:2", "a:3", "a:4", "b:5", "b:6", "empty:", "c:7" } },
        .{ 2, &.{ "a:01", "a:23", "a:4 b:5", "b:6 empty:", "c:7" } },
        .{ 3, &.{ "a:012", "a:34 b:5", "b:6 empty: c:7" } },
        .{ 4, &.{ "a:0123", "a:4 b:56 empty:", "c:7" } },
        .{ 100, &.{"a:01234 b:56 empty: c:7"} },
    };
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const records = try parse(scratch.allocator(), fixture);
    for (cases) |case| {
        var collector: Collector = .{ .storage = testing.allocator };
        defer collector.deinit();
        var registry: metric.Registry = .{};
        var exporter = try makeExporter(testing.allocator, &collector, &registry, .{ .records = case[0] });
        defer exporter.deinit();
        const receipt = try exporter.exportRecords(testing.io, .metrics, records);
        try collector.expectShapes(case[1]);
        try testing.expectEqual(otlp.Exporter.Receipt{ .records_sent = 9, .successful_requests = case[1].len }, receipt);
        try testing.expect(!collector.private_seen);
        try testing.expectEqual(@as(u64, 0), registry.count(.observability_otlp_dropped));
    }
}

test "OTLP metric points stay under the byte limit and lose only an oversized point" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const large = try arena.alloc(u8, 700);
    @memset(large, 'x');
    const source = try std.fmt.allocPrint(arena,
        \\[{{"name":"a","sum":{{"dataPoints":[{{"asInt":"0"}},{{"asInt":"1","note":"{s}"}},{{"asInt":"2"}},{{"asInt":"3"}},{{"asInt":"4"}},{{"asInt":"5"}},{{"asInt":"6"}},{{"asInt":"7"}}]}}}}]
    , .{large});
    var collector: Collector = .{ .storage = testing.allocator };
    defer collector.deinit();
    var registry: metric.Registry = .{};
    var exporter = try makeExporter(testing.allocator, &collector, &registry, .{ .bytes = 700 });
    defer exporter.deinit();
    const receipt = try exporter.exportRecords(testing.io, .metrics, try parse(arena, source));
    try testing.expectEqual(@as(usize, 7), receipt.records_sent);
    try testing.expectEqual(@as(usize, 1), receipt.records_dropped);
    try testing.expectEqual(@as(u64, 1), registry.count(.observability_otlp_dropped));
    try testing.expect(collector.largest <= 700);
    const joined = try std.mem.concat(arena, u8, collector.shapes.items);
    const order = try std.mem.replaceOwned(u8, arena, joined, "a:", "");
    try testing.expectEqualStrings("0234567", order);
}

test "OTLP metric with more points than one privacy pass admits is delivered whole" {
    const series = 1500;
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var counter: metric.Labelled(&.{ "level", "record", "code", "area" }) = .{};
    defer counter.deinit(testing.allocator);
    for (0..series) |index| {
        var code: [8]u8 = undefined;
        try counter.add(testing.allocator, .{ "error", "failed", try std.fmt.bufPrint(&code, "c{d}", .{index}), "none" }, 1);
    }
    const records = try wire.metrics(arena, try counter.points(arena, "many", "Many series"), .{ .start_ms = 1, .now_ms = 2 });
    var collector: Collector = .{ .storage = testing.allocator };
    defer collector.deinit();
    var registry: metric.Registry = .{};
    var exporter = try makeExporter(testing.allocator, &collector, &registry, .{});
    defer exporter.deinit();
    const receipt = try exporter.exportRecords(testing.io, .metrics, records);
    try testing.expectEqual(otlp.Exporter.Receipt{ .records_sent = series, .successful_requests = 2 }, receipt);
    try testing.expectEqual(@as(usize, series), collector.points);
    for (collector.shapes.items) |shape| try testing.expectEqual(@as(usize, 1), std.mem.count(u8, shape, "many:"));
}

test "OTLP metric receipt counts the points behind a refused request" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const records = try parse(scratch.allocator(), fixture);
    var collector: Collector = .{ .storage = testing.allocator, .refuse_after = 1 };
    defer collector.deinit();
    var registry: metric.Registry = .{};
    var exporter = try makeExporter(testing.allocator, &collector, &registry, .{ .records = 4 });
    defer exporter.deinit();
    const receipt = try exporter.exportRecords(testing.io, .metrics, records);
    try testing.expectEqual(otlp.Exporter.Receipt{ .records_sent = 4, .records_dropped = 5, .successful_requests = 1, .transport_failure = true }, receipt);
}

test "scoped OTLP splits an offered metric by its points" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const records = try parse(scratch.allocator(), fixture);
    var threaded: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(3) });
    defer threaded.deinit();
    const io = threaded.io();
    var collector: Collector = .{ .storage = testing.allocator };
    defer collector.deinit();
    var registry: metric.Registry = .{};
    var exporter = try makeExporter(testing.allocator, &collector, &registry, .{ .records = 3 });
    defer exporter.deinit();
    var scope = try scoped.ScopedExporter.init(io, &exporter, .{ .export_interval_ms = 60_000 });
    defer scope.deinit();
    try scope.start();
    for (records) |record| try testing.expectEqual(.queued, try scope.offer(.metrics, record));
    try testing.expectEqual(.drained, try scope.shutdown());
    try collector.expectShapes(&.{ "a:012", "a:34 b:5", "b:6 empty: c:7" });
    try testing.expectEqual(@as(usize, 9), scope.stats(.metrics).records_sent);
}

test "scoped OTLP counts the points a canceled shutdown leaves behind" {
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const records = try parse(scratch.allocator(), fixture);
    const Source = struct {
        records: []const Json,

        fn snapshot(context: *anyopaque, _: Allocator, _: Io) (Allocator.Error || Io.Cancelable)![]const Json {
            const source: *const @This() = @ptrCast(@alignCast(context));
            return source.records;
        }
    };
    var source: Source = .{ .records = records };
    for ([_]bool{ false, true }) |sampled| {
        // A shared pool may still hold the first scope's threads when the second starts.
        var threaded: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(3) });
        defer threaded.deinit();
        const io = threaded.io();
        var collector: Collector = .{ .storage = testing.allocator, .stall_after = 1 };
        defer collector.deinit();
        var registry: metric.Registry = .{};
        var exporter = try makeExporter(testing.allocator, &collector, &registry, .{ .records = 4 });
        defer exporter.deinit();
        var scope = try scoped.ScopedExporter.init(io, &exporter, .{
            .shutdown_timeout_ms = 400,
            .metrics = if (sampled) .{ .context = &source, .snapshot = Source.snapshot } else null,
        });
        defer scope.deinit();
        try scope.start();
        if (!sampled) for (records) |record| try testing.expectEqual(.queued, try scope.offer(.metrics, record));
        try testing.expectEqual(.timed_out, try scope.shutdown());
        const receipt = scope.stats(.metrics);
        try testing.expectEqual(@as(usize, 4), receipt.records_sent);
        try testing.expectEqual(@as(usize, 5), receipt.records_dropped);
    }
}

test "scoped OTLP counts the queued points behind a refused or stalled request" {
    const Gate = struct {
        entered: Io.Event = .unset,
        open: Io.Event = .unset,

        fn post(context: *anyopaque, io: Io, _: otlp.Transport.Request) otlp.Transport.SendError!otlp.Transport.Answer {
            const gate: *@This() = @ptrCast(@alignCast(context));
            gate.entered.set(io);
            gate.open.wait(io) catch return error.Canceled;
            return .{ .status = 403 };
        }
    };
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    const records = try parse(scratch.allocator(), fixture);
    for ([_]bool{ true, false }) |answers| {
        var threaded: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(3) });
        defer threaded.deinit();
        const io = threaded.io();
        var collector: Collector = .{ .storage = testing.allocator };
        defer collector.deinit();
        var gate: Gate = .{};
        var registry: metric.Registry = .{};
        var exporter = try makeExporter(testing.allocator, &collector, &registry, .{});
        defer exporter.deinit();
        exporter.transport = .{ .context = &gate, .post = Gate.post };
        var scope = try scoped.ScopedExporter.init(io, &exporter, .{ .batch_size = 1, .shutdown_timeout_ms = if (answers) 3000 else 100 });
        defer scope.deinit();
        try scope.start();
        try testing.expectEqual(.queued, try scope.offer(.metrics, records[0]));
        gate.entered.waitUncancelable(io);
        // This one waits behind the request that is refused or never answered.
        try testing.expectEqual(.queued, try scope.offer(.metrics, records[1]));
        if (answers) gate.open.set(io);
        try testing.expectEqual(@as(scoped.Shutdown, if (answers) .drained else .timed_out), try scope.shutdown());
        try testing.expectEqual(@as(usize, 7), scope.stats(.metrics).records_dropped);
    }
}

test "OTLP metric splitting releases every allocation" {
    const Case = struct {
        fn run(allocator: Allocator, records: []const Json) !void {
            var collector: Collector = .{ .storage = testing.allocator };
            defer collector.deinit();
            var registry: metric.Registry = .{};
            var exporter = try makeExporter(allocator, &collector, &registry, .{ .records = 2 });
            defer exporter.deinit();
            const receipt = try exporter.exportRecords(testing.io, .metrics, records);
            try testing.expectEqual(@as(usize, 9), receipt.records_sent);
        }
    };
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    try testing.checkAllAllocationFailures(testing.allocator, Case.run, .{try parse(scratch.allocator(), fixture)});
}
