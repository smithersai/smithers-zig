const std = @import("std");

const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(2) } };

pub fn scopeLifecycle(comptime observation: type, comptime journal: type) !void {
    const Harness = struct {
        posts: [3]std.atomic.Value(usize) = @splat(.init(0)),
        samples: std.atomic.Value(usize) = .init(0),
        private_seen: std.atomic.Value(bool) = .init(false),

        fn post(context: *anyopaque, _: std.Io, request: observation.otlp.Transport.Request) observation.otlp.Transport.SendError!observation.otlp.Transport.Answer {
            const harness: *@This() = @ptrCast(@alignCast(context));
            const labels = [_][]const u8{ "/v1/traces", "/v1/metrics", "/v1/logs" };
            for (labels, 0..) |suffix, index| if (std.mem.endsWith(u8, request.url, suffix)) {
                _ = harness.posts[index].fetchAdd(1, .monotonic);
                break;
            } else {};
            if (std.mem.find(u8, request.body, "fixture-private") != null) harness.private_seen.store(true, .monotonic);
            return .{ .status = 200 };
        }

        fn sample(context: *anyopaque, arena: std.mem.Allocator, _: std.Io) (std.mem.Allocator.Error || std.Io.Cancelable)![]const std.json.Value {
            const harness: *@This() = @ptrCast(@alignCast(context));
            _ = harness.samples.fetchAdd(1, .monotonic);
            return arena.dupe(std.json.Value, &.{.{ .object = .empty }});
        }
    };
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(3) });
    defer threaded.deinit();
    const io = threaded.io();
    var harness: Harness = .{};
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture" });
    defer resource.deinit(allocator);
    var exporter = try observation.otlp.Exporter.init(allocator, .{ .base_url = "https://collector.invalid/otel" }, resource, observation.exporterPrivacy(&redactor), .{ .context = &harness, .post = Harness.post }, .standard, &registry);
    defer exporter.deinit();
    var scope = try observation.otlp_scope.ScopedExporter.init(io, &exporter, .{
        .export_interval_ms = 60_000,
        .metrics = .{ .context = &harness, .snapshot = Harness.sample },
    });
    defer scope.deinit();
    try scope.start();
    const input = try std.json.parseFromSlice(std.json.Value, allocator, "{\"authorization\":\"fixture-private\"}", .{});
    try std.testing.expectEqual(.queued, try scope.offer(.logs, input.value));
    input.deinit();
    try std.testing.expectEqual(.queued, try scope.offer(.traces, .{ .object = .empty }));
    try scope.flush(timeout);
    for (&harness.posts) |*counter| try std.testing.expectEqual(@as(usize, 1), counter.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), scope.stats(.logs).records_sent);
    try std.testing.expectEqual(@as(usize, 1), harness.samples.load(.monotonic));
    try std.testing.expect(!harness.private_seen.load(.monotonic));
    try std.testing.expectEqual(.queued, try scope.offer(.logs, .{ .object = .empty }));
    try std.testing.expectEqual(.drained, try scope.shutdown());
    try std.testing.expectEqual(@as(usize, 2), scope.stats(.logs).records_sent);
    try std.testing.expectEqual(@as(usize, 2), harness.samples.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 2), harness.posts[1].load(.monotonic));
    try std.testing.expectEqual(.closed, try scope.offer(.logs, .{ .object = .empty }));
    try std.testing.expectEqual(.drained, try scope.shutdown());
    try std.testing.expectError(error.ExporterClosed, scope.flush(timeout));
}

pub fn queuedBackpressure(comptime observation: type, comptime journal: type) !void {
    const Harness = struct {
        posted: std.Io.Event = .unset,
        stalled: std.Io.Event = .unset,
        canceled: std.atomic.Value(bool) = .init(false),
        calls: std.atomic.Value(usize) = .init(0),

        fn post(context: *anyopaque, io: std.Io, _: observation.otlp.Transport.Request) observation.otlp.Transport.SendError!observation.otlp.Transport.Answer {
            const harness: *@This() = @ptrCast(@alignCast(context));
            _ = harness.calls.fetchAdd(1, .monotonic);
            harness.posted.set(io);
            harness.stalled.wait(io) catch |err| {
                harness.canceled.store(true, .monotonic);
                return err;
            };
            return .{ .status = 204 };
        }
    };
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(3) });
    defer threaded.deinit();
    const io = threaded.io();
    var harness: Harness = .{};
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture" });
    defer resource.deinit(allocator);
    var exporter = try observation.otlp.Exporter.init(allocator, .{ .base_url = "https://collector.invalid/otel" }, resource, observation.exporterPrivacy(&redactor), .{ .context = &harness, .post = Harness.post }, .standard, &registry);
    defer exporter.deinit();
    var scope = try observation.otlp_scope.ScopedExporter.init(io, &exporter, .{ .batch_size = 3, .export_interval_ms = 60_000, .shutdown_timeout_ms = 20 });
    defer scope.deinit();
    try scope.start();
    for (0..2) |_| try std.testing.expectEqual(.queued, try scope.offer(.logs, .{ .object = .empty }));
    const brief: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(2) } };
    try std.testing.expectError(error.Timeout, scope.flush(brief));
    try harness.posted.waitTimeout(io, timeout);
    for (0..3) |_| try std.testing.expectEqual(.queued, try scope.offer(.logs, .{ .object = .empty }));
    try std.testing.expectEqual(.dropped, try scope.offer(.logs, .{ .object = .empty }));
    try std.testing.expectEqual(.timed_out, try scope.shutdown());
    try std.testing.expect(harness.canceled.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), harness.calls.load(.monotonic));
    // Two in flight, three queued, one refused at admission.
    try std.testing.expectEqual(@as(usize, 6), scope.stats(.logs).records_dropped);
    try std.testing.expectEqual(@as(u64, 6), registry.count(.observability_otlp_records_dropped));
    try std.testing.expectEqual(@as(u64, 3), registry.count(.observability_otlp_dropped));
}

pub fn virtualInterval(comptime observation: type, comptime journal: type) !void {
    const Harness = struct {
        clock: std.atomic.Value(i64) = .init(0),
        release: std.Io.Event = .unset,
        posted: std.Io.Event = .unset,
        calls: std.atomic.Value(usize) = .init(0),

        fn now(context: ?*anyopaque, _: std.Io) i64 {
            const harness: *@This() = @ptrCast(@alignCast(context.?));
            return harness.clock.load(.monotonic);
        }

        fn post(context: *anyopaque, io: std.Io, _: observation.otlp.Transport.Request) observation.otlp.Transport.SendError!observation.otlp.Transport.Answer {
            const harness: *@This() = @ptrCast(@alignCast(context));
            const call = harness.calls.fetchAdd(1, .monotonic);
            harness.posted.set(io);
            if (call == 0) try harness.release.wait(io);
            return .{ .status = if (call == 0) 403 else 204 };
        }
    };
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(3) });
    defer threaded.deinit();
    const io = threaded.io();
    var harness: Harness = .{};
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture" });
    defer resource.deinit(allocator);
    const clock: observation.Clock = .{ .context = &harness, .now_fn = Harness.now, .sleep_fn = observation.Clock.standard.sleep_fn };
    var exporter = try observation.otlp.Exporter.init(allocator, .{ .base_url = "https://collector.invalid/otel" }, resource, observation.exporterPrivacy(&redactor), .{ .context = &harness, .post = Harness.post }, clock, &registry);
    defer exporter.deinit();
    var scope = try observation.otlp_scope.ScopedExporter.init(io, &exporter, .{});
    defer scope.deinit();
    try scope.start();
    try std.testing.expectEqual(.queued, try scope.offer(.logs, .{ .object = .empty }));
    try std.testing.expectEqual(.queued, try scope.offer(.logs, .{ .object = .empty }));
    harness.clock.store(1000, .monotonic);
    scope.wake();
    try harness.posted.waitTimeout(io, timeout);
    // Admission continues during the POST. A failed POST discards this queued prefix.
    try std.testing.expectEqual(.queued, try scope.offer(.logs, .{ .object = .empty }));
    harness.release.set(io);
    try scope.flush(timeout);
    try std.testing.expectEqual(@as(u64, 3), registry.count(.observability_otlp_records_dropped));
    try std.testing.expectEqual(.dropped, try scope.offer(.logs, .{ .object = .empty }));
    try std.testing.expectEqual(.queued, try scope.offer(.traces, .{ .object = .empty }));
    try scope.flush(timeout);
    try std.testing.expectEqual(@as(usize, 2), harness.calls.load(.monotonic));
    harness.clock.store(61_000, .monotonic);
    try std.testing.expectEqual(.queued, try scope.offer(.logs, .{ .object = .empty }));
    try scope.flush(timeout);
    try std.testing.expectEqual(.drained, try scope.shutdown());
    try std.testing.expectEqual(@as(usize, 3), harness.calls.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), scope.stats(.logs).records_sent);
    try std.testing.expectEqual(@as(usize, 4), scope.stats(.logs).records_dropped);
    try std.testing.expectEqual(@as(u64, 4), registry.count(.observability_otlp_records_dropped));
    try std.testing.expectEqual(@as(u64, 1), registry.count(.observability_otlp_dropped));
    try std.testing.expectEqual(@as(usize, 1), scope.stats(.traces).records_sent);
}
