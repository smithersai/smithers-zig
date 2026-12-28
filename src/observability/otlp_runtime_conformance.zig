const builtin = @import("builtin");
const std = @import("std");
const binding = @import("../secrets/binding.zig");
const rpc = @import("../mcp/client_rpc.zig");
const common = @import("common.zig");
const native = @import("otlp_runtime.zig");
const otlp = @import("otlp.zig");

const Io = std.Io;
const Json = std.json.Value;
const testing = std.testing;

const Fixture = struct {
    address: Io.net.IpAddress,
    base: []const u8,
    pins: std.atomic.Value(usize) = .init(0),
    sleeps: std.atomic.Value(usize) = .init(0),
    head_received: ?*Io.Event = null,
    wrong_pin: bool = false,
    reject: bool = false,

    fn authority(fixture: *Fixture) native.Authority {
        return .{ .context = fixture, .pin = pin };
    }

    fn pin(context: ?*anyopaque, _: Io, url: binding.Redacted, method: native.AuthorityMethod, deadline: Io.Clock.Timestamp) rpc.Error!?Io.net.IpAddress {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        _ = fixture.pins.fetchAdd(1, .monotonic);
        const raw = url.reveal();
        if (fixture.reject or !std.mem.startsWith(u8, raw, fixture.base) or method != .post or deadline.clock != .awake) return null;
        var result = fixture.address;
        if (fixture.wrong_pin) result.setPort(result.getPort() +% 1);
        return result;
    }

    fn clock(fixture: *Fixture) common.Clock {
        return .{ .context = fixture, .now_fn = now, .sleep_fn = sleep, .monotonic_fn = common.Clock.standard.monotonic_fn };
    }

    fn now(context: ?*anyopaque, io: Io) i64 {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (fixture.head_received) |event| event.set(io);
        return 784111776000;
    }

    fn sleep(context: ?*anyopaque, _: Io, milliseconds: u32) Io.Cancelable!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        _ = fixture.sleeps.fetchAdd(milliseconds, .monotonic);
    }
};

fn instant(_: ?*anyopaque, _: Io) error{InvalidSpanTimestamp}!u64 {
    return 73;
}

fn fixedIds(_: ?*anyopaque, _: Io, bytes: []u8) void {
    @memset(bytes, 0x21);
}

pub fn loopback(comptime observation: type, comptime journal: type) !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = testing.allocator;
    var threaded: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(14) });
    defer threaded.deinit();
    const io = threaded.io();
    const local: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var collector = try local.listen(io, .{});
    defer collector.deinit(io);
    const address = collector.socket.address;
    const base = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/collector", .{address.getPort()});
    defer allocator.free(base);
    var fixture: Fixture = .{ .address = address, .base = base };
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const configured_resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture service" });
    defer configured_resource.deinit(allocator);
    const runtime = try native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = base, .headers = &.{.{ .name = "Authorization", .value = "Bearer synthetic-collector-auth" }} },
        .worker = .{ .batch_size = 8, .export_interval_ms = 60_000 },
    }, configured_resource, .{
        .authority = fixture.authority(),
        .clock = fixture.clock(),
        .privacy = observation.exporterPrivacy(&redactor),
        .registry = &registry,
    });
    defer runtime.deinit();
    const tracer = runtime.tracer(.{ .context = null, .now = instant }, .{ .context = null, .fill = fixedIds }, .{});
    var span = try tracer.begin(null, .{ .name = "synthetic request" });
    defer span.deinit();
    try testing.expectEqual(.recorded, try span.attribute(.{ .key = "api_key", .value = .{ .string = "synthetic-span-key" } }));
    try testing.expectEqual(.queued, try span.end(.success));
    try testing.expectEqual(@as(usize, 0), fixture.pins.load(.monotonic));

    var receiving = try io.concurrent(collectTraces, .{ allocator, io, &collector });
    defer _ = receiving.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic collector stopped with {s}", .{@errorName(err)}),
    };
    const deadline: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } };
    try runtime.worker.flush(deadline.toDeadline(io));
    try receiving.await(io);
    try testing.expectEqual(.drained, try runtime.shutdown());
    const captured = runtime.worker.stats(.traces);
    try testing.expectEqual(@as(usize, 1), captured.records_sent);
    try testing.expectEqual(@as(usize, 1), captured.successful_requests);
    try testing.expectEqual(@as(usize, 0), captured.records_dropped);
    try testing.expectEqual(@as(usize, 2), fixture.pins.load(.monotonic));
    try testing.expectEqual(@as(usize, 1000), fixture.sleeps.load(.monotonic));
}

fn collectTraces(allocator: std.mem.Allocator, io: Io, collector: *Io.net.Server) !void {
    var previous: ?[]u8 = null;
    defer if (previous) |body| allocator.free(body);
    for (0..2) |attempt| {
        const socket = try collector.accept(io);
        defer socket.close(io);
        var input_buffer: [8192]u8 = undefined;
        var output_buffer: [4096]u8 = undefined;
        var input = socket.reader(io, &input_buffer);
        var output = socket.writer(io, &output_buffer);
        var http: std.http.Server = .init(&input.interface, &output.interface);
        var request = try http.receiveHead();
        try testing.expectEqual(.POST, request.head.method);
        try testing.expectEqualStrings("/collector/v1/traces", request.head.target);
        var seen_authorization = false;
        var seen_type = false;
        var headers = request.iterateHeaders();
        while (headers.next()) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "authorization")) {
                seen_authorization = true;
                try testing.expectEqualStrings("Bearer synthetic-collector-auth", header.value);
            }
            if (std.ascii.eqlIgnoreCase(header.name, "content-type")) {
                seen_type = true;
                try testing.expectEqualStrings("application/json", header.value);
            }
            try testing.expect(!std.ascii.eqlIgnoreCase(header.name, "b3") and !std.ascii.eqlIgnoreCase(header.name, "traceparent"));
        }
        try testing.expect(seen_authorization and seen_type);
        var scratch: [1024]u8 = undefined;
        const body = try (try request.readerExpectContinue(&scratch)).allocRemaining(allocator, .limited(2048));
        defer allocator.free(body);
        try testing.expect(std.mem.indexOf(u8, body, "fixture service") != null);
        try testing.expect(std.mem.indexOf(u8, body, "synthetic request") != null);
        try testing.expect(std.mem.indexOf(u8, body, "[REDACTED]") != null);
        try testing.expect(std.mem.indexOf(u8, body, "synthetic-span-key") == null);
        try testing.expect(std.mem.indexOf(u8, body, "synthetic-collector-auth") == null);
        if (previous) |original| {
            try testing.expectEqualStrings(original, body);
        } else previous = try allocator.dupe(u8, body);
        const head = if (attempt == 0)
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 99999\r\n\r\n"
        else
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n";
        try output.interface.writeAll(head);
        try output.interface.flush();
        var tail: [1]u8 = undefined;
        var parts = [_][]u8{&tail};
        // The collector only closes after observing the client close without
        // waiting for the advertised response body.
        try testing.expectEqual(@as(usize, 0), try socket.read(io, &parts));
    }
}

pub fn refusal(comptime observation: type, comptime journal: type) !void {
    const allocator = testing.allocator;
    var threaded: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(10) });
    defer threaded.deinit();
    const io = threaded.io();
    const NoConnect = struct {
        calls: usize = 0,

        fn open(context: ?*anyopaque, _: Io, _: Io.net.IpAddress, _: Io.Clock.Timestamp) rpc.Error!Io.net.Stream {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            return error.ConnectionClosed;
        }
    };
    const base = "http://127.0.0.1:4318/collector";
    var fixture: Fixture = .{ .base = base, .address = .{ .ip4 = .loopback(4318) }, .wrong_pin = true };
    var registry: observation.metric.Registry = .{};
    var connection: NoConnect = .{};
    const redactor = journal.Redactor.structural;
    const configured_resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture service" });
    defer configured_resource.deinit(allocator);
    const services: native.Services = .{
        .authority = fixture.authority(),
        .connector = .{ .context = &connection, .open = NoConnect.open },
        .privacy = observation.exporterPrivacy(&redactor),
        .clock = fixture.clock(),
        .registry = &registry,
    };
    try testing.expectError(error.CollectorTrustUnavailable, native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = "https://collector.invalid" },
    }, configured_resource, services));
    try testing.expectError(error.InvalidOtlpOptions, native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = base, .headers = &.{.{ .name = "host", .value = "other.invalid" }} },
    }, configured_resource, services));
    try testing.expectError(error.InvalidExporterEndpoint, native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = "https://collector.invalid:0/base" },
    }, configured_resource, services));
    const runtime = try native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = base },
        .worker = .{ .batch_size = 2, .export_interval_ms = 60_000 },
    }, configured_resource, services);
    defer runtime.deinit();
    const now = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    const send = runtime.exporter.transport;
    try testing.expectError(error.Failed, send.post(send.context, io, .{
        .url = base ++ "/redirect",
        .headers = &.{},
        .body = "{}",
        .timeout = .{ .deadline = now },
    }));
    try testing.expectEqual(@as(usize, 0), fixture.pins.load(.monotonic));
    try testing.expectError(error.Failed, send.post(send.context, io, .{
        .url = base ++ "/v1/logs",
        .headers = &.{},
        .body = "{}",
        .timeout = .{ .deadline = now },
    }));
    try testing.expectEqual(@as(usize, 1), fixture.pins.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), connection.calls);
    fixture.reject = true;
    try testing.expectError(error.Failed, send.post(send.context, io, .{
        .url = base ++ "/v1/logs",
        .headers = &.{},
        .body = "{}",
        .timeout = .{ .deadline = now },
    }));
    try testing.expectEqual(@as(usize, 2), fixture.pins.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), connection.calls);
    try testing.expectEqual(.drained, try runtime.shutdown());
}

pub fn redirectAndTimeout(comptime observation: type, comptime journal: type) !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = testing.allocator;
    var threaded: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(14) });
    defer threaded.deinit();
    const io = threaded.io();
    const local: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var collector = try local.listen(io, .{});
    defer collector.deinit(io);
    const address = collector.socket.address;
    const base = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/collector", .{address.getPort()});
    defer allocator.free(base);
    var fixture: Fixture = .{ .address = address, .base = base };
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const configured_resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture" });
    defer configured_resource.deinit(allocator);
    const runtime = try native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = base },
        .worker = .{ .batch_size = 2, .export_interval_ms = 60_000 },
    }, configured_resource, .{
        .authority = fixture.authority(),
        .clock = fixture.clock(),
        .privacy = observation.exporterPrivacy(&redactor),
        .registry = &registry,
    });
    defer runtime.deinit();
    var rotating = try io.concurrent(holdConnection, .{ allocator, io, &collector, .redirect });
    defer _ = rotating.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic redirect collector stopped with {s}", .{@errorName(err)}),
    };
    const receipt = try runtime.exporter.exportRecords(io, .logs, &.{.{ .string = "ordinary fixture" }});
    try rotating.await(io);
    try testing.expectEqual(@as(usize, 0), receipt.records_sent);
    try testing.expectEqual(@as(usize, 1), receipt.records_dropped);
    try testing.expectEqual(@as(usize, 1), fixture.pins.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), fixture.sleeps.load(.monotonic));

    const target = try std.fmt.allocPrint(allocator, "{s}/v1/metrics", .{base});
    defer allocator.free(target);
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(500) });
    var stalled = try io.concurrent(holdConnection, .{ allocator, io, &collector, .stalled });
    defer _ = stalled.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic stalled collector stopped with {s}", .{@errorName(err)}),
    };
    const transport = runtime.exporter.transport;
    try testing.expectError(error.TimedOut, transport.post(transport.context, io, .{
        .url = target,
        .body = "{}",
        .headers = &.{},
        .timeout = .{ .deadline = deadline },
    }));
    try stalled.await(io);

    var late = try io.concurrent(holdConnection, .{ allocator, io, &collector, .stalled_body });
    defer _ = late.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic stalled body collector stopped with {s}", .{@errorName(err)}),
    };
    const receipt_deadline = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(500) });
    var sent: otlp.Exporter.Receipt = .{};
    try runtime.exporter.exportSnapshot(io, .metrics, &.{.{ .object = .empty }}, receipt_deadline, &sent);
    try late.await(io);
    try testing.expectEqual(@as(usize, 1), sent.records_sent);
    try testing.expectEqual(@as(usize, 0), sent.records_dropped);
    try testing.expectEqual(@as(u64, 1), sent.unreadable_responses);
    try testing.expect(!sent.transport_failure);
    try testing.expectEqual(@as(usize, 3), fixture.pins.load(.monotonic));
    try testing.expectEqual(.drained, try runtime.shutdown());
}

fn holdConnection(allocator: std.mem.Allocator, io: Io, collector: *Io.net.Server, mode: enum { redirect, stalled, stalled_body }) !void {
    const socket = try collector.accept(io);
    defer socket.close(io);
    var input_buffer: [8192]u8 = undefined;
    var output_buffer: [4096]u8 = undefined;
    var input = socket.reader(io, &input_buffer);
    var output = socket.writer(io, &output_buffer);
    var http: std.http.Server = .init(&input.interface, &output.interface);
    var request = try http.receiveHead();
    try testing.expectEqual(.POST, request.head.method);
    try testing.expectEqualStrings(switch (mode) {
        .redirect => "/collector/v1/logs",
        .stalled, .stalled_body => "/collector/v1/metrics",
    }, request.head.target);
    var scratch: [1024]u8 = undefined;
    const body = try (try request.readerExpectContinue(&scratch)).allocRemaining(allocator, .limited(2048));
    defer allocator.free(body);
    if (mode == .stalled_body) {
        try output.interface.writeAll(json_head ++ "Content-Length: 2\r\n\r\n{");
        try output.interface.flush();
    } else if (mode == .redirect) {
        try output.interface.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /collector/v1/logs\r\nContent-Length: 99999\r\n\r\n");
        try output.interface.flush();
    }
    var tail: [1]u8 = undefined;
    var parts = [_][]u8{&tail};
    try testing.expectEqual(@as(usize, 0), try socket.read(io, &parts));
}

pub fn shutdownDuringBody(comptime observation: type, comptime journal: type) !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = testing.allocator;
    var threaded: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(14) });
    defer threaded.deinit();
    const io = threaded.io();
    const local: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var collector = try local.listen(io, .{});
    defer collector.deinit(io);
    const address = collector.socket.address;
    const base = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/collector", .{address.getPort()});
    defer allocator.free(base);
    var head_received: Io.Event = .unset;
    var fixture: Fixture = .{ .address = address, .base = base, .head_received = &head_received };
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture" });
    defer resource.deinit(allocator);
    const runtime = try native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = base },
        .worker = .{ .batch_size = 1, .shutdown_timeout_ms = 0 },
    }, resource, .{
        .authority = fixture.authority(),
        .clock = fixture.clock(),
        .privacy = observation.exporterPrivacy(&redactor),
        .registry = &registry,
    });
    defer runtime.deinit();
    var stalled = try io.concurrent(holdConnection, .{ allocator, io, &collector, .stalled_body });
    defer _ = stalled.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic shutdown collector stopped with {s}", .{@errorName(err)}),
    };
    try testing.expectEqual(.queued, try runtime.worker.offer(.metrics, .{ .object = .empty }));
    // The exchange reads the wall clock after receiving the head. Parsing
    // it and marking the JSON body precede the next cancellation point.
    try head_received.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } });
    try testing.expectEqual(.timed_out, try runtime.shutdown());
    try stalled.await(io);
    const receipt = runtime.worker.stats(.metrics);
    try testing.expectEqual(@as(usize, 1), receipt.successful_requests);
    try testing.expectEqual(@as(usize, 1), receipt.records_sent);
    try testing.expectEqual(@as(usize, 0), receipt.records_dropped);
    try testing.expectEqual(@as(u64, 1), receipt.unreadable_responses);
    try testing.expect(!receipt.transport_failure);
    try testing.expectEqual(@as(u64, 1), registry.count(.observability_otlp_unreadable_responses));
    try testing.expectEqual(@as(u64, 0), registry.count(.observability_otlp_records_dropped));
    try testing.expectEqual(@as(u64, 0), registry.count(.observability_otlp_dropped));
    try testing.expectEqual(@as(usize, 1), fixture.pins.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), fixture.sleeps.load(.monotonic));
}

pub fn partialSuccess(comptime observation: type, comptime journal: type) !void {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = testing.allocator;
    var threaded: Io.Threaded = .init(allocator, .{ .concurrent_limit = .limited(14) });
    defer threaded.deinit();
    const io = threaded.io();
    const local: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var collector = try local.listen(io, .{});
    defer collector.deinit(io);
    const address = collector.socket.address;
    const base = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/collector", .{address.getPort()});
    defer allocator.free(base);
    var fixture: Fixture = .{ .address = address, .base = base };
    var registry: observation.metric.Registry = .{};
    const redactor = journal.Redactor.structural;
    const resource = try observation.resource.Resource.make(allocator, .{ .service_name = "fixture" });
    defer resource.deinit(allocator);
    const runtime = try native.Runtime.start(allocator, io, .{
        .exporter = .{ .base_url = base, .max_records = 1 },
        .worker = .{ .batch_size = 16, .export_interval_ms = 60_000 },
    }, resource, .{
        .authority = fixture.authority(),
        .clock = fixture.clock(),
        .privacy = observation.exporterPrivacy(&redactor),
        .registry = &registry,
    });
    defer runtime.deinit();
    var receiving = try io.concurrent(collectReplies, .{ allocator, io, &collector });
    defer _ = receiving.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("synthetic partial success collector stopped with {s}", .{@errorName(err)}),
    };
    const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(3) } };
    const worker = &runtime.worker;
    for (0..8) |_| try testing.expectEqual(.queued, try worker.offer(.logs, .{ .object = .empty }));
    try worker.flush(timeout);
    // Neither a rejection nor an unreadable response disables the signal.
    for ([_]common.Signal{ .logs, .traces, .metrics }) |signal| {
        try testing.expectEqual(.queued, try worker.offer(signal, .{ .object = .empty }));
        try worker.flush(timeout);
    }
    try testing.expectEqual(@as(usize, 11), fixture.pins.load(.monotonic));
    try receiving.await(io);
    try testing.expectEqual(.drained, try runtime.shutdown());
    const logs = worker.stats(.logs);
    try testing.expectEqual(@as(usize, 9), logs.records_sent);
    try testing.expectEqual(@as(usize, 9), logs.successful_requests);
    try testing.expectEqual(@as(usize, 0), logs.records_dropped);
    try testing.expect(!logs.transport_failure);
    try testing.expectEqual(@as(u64, 2), logs.rejected_log_records);
    try testing.expectEqual(@as(u64, 0), logs.rejected_spans);
    try testing.expectEqual(@as(u64, 5), logs.unreadable_responses);
    try testing.expectEqual(@as(u64, 1), worker.stats(.traces).rejected_spans);
    try testing.expectEqual(@as(u64, 42), worker.stats(.metrics).rejected_data_points);
    try testing.expectEqual(@as(u64, 2), registry.count(.observability_otlp_rejected_log_records));
    try testing.expectEqual(@as(u64, 1), registry.count(.observability_otlp_rejected_spans));
    try testing.expectEqual(@as(u64, 42), registry.count(.observability_otlp_rejected_data_points));
    try testing.expectEqual(@as(u64, 5), registry.count(.observability_otlp_unreadable_responses));
    try testing.expectEqual(@as(u64, 0), registry.count(.observability_otlp_records_dropped));
    try testing.expectEqual(@as(u64, 0), registry.count(.observability_otlp_dropped));
    try testing.expectEqual(@as(usize, 0), fixture.sleeps.load(.monotonic));
}

const json_head = "HTTP/1.1 200 OK\r\nContent-Type: Application/JSON; charset=utf-8\r\n";
fn fixedReply(comptime json: []const u8) []const u8 {
    return json_head ++ std.fmt.comptimePrint("Content-Length: {d}\r\n\r\n", .{json.len}) ++ json;
}

fn collectReplies(allocator: std.mem.Allocator, io: Io, collector: *Io.net.Server) !void {
    const chunk = "\"partialSuccess\":{\"rejectedLogRecords\":1}}";
    const chunked = json_head ++ "Transfer-Encoding: chunked\r\n\r\n";
    const replies = [_][]const u8{
        fixedReply("{\"partialSuccess\":{\"rejectedLogRecords\":\"1\",\"errorMessage\":\"private\"}}"),
        chunked ++ "1\r\n{\r\n" ++ std.fmt.comptimePrint("{x}\r\n", .{chunk.len}) ++ chunk ++ "\r\n0\r\n\r\n",
        fixedReply("{\"partialSuccess\":{\"rejectedLogRecords\":0,\"errorMessage\":\"warning\"}}"),
        fixedReply("{\"partialSuccess\":{\"rejectedSpans\":1}}"),
        fixedReply("bad json"),
        json_head ++ "Content-Length: 3\r\n\r\n{}",
        json_head ++ "Content-Length: 16385\r\n\r\n",
        chunked ++ "2\r\n{}\r\n",
        fixedReply("{}"),
        fixedReply("{\"partialSuccess\":{\"rejectedSpans\":1}}"),
        fixedReply("{\"partialSuccess\":{\"rejectedDataPoints\":\"42\"}}"),
    };
    for (replies) |reply| {
        const socket = try collector.accept(io);
        defer socket.close(io);
        var input_buffer: [8192]u8 = undefined;
        var output_buffer: [4096]u8 = undefined;
        var input = socket.reader(io, &input_buffer);
        var output = socket.writer(io, &output_buffer);
        var http: std.http.Server = .init(&input.interface, &output.interface);
        var request = try http.receiveHead();
        var scratch: [1024]u8 = undefined;
        const body = try (try request.readerExpectContinue(&scratch)).allocRemaining(allocator, .limited(2048));
        defer allocator.free(body);
        try output.interface.writeAll(reply);
        try output.interface.flush();
    }
}
