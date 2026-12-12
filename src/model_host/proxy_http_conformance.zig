const std = @import("std");
const builtin = @import("builtin");
const client_proxy = @import("../model/proxy.zig");
const server_proxy = @import("../model/proxy_server.zig");
const model = @import("../model/route.zig");
const failure = @import("../model/failure.zig");
const timing = @import("../model/timing.zig");
const observation = @import("../model/proxy_observation.zig");
const observability = @import("../observability.zig");
const native = @import("proxy_http.zig");
const transport = @import("http.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

test "native proxy client and admitted host stream over loopback before settling correlated usage" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    var http: std.http.Client = .{ .allocator = allocator, .io = io };
    defer http.deinit();
    var http_transport: transport.HttpTransport = .{ .allocator = allocator, .client = &http, .allow_loopback_http = true };
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const url = try std.fmt.allocPrint(scratch, "http://127.0.0.1:{d}/model?version=1", .{listener.socket.address.getPort()});
    var client_telemetry: Telemetry = .{ .allocator = allocator, .id_seed = 0x30 };
    defer client_telemetry.deinit();
    var server_telemetry: Telemetry = .{ .allocator = allocator, .id_seed = 0x40 };
    defer server_telemetry.deinit();
    const labels: []const observation.Label = &.{ .{ .key = "service", .value = "fixture" }, .{ .key = "outcome", .value = "configured" } };
    var host: Host = .{ .observations = server_telemetry.services(io, labels) };
    var future = try io.concurrent(Host.answer, .{ &host, allocator, io, &listener });
    defer future.cancel(io) catch |err| std.log.err("proxy fixture listener cleanup failed with {s}", .{@errorName(err)});
    var client: client_proxy.Client = .{
        .url = url,
        .transport = http_transport.service(),
        .permission = .{ .context = null, .check = Host.permit },
        .credentials = .{ .context = null, .headers = Host.headers },
        .observations = client_telemetry.services(io, labels),
        .ids = .{ .bytes = Host.id },
        .response_start = .fromSeconds(5),
    };
    const service = client.model();
    const payload = try std.json.parseFromSliceLeaky(Json, scratch,
        \\{"modelId":"public-request","system":[],"messages":[{"role":"assistant","content":[{"type":"text","text":"native"}],"stopReason":"unknown","responseId":null}],"tools":[],"params":{}}
    , .{});
    var capture: Capture = .{};
    const result = try service.stream(service.context, scratch, io, payload, .{ .context = &capture, .receive = Capture.receive }, .{ .context = &capture, .beat = Capture.beat });
    try future.await(io);
    try std.testing.expect(result == null);
    try std.testing.expectEqual(@as(usize, 3), capture.events);
    try std.testing.expect(capture.beats > 0);
    try std.testing.expect(host.metered);
    try std.testing.expectEqual(@as(f64, 2), host.tokens.?);
    try std.testing.expectEqual(@as(usize, 4), server_telemetry.points);
    try std.testing.expectEqual(@as(usize, 3), client_telemetry.points);
    try std.testing.expectEqual(@as(f64, 2), server_telemetry.output.?);
    try std.testing.expect(client_telemetry.output == null);
    try std.testing.expect(server_telemetry.saw_label);
    try std.testing.expect(!client_telemetry.saw_label);
    try std.testing.expect(server_telemetry.diagnostic == null and client_telemetry.diagnostic == null);
    const server = try std.json.parseFromSliceLeaky(Json, scratch, server_telemetry.span.?, .{});
    const local = try std.json.parseFromSliceLeaky(Json, scratch, client_telemetry.span.?, .{});
    const chat = try std.json.parseFromSliceLeaky(Json, scratch, server_telemetry.chat.?, .{});
    const outbound = try std.json.parseFromSliceLeaky(Json, scratch, client_telemetry.http.?, .{});
    const inbound = try std.json.parseFromSliceLeaky(Json, scratch, server_telemetry.http.?, .{});
    try std.testing.expectEqualStrings("model.proxy.serve", server.object.get("name").?.string);
    try std.testing.expectEqualStrings("model.proxy.stream", local.object.get("name").?.string);
    try std.testing.expectEqualStrings(local.object.get("traceId").?.string, server.object.get("traceId").?.string);
    try std.testing.expectEqualStrings(local.object.get("spanId").?.string, outbound.object.get("parentSpanId").?.string);
    try std.testing.expectEqualStrings(outbound.object.get("spanId").?.string, inbound.object.get("parentSpanId").?.string);
    try std.testing.expectEqualStrings(inbound.object.get("spanId").?.string, server.object.get("parentSpanId").?.string);
    try std.testing.expectEqualStrings("chat host-seat", chat.object.get("name").?.string);
    try std.testing.expectEqualStrings(server.object.get("traceId").?.string, chat.object.get("traceId").?.string);
    try std.testing.expectEqualStrings(server.object.get("spanId").?.string, chat.object.get("parentSpanId").?.string);
    try std.testing.expect(std.mem.find(u8, server_telemetry.chat.?, "gen_ai.usage.cost") != null);
    try std.testing.expect(std.mem.find(u8, server_telemetry.chat.?, "smithers.model.first_output_ms") != null);
    try std.testing.expect(std.mem.find(u8, server_telemetry.chat.?, "smithers.model.failed_tries") != null);
    try std.testing.expect(std.mem.find(u8, server_telemetry.chat.?, "smithers.model.started_at") == null);
    const server_log = try std.json.parseFromSliceLeaky(Json, scratch, server_telemetry.log_line.?, .{});
    const fields = server_log.object.get("annotations").?.object;
    try std.testing.expectEqualStrings("fixture", fields.get("service").?.string);
    try std.testing.expectEqualStrings("success", fields.get("outcome").?.string);
    try std.testing.expectEqualStrings("host-seat", fields.get("modelId").?.string);
    try std.testing.expectEqualStrings("acacacacacacacacacacacacacacacac", fields.get("requestId").?.string);
    try std.testing.expect(std.mem.find(u8, server_telemetry.log_line.?, "native answer") == null);
    try std.testing.expect(std.mem.find(u8, server_telemetry.span.?, "loopback-fixture") == null);
}

const Telemetry = struct {
    allocator: Allocator,
    id_seed: u8,
    span: ?[]u8 = null,
    chat: ?[]u8 = null,
    http: ?[]u8 = null,
    log_line: ?[]u8 = null,
    points: usize = 0,
    output: ?f64 = null,
    diagnostic: ?anyerror = null,
    saw_label: bool = false,

    fn deinit(telemetry: *Telemetry) void {
        if (telemetry.span) |value| telemetry.allocator.free(value);
        if (telemetry.chat) |value| telemetry.allocator.free(value);
        if (telemetry.http) |value| telemetry.allocator.free(value);
        if (telemetry.log_line) |value| telemetry.allocator.free(value);
    }

    fn services(telemetry: *Telemetry, io: Io, labels: []const observation.Label) observation.Services {
        return .{
            .tracer = .{
                .allocator = telemetry.allocator,
                .io = io,
                .clock = .standard,
                .ids = .{ .context = telemetry, .fill = fill },
                .sink = .{ .context = telemetry, .offer = spanSink },
            },
            .logger = .{
                .runtime = .{ .allocator = telemetry.allocator, .io = io, .clock = .standard, .redactor = .structural },
                .sink = .{ .context = telemetry, .write = log },
            },
            .metrics = .{ .context = telemetry, .record = metric },
            .diagnostic = .{ .context = telemetry, .report = failed },
            .labels = labels,
        };
    }

    fn fill(pointer: ?*anyopaque, _: Io, output: []u8) void {
        const telemetry: *Telemetry = @ptrCast(@alignCast(pointer.?));
        telemetry.id_seed += 1;
        @memset(output, telemetry.id_seed);
    }

    fn spanSink(pointer: *anyopaque, _: Io, value: Json) (Allocator.Error || Io.Cancelable)!observability.otlp_scope.Offer {
        const telemetry: *Telemetry = @ptrCast(@alignCast(pointer));
        const span_name = value.object.get("name").?.string;
        const slot = if (std.mem.startsWith(u8, span_name, "chat "))
            &telemetry.chat
        else if (std.mem.startsWith(u8, span_name, "http."))
            &telemetry.http
        else
            &telemetry.span;
        if (slot.* != null) return .dropped;
        slot.* = try std.json.Stringify.valueAlloc(telemetry.allocator, value, .{});
        return .queued;
    }

    fn log(pointer: *anyopaque, _: Io, value: []const u8) anyerror!void {
        const telemetry: *Telemetry = @ptrCast(@alignCast(pointer));
        if (telemetry.log_line != null) return error.DuplicateProxyLog;
        telemetry.log_line = try telemetry.allocator.dupe(u8, value);
    }

    fn metric(pointer: ?*anyopaque, _: Io, point: observation.Point) anyerror!void {
        const telemetry: *Telemetry = @ptrCast(@alignCast(pointer.?));
        telemetry.points += 1;
        if (point.labels.len != 0) telemetry.saw_label = true;
        if (point.token == .output) {
            try std.testing.expectEqualStrings("host-seat", point.model.?);
            telemetry.output = point.value;
        }
        if (point.status) |status| {
            try std.testing.expectEqual(@as(u16, 200), status);
            try std.testing.expectEqual(.success, point.outcome.?);
        }
        if (point.boundaries.len != 0) {
            try std.testing.expectEqual(@as(usize, 14), point.boundaries.len);
            try std.testing.expect(std.math.isInf(point.boundaries[13]));
        }
    }

    fn failed(pointer: ?*anyopaque, _: Io, _: observation.Diagnostic.Stage, err: anyerror) void {
        const telemetry: *Telemetry = @ptrCast(@alignCast(pointer.?));
        telemetry.diagnostic = err;
    }
};

const Capture = struct {
    events: usize = 0,
    beats: usize = 0,

    fn receive(pointer: ?*anyopaque, event: model.ModelEvent) anyerror!void {
        const capture: *Capture = @ptrCast(@alignCast(pointer.?));
        capture.events += 1;
        switch (capture.events) {
            1 => {
                try std.testing.expectEqual(.@"text-delta", std.meta.activeTag(event));
                try std.testing.expectEqualStrings("native answer ✓", event.@"text-delta".text);
            },
            2 => try std.testing.expectEqual(.usage, std.meta.activeTag(event)),
            3 => try std.testing.expectEqual(.settle, std.meta.activeTag(event)),
            else => return error.UnexpectedFixtureEvent,
        }
    }

    fn beat(pointer: ?*anyopaque, _: Io) Io.Cancelable!void {
        const capture: *Capture = @ptrCast(@alignCast(pointer.?));
        capture.beats += 1;
    }
};

const Host = struct {
    observations: observation.Services,
    metered: bool = false,
    tokens: ?f64 = null,
    invocation: [32]u8 = undefined,

    fn answer(host: *Host, allocator: Allocator, io: Io, listener: *Io.net.Server) anyerror!void {
        const socket = try listener.accept(io);
        defer socket.close(io);
        var incoming: [4096]u8 = undefined;
        var outgoing: [4096]u8 = undefined;
        var input = socket.reader(io, &incoming);
        var output = socket.writer(io, &outgoing);
        var http = std.http.Server.init(&input.interface, &output.interface);
        var head = try http.receiveHead();
        try std.testing.expectEqualStrings("/model?version=1", head.head.target);
        var authenticated = false;
        var headers_iter = head.iterateHeaders();
        while (headers_iter.next()) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "authorization"))
                authenticated = std.mem.eql(u8, header.value, "Bearer loopback-fixture");
        }
        try std.testing.expect(authenticated);
        const status = try native.serve(.{ .context = host, .prepare = prepare, .on_end = meter, .observations = host.observations }, allocator, io, &head);
        try std.testing.expectEqual(@as(u16, 200), status);
    }

    fn prepare(pointer: ?*anyopaque, allocator: Allocator, _: Io, request: Json, admission: server_proxy.Admission) anyerror!server_proxy.Decision {
        const host: *Host = @ptrCast(@alignCast(pointer.?));
        try std.testing.expectEqualStrings("acacacacacacacacacacacacacacacac", admission.requestId);
        try std.testing.expectEqualStrings("public-request", request.object.get("modelId").?.string);
        try std.testing.expect(!request.object.get("messages").?.array.items[0].object.contains("responseId"));
        try std.testing.expect(admission.requestBytes > 128);
        @memcpy(&host.invocation, admission.invocationId);
        var authorized = try request.object.clone(allocator);
        try authorized.put(allocator, "modelId", .{ .string = "host-seat" });
        return .{ .accepted = .{
            .request = .{ .object = authorized },
            .model = .{ .context = null, .provider_name = "fixture", .stream = stream },
        } };
    }

    fn stream(_: ?*anyopaque, _: Allocator, io: Io, input: Json, sink: model.EventSink, alive: ?model.Liveness) anyerror!?failure.ModelError {
        try std.testing.expectEqualStrings("host-seat", input.object.get("modelId").?.string);
        const liveness = alive.?;
        try liveness.beat(liveness.context, io);
        try sink.receive(sink.context, .{ .@"text-delta" = .{ .id = "response", .text = "native answer ✓" } });
        try sink.receive(sink.context, .{ .usage = .{ .outputTokens = 2, .costUsd = 0.25 } });
        const observed: timing.Timing = .{
            .startedAt = 1,
            .firstOutputMs = 2,
            .failedTries = &.{.{ .failedMs = 1, .code = "transport" }},
        };
        try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop, .timing = &observed } });
        return null;
    }

    fn meter(pointer: ?*anyopaque, _: Io, end: server_proxy.End) anyerror!void {
        const host: *Host = @ptrCast(@alignCast(pointer.?));
        try std.testing.expectEqualStrings(&host.invocation, end.invocationId);
        try std.testing.expectEqualStrings("acacacacacacacacacacacacacacacac", end.requestId);
        try std.testing.expectEqualStrings("host-seat", end.modelId);
        try std.testing.expectEqual(.success, end.outcome);
        try std.testing.expect(end.produced);
        host.metered = true;
        host.tokens = end.usage.outputTokens;
    }

    fn permit(_: ?*anyopaque, _: Io, model_id: []const u8, url: []const u8) model.RuntimeError!void {
        if (!std.mem.eql(u8, model_id, "public-request") or !std.mem.startsWith(u8, url, "http://127.0.0.1:"))
            return error.PermissionDenied;
    }

    fn headers(_: ?*anyopaque, _: Allocator, _: Io, _: model.PublicRequest) model.RuntimeError![]const model.Header {
        return &.{.{ .name = "authorization", .value = "Bearer loopback-fixture" }};
    }

    fn id(_: ?*anyopaque, _: Io, bytes: *[16]u8) model.RuntimeError!void {
        @memset(bytes, 0xac);
    }
};
