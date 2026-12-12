const std = @import("std");
const failures = @import("failure.zig");
const proxy = @import("proxy_server.zig");
const route = @import("route.zig");
const faults = @import("../flow_fault.zig");
const wire = @import("proxy_wire.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const request = "{\"modelId\":\"untrusted-choice\",\"system\":[],\"messages\":[],\"tools\":[],\"params\":{\"topP\":null}}";

test "proxy server reads a bounded request and uses only the host's authorization and provider choice" {
    var fixture: Fixture = .{};
    const status = try fixture.serve(.POST, "client.repeated", null, request.len);
    try std.testing.expectEqual(@as(u16, 200), status);
    try std.testing.expectEqual(@as(usize, 1), fixture.prepared);
    try std.testing.expectEqual(request.len, fixture.request_bytes);
    try std.testing.expectEqual(@as(usize, 1), fixture.finished);
    try std.testing.expectEqual(@as(usize, 1), fixture.meters);
    try std.testing.expectEqual(@as(usize, 1), fixture.models);
    try std.testing.expectEqual(@as(usize, 2), fixture.beats);
    try std.testing.expect(fixture.terminal_after_meter);
    try std.testing.expect(fixture.saw_stream_headers);
    const usage = fixture.usage;
    try std.testing.expectEqual(@as(f64, 7), usage.inputTokens.?);
    try std.testing.expectEqual(@as(f64, 3), usage.outputTokens.?);
    try std.testing.expect(fixture.produced);
    try std.testing.expectEqual(.success, fixture.outcome.?);
    try std.testing.expect(std.mem.endsWith(u8, fixture.bodyWritten(), "{\"type\":\"end\"}\n"));
    const first_invocation = fixture.invocation;

    fixture.reset();
    try std.testing.expectEqual(@as(u16, 200), try fixture.serve(.POST, "client.repeated", null, request.len));
    try std.testing.expect(!std.mem.eql(u8, &first_invocation, &fixture.invocation));
    try std.testing.expectEqualStrings("client.repeated", fixture.requestId());
}

test "proxy server rejects invalid and oversized requests before provider or metering work" {
    var fixture: Fixture = .{};
    try std.testing.expectEqual(@as(u16, 405), try fixture.serve(.GET, "bad\nrequest", null, request.len));
    try std.testing.expect(fixture.saw_allow);
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);
    try std.testing.expectEqual(@as(usize, 32), fixture.requestId().len);
    try std.testing.expect(std.mem.find(u8, fixture.bodyWritten(), "invalid_request") != null);

    fixture.reset();
    try std.testing.expectEqual(@as(u16, 413), try fixture.serve(.POST, "fixture", request.len + 1, request.len));
    try std.testing.expectEqual(@as(usize, 0), fixture.reads);

    fixture.reset();
    try std.testing.expectEqual(@as(u16, 413), try fixture.serve(.POST, "fixture", null, 25));
    try std.testing.expect(fixture.bytes_read < request.len);

    fixture.reset();
    fixture.body = "{\"input\":\"private diagnostic\"}";
    try std.testing.expectEqual(@as(u16, 400), try fixture.serve(.POST, "fixture", null, request.len));
    try std.testing.expect(std.mem.find(u8, fixture.bodyWritten(), "private diagnostic") == null);
    try std.testing.expectEqual(@as(usize, 0), fixture.prepared);

    fixture.reset();
    fixture.prepare_mode = .refuse;
    try std.testing.expectEqual(@as(u16, 429), try fixture.serve(.POST, "fixture", null, request.len));
    try std.testing.expect(std.mem.find(u8, fixture.bodyWritten(), "rate_limited") != null);

    fixture.reset();
    fixture.prepare_mode = .defect;
    try std.testing.expectEqual(@as(u16, 500), try fixture.serve(.POST, "fixture", null, request.len));
    try std.testing.expect(std.mem.find(u8, fixture.bodyWritten(), "The model host failed.") != null);
    try std.testing.expectEqual(@as(usize, 0), fixture.models);
    try std.testing.expectEqual(@as(usize, 0), fixture.meters);
}

test "proxy server settles paid failures, cancellation and meter defects once" {
    var fixture: Fixture = .{ .mode = .limit };
    try std.testing.expectEqual(@as(u16, 200), try fixture.serve(.POST, "fixture", null, request.len));
    try std.testing.expectEqual(.failed, fixture.outcome.?);
    try std.testing.expectEqual(.rate_limited, fixture.code.?);
    try std.testing.expectEqual(@as(u16, 429), fixture.provider_status.?);
    try std.testing.expect(fixture.clean);
    try std.testing.expectEqual(@as(f64, 4), fixture.usage.inputTokens.?);
    try std.testing.expect(std.mem.find(u8, fixture.bodyWritten(), "\"resetAtEpochMillis\":-1.25") != null);
    try std.testing.expect(std.mem.find(u8, fixture.bodyWritten(), "private provider") == null);
    try std.testing.expect(fixture.terminal_after_meter);

    fixture.reset();
    fixture.disconnect_after_usage = true;
    fixture.mode = .limit;
    try std.testing.expectError(error.Canceled, fixture.serve(.POST, "fixture", null, request.len));
    try std.testing.expectEqual(.interrupted, fixture.outcome.?);
    try std.testing.expectEqual(@as(f64, 4), fixture.usage.inputTokens.?);
    try std.testing.expect(!fixture.terminal_after_meter);
    try std.testing.expectEqual(@as(usize, 0), fixture.finished);

    fixture.reset();
    fixture.meter_error = true;
    try std.testing.expectEqual(@as(u16, 200), try fixture.serve(.POST, "fixture", null, request.len));
    try std.testing.expectEqual(.success, fixture.outcome.?);
    try std.testing.expectEqual(@as(usize, 1), fixture.meters);
    try std.testing.expect(std.mem.find(u8, fixture.bodyWritten(), "\"code\":\"unknown\"") != null);
    try std.testing.expect(fixture.terminal_after_meter);
}

test "proxy host refusal exposes the same typed fault as its selected model code" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var registry: faults.Registry = .init(std.testing.allocator, std.testing.io);
    defer registry.deinit();
    try proxy.registerFaults(&registry);
    const cases = [_]struct { status: u16, explicit: ?failures.ModelErrorCode, class: faults.Class, tag: []const u8 }{
        .{ .status = 429, .explicit = null, .class = .wait, .tag = "rate_limited" },
        .{ .status = 402, .explicit = null, .class = .wait, .tag = "quota_exceeded" },
        .{ .status = 401, .explicit = null, .class = .user, .tag = "authentication" },
        .{ .status = 503, .explicit = null, .class = .dependency, .tag = "provider_internal" },
        .{ .status = 402, .explicit = .out_of_credit, .class = .user, .tag = "out_of_credit" },
    };
    for (cases) |fixture| {
        const refusal = try proxy.Refusal.init(fixture.status, "Generic", fixture.explicit);
        const record = try refusal.faultRecord(arena.allocator());
        const classified = try registry.of(arena.allocator(), record);
        try std.testing.expectEqual(fixture.class, classified.class);
        try std.testing.expectEqualStrings(fixture.tag, classified.tag[proxy.Refusal.tag.len + 1 ..]);
    }
    try std.testing.expectError(error.InvalidModelProxyRefusal, proxy.Refusal.init(200, "bad", null));
}

const Fixture = struct {
    next_id: u8 = 0,
    body: []const u8 = request,
    bytes_read: usize = 0,
    reads: usize = 0,
    prepared: usize = 0,
    models: usize = 0,
    meters: usize = 0,
    beats: usize = 0,
    finished: usize = 0,
    invocation: [32]u8 = undefined,
    correlation: [128]u8 = undefined,
    correlation_len: usize = 0,
    request_bytes: usize = 0,
    output: [2048]u8 = undefined,
    output_len: usize = 0,
    now_ms: i64 = 0,
    prepare_mode: enum { accept, refuse, defect } = .accept,
    mode: enum { success, limit } = .success,
    meter_error: bool = false,
    disconnect_after_usage: bool = false,
    terminal_after_meter: bool = false,
    saw_allow: bool = false,
    saw_stream_headers: bool = false,
    usage: route.Usage = .{},
    code: ?failures.ModelErrorCode = null,
    provider_status: ?u16 = null,
    outcome: ?proxy.Outcome = null,
    produced: bool = false,
    clean: bool = false,

    fn reset(fixture: *Fixture) void {
        fixture.* = .{ .next_id = fixture.next_id };
    }

    fn requestId(fixture: *const Fixture) []const u8 {
        return fixture.correlation[0..fixture.correlation_len];
    }

    fn bodyWritten(fixture: *const Fixture) []const u8 {
        return fixture.output[0..fixture.output_len];
    }

    fn serve(fixture: *Fixture, method: std.http.Method, token: []const u8, length: ?u64, max: usize) proxy.Error!u16 {
        return proxy.serve(.{
            .context = fixture,
            .prepare = prepare,
            .on_end = meter,
            .max_body_bytes = max,
            .clock = .{ .context = fixture, .now = now },
            .ids = .{ .context = fixture, .bytes = id },
        }, std.testing.allocator, std.testing.io, .{
            .context = fixture,
            .method = method,
            .request_id = token,
            .content_length = length,
            .read = read,
        }, .{ .context = fixture, .begin = begin, .write = write, .heartbeat = heartbeat, .finish = finish });
    }

    fn instance(pointer: ?*anyopaque) *Fixture {
        return @ptrCast(@alignCast(pointer.?));
    }

    fn now(pointer: ?*anyopaque, _: Io) i64 {
        return instance(pointer).now_ms;
    }

    fn id(pointer: ?*anyopaque, _: Io, output: *[16]u8) route.RuntimeError!void {
        const fixture = instance(pointer);
        fixture.next_id +%= 1;
        @memset(output, fixture.next_id);
    }

    fn read(pointer: ?*anyopaque, _: Io, output: []u8) (Io.Cancelable || error{ModelProxyRead})!usize {
        const fixture = instance(pointer);
        fixture.reads += 1;
        const size = @min(13, output.len, fixture.body.len - fixture.bytes_read);
        @memcpy(output[0..size], fixture.body[fixture.bytes_read..][0..size]);
        fixture.bytes_read += size;
        return size;
    }

    fn prepare(pointer: ?*anyopaque, allocator: Allocator, _: Io, input: Json, admission: proxy.Admission) anyerror!proxy.Decision {
        const fixture = instance(pointer);
        fixture.prepared += 1;
        if (fixture.prepare_mode == .defect) return error.PrivateFixtureDefect;
        if (fixture.prepare_mode == .refuse) return .{ .refused = try proxy.Refusal.init(429, "Host quota reached.", null) };
        try std.testing.expectEqualStrings("untrusted-choice", input.object.get("modelId").?.string);
        try std.testing.expect(!input.object.get("params").?.object.contains("topP"));
        @memcpy(&fixture.invocation, admission.invocationId);
        fixture.request_bytes = admission.requestBytes;
        var hosted = try input.object.clone(allocator);
        try hosted.put(allocator, "modelId", .{ .string = "authorized-model" });
        return .{ .accepted = .{
            .request = .{ .object = hosted },
            .model = .{ .context = fixture, .provider_name = "fixture", .stream = stream },
        } };
    }

    fn stream(pointer: ?*anyopaque, _: Allocator, io: Io, input: Json, sink: route.EventSink, beat: ?route.Liveness) anyerror!?failures.ModelError {
        const fixture = instance(pointer);
        fixture.models += 1;
        try std.testing.expectEqualStrings("authorized-model", input.object.get("modelId").?.string);
        try sink.receive(sink.context, .{ .usage = .{ .inputTokens = 4 } });
        if (fixture.mode == .limit) return .{ .code = .rate_limited, .httpStatus = 429, .retryAfterMillis = 5.25, .resetAtEpochMillis = -1.25, .message = "private provider message" };
        const liveness = beat.?;
        fixture.now_ms = 999;
        try liveness.beat(liveness.context, io);
        fixture.now_ms = 1000;
        try liveness.beat(liveness.context, io);
        fixture.now_ms = 1001;
        try liveness.beat(liveness.context, io);
        try sink.receive(sink.context, .{ .retry = .{ .attempt = 1, .code = "transport" } });
        try sink.receive(sink.context, .{ .usage = .{ .inputTokens = 7 } });
        try sink.receive(sink.context, .{ .usage = .{ .outputTokens = 3 } });
        fixture.now_ms = 2001;
        try liveness.beat(liveness.context, io);
        try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
        return null;
    }

    fn meter(pointer: ?*anyopaque, _: Io, end: proxy.End) anyerror!void {
        const fixture = instance(pointer);
        fixture.meters += 1;
        try std.testing.expectEqualStrings(fixture.requestId(), end.requestId);
        try std.testing.expectEqualStrings(&fixture.invocation, end.invocationId);
        try std.testing.expectEqualStrings("authorized-model", end.modelId);
        fixture.usage = end.usage;
        fixture.produced = end.produced;
        fixture.outcome = end.outcome;
        fixture.code = end.errorCode;
        fixture.provider_status = end.httpStatus;
        fixture.clean = end.refusedCleanly();
        if (fixture.meter_error) return error.PrivateMeterDefect;
    }

    fn begin(pointer: ?*anyopaque, _: Io, head: proxy.Head) proxy.Error!void {
        const fixture = instance(pointer);
        for (head.headers) |header| {
            if (std.mem.eql(u8, header.name, wire.request_id_header)) {
                @memcpy(fixture.correlation[0..header.value.len], header.value);
                fixture.correlation_len = header.value.len;
            }
            if (std.mem.eql(u8, header.name, "allow")) fixture.saw_allow = std.mem.eql(u8, header.value, "POST");
            if (std.mem.eql(u8, header.name, "x-content-type-options")) fixture.saw_stream_headers = std.mem.eql(u8, header.value, "nosniff");
        }
    }

    fn write(pointer: ?*anyopaque, _: Io, bytes: []const u8) proxy.Error!void {
        const fixture = instance(pointer);
        if (std.mem.startsWith(u8, bytes, "{\"type\":\"usage\"") and fixture.disconnect_after_usage) return error.Canceled;
        if (std.mem.startsWith(u8, bytes, "{\"type\":\"end\"") or std.mem.startsWith(u8, bytes, "{\"type\":\"error\"")) {
            if (fixture.meters != 1) return error.ModelProxyWrite;
            fixture.terminal_after_meter = true;
        }
        if (bytes.len > fixture.output.len - fixture.output_len) return error.ModelProxyWrite;
        @memcpy(fixture.output[fixture.output_len..][0..bytes.len], bytes);
        fixture.output_len += bytes.len;
    }

    fn heartbeat(pointer: ?*anyopaque, io: Io) proxy.Error!void {
        instance(pointer).beats += 1;
        return write(pointer, io, "\n");
    }

    fn finish(pointer: ?*anyopaque, _: Io) proxy.Error!void {
        instance(pointer).finished += 1;
    }
};
