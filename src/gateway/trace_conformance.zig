const std = @import("std");
const gateway = @import("../gateway.zig");
const propagation = @import("../observability/http_trace.zig");
const trace = @import("../observability/trace.zig");
const otlp = @import("../observability/otlp_scope.zig");
const http = @import("http.zig");
const testing = std.testing;

const trace_id = "11111111111111111111111111111111";
const parent_id = "2222222222222222";
const traceparent = "00-" ++ trace_id ++ "-" ++ parent_id ++ "-01";

const Fixture = struct {
    allocator: std.mem.Allocator,
    authorize_calls: usize = 0,
    dispatch_calls: usize = 0,
    received: ?trace.Context = null,
    export_calls: usize = 0,
    observed: ?anyerror = null,
    fail_sink: bool = false,
    fail_start: bool = false,
    record_bytes: ?[]u8 = null,
    result: enum { stream, stream_failed, refused, canceled } = .stream,

    fn clock(context: ?*anyopaque, _: std.Io) error{InvalidSpanTimestamp}!u64 {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        if (fixture.fail_start) return error.InvalidSpanTimestamp;
        return 72;
    }

    fn fill(_: ?*anyopaque, _: std.Io, bytes: []u8) void {
        @memset(bytes, 0x33);
    }

    fn offer(context: *anyopaque, _: std.Io, value: std.json.Value) (std.mem.Allocator.Error || std.Io.Cancelable)!otlp.Offer {
        const fixture: *@This() = @ptrCast(@alignCast(context));
        fixture.export_calls += 1;
        if (fixture.fail_sink) return error.OutOfMemory;
        if (fixture.record_bytes) |old| fixture.allocator.free(old);
        fixture.record_bytes = null;
        fixture.record_bytes = try std.json.Stringify.valueAlloc(fixture.allocator, value, .{});
        return .queued;
    }

    fn failed(context: ?*anyopaque, stage: http.Stage, err: anyerror) void {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        if (stage == .tracing) fixture.observed = err;
    }

    fn authorize(context: ?*anyopaque, _: std.Io, request: gateway.Request, _: gateway.Route, _: gateway.route.Scope) error{Canceled}!bool {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        fixture.authorize_calls += 1;
        return std.mem.eql(u8, request.authorization orelse "", "Bearer fixture-bearer-material");
    }

    fn dispatch(context: ?*anyopaque, _: std.mem.Allocator, io: std.Io, routed: gateway.Routed, listener: gateway.Listener) !void {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        fixture.dispatch_calls += 1;
        fixture.received = routed.request.trace_context;
        try testing.expectEqual(.@"/projections", routed.route);
        try testing.expectEqualStrings("{\"_tag\":\"Ping\"}\n", routed.body);
        switch (fixture.result) {
            .stream, .stream_failed => try listener.stream.?(listener.context, io, .{ .status = .ok }, .{ .context = fixture, .produce = chunks }),
            .refused => try listener.send(listener.context, io, .{ .status = .bad_gateway }),
            .canceled => return error.Canceled,
        }
    }

    fn chunks(context: ?*anyopaque, io: std.Io, sink: gateway.ChunkSink) !void {
        const fixture: *@This() = @ptrCast(@alignCast(context.?));
        try sink.write(sink.context, io, "fixture-stream-material\n");
        if (fixture.result == .stream_failed) return error.SyntheticStreamFailure;
    }
};

pub fn syntheticTransport(comptime serveHead: anytype) !void {
    const allocator = testing.allocator;
    const io = testing.io;
    var fixture: Fixture = .{ .allocator = allocator };
    defer if (fixture.record_bytes) |bytes| allocator.free(bytes);
    const composition = (try gateway.Gateway.init(.{
        .port = 0,
        .authorizer = .{ .context = &fixture, .accept = Fixture.authorize },
    }, .{ .workspace_hash = "fixture", .gateway_id = "local", .protocol_version = "1", .version = "1.0.0" }, .{
        .context = &fixture,
        .dispatch = Fixture.dispatch,
    })).ready;
    var options: http.Options = .{
        .observer = .{ .context = &fixture, .failed = Fixture.failed },
        .tracing = .{ .tracer = .{
            .allocator = allocator,
            .io = io,
            .clock = .{ .context = &fixture, .now = Fixture.clock },
            .ids = .{ .context = null, .fill = Fixture.fill },
            .sink = .{ .context = &fixture, .offer = Fixture.offer },
        } },
    };
    const accepted = "POST /projections?secret=fixture-query-material HTTP/1.1\r\n" ++
        "Host: localhost\r\nAuthorization: Bearer fixture-bearer-material\r\n" ++
        "Traceparent: " ++ traceparent ++ "\r\n" ++
        "Cookie: fixture-cookie-material\r\nContent-Length: 16\r\n\r\n{\"_tag\":\"Ping\"}\n";
    const denied = "POST /projections?secret=fixture-query-material HTTP/1.1\r\n" ++
        "Host: localhost\r\nTraceparent: " ++ traceparent ++ "\r\n" ++
        "Content-Length: 32\r\nExpect: 100-continue\r\n\r\n";
    const malformed = "GET /health HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\nTraceparent: " ++ traceparent ++ "\r\n\r\n";
    const cases = [_]struct {
        raw: []const u8,
        reply: []const u8,
        status: ?i64 = null,
        code: i64 = -1,
        calls: usize = 1,
        policy: propagation.Policy = .propagated,
        result: @FieldType(Fixture, "result") = .stream,
        fail_sink: bool = false,
        fail_start: bool = false,
        trace_error: ?anyerror = null,
        failed: ?anyerror = null,
    }{
        .{ .raw = accepted, .reply = "HTTP/1.1 200", .status = 200, .code = 1 },
        .{ .raw = denied, .reply = "HTTP/1.1 401", .status = 401, .code = 1 },
        .{ .raw = accepted, .reply = "HTTP/1.1 502", .status = 502, .code = 2, .result = .refused },
        .{ .raw = accepted, .reply = "HTTP/1.1 200", .status = 200, .code = 2, .result = .stream_failed, .failed = error.SyntheticStreamFailure },
        .{ .raw = accepted, .reply = "", .code = 0, .result = .canceled, .failed = error.Canceled },
        .{ .raw = malformed, .reply = "HTTP/1.1 400", .calls = 0 },
        .{ .raw = accepted, .reply = "HTTP/1.1 200", .status = 200, .code = 1, .policy = .local },
        .{ .raw = accepted, .reply = "HTTP/1.1 200", .calls = 0, .policy = .disabled },
        .{ .raw = accepted, .reply = "HTTP/1.1 200", .calls = 0, .fail_start = true, .trace_error = error.InvalidSpanTimestamp },
        .{ .raw = accepted, .reply = "HTTP/1.1 200", .fail_sink = true, .trace_error = error.OutOfMemory },
    };
    for (cases) |case| {
        if (fixture.record_bytes) |bytes| allocator.free(bytes);
        fixture = .{ .allocator = allocator, .result = case.result, .fail_start = case.fail_start, .fail_sink = case.fail_sink };
        options.tracing.?.policy = case.policy;
        var input: std.Io.Reader = .fixed(case.raw);
        var output_buffer: [2048]u8 = undefined;
        var output: std.Io.Writer = .fixed(&output_buffer);
        var protocol: std.http.Server = .init(&input, &output);
        var request = try protocol.receiveHead();
        const served = serveHead(composition, options, allocator, io, &request, .{});
        if (case.failed) |err| try testing.expectError(err, served) else try served;
        if (case.reply.len == 0) {
            try testing.expectEqual(@as(usize, 0), output.buffered().len);
        } else {
            try testing.expect(std.mem.startsWith(u8, output.buffered(), case.reply));
        }
        try testing.expect(std.mem.indexOf(u8, output.buffered(), "100 Continue") == null);
        try testing.expectEqual(case.calls, fixture.export_calls);
        try testing.expectEqual(case.trace_error, fixture.observed);
        const authorized = std.mem.eql(u8, case.raw, accepted);
        try testing.expectEqual(@as(usize, if (std.mem.eql(u8, case.raw, malformed)) 0 else 1), fixture.authorize_calls);
        try testing.expectEqual(@as(usize, if (authorized) 1 else 0), fixture.dispatch_calls);
        if (authorized and case.policy != .disabled and !case.fail_start) {
            const received = fixture.received orelse return error.MissingTraceContext;
            const expected_trace = if (case.policy == .local) "33333333333333333333333333333333" else trace_id;
            try testing.expectEqualStrings(expected_trace, &std.fmt.bytesToHex(received.ids.trace_id, .lower));
            try testing.expectEqualStrings("3333333333333333", &std.fmt.bytesToHex(received.ids.span_id, .lower));
        } else try testing.expect(fixture.received == null);

        if (fixture.record_bytes) |bytes| {
            const parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
            defer parsed.deinit();
            const span = parsed.value.object;
            const parent = if (span.get("parentSpanId")) |value| value.string else "";
            try testing.expectEqualStrings(if (case.policy == .local) "" else parent_id, parent);
            try testing.expectEqualStrings("POST", span.get("name").?.string);
            try testing.expectEqual(@as(i64, 2), span.get("kind").?.integer);
            try testing.expectEqual(case.code, span.get("status").?.object.get("code").?.integer);
            var status: ?i64 = null;
            for (span.get("attributes").?.array.items) |attr| {
                if (std.mem.eql(u8, attr.object.get("key").?.string, "http.response.status_code")) {
                    status = attr.object.get("value").?.object.get("intValue").?.integer;
                }
            }
            try testing.expectEqual(case.status, status);
            for ([_][]const u8{ "fixture-bearer-material", "fixture-query-material", "fixture-cookie-material", "fixture-stream-material", "/projections" }) |marker| {
                try testing.expect(std.mem.indexOf(u8, bytes, marker) == null);
            }
            if (case.status == 200) try testing.expect(std.mem.indexOf(u8, output.buffered(), "fixture-stream-material") != null);
        }
    }
}
