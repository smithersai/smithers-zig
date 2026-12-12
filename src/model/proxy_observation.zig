//! Correlated ModelProxy spans, safe records and Effect metric measurements.
const std = @import("std");
const failure = @import("failure.zig");
const observability = @import("../observability.zig");
const pricing = @import("pricing.zig");
const route = @import("route.zig");
const time = @import("timing.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
pub const Context = observability.trace.Context;
pub const Side = enum { server, client };
pub const Outcome = enum { success, invalid, refused, failed, interrupted };
pub const TokenKind = enum { input, output };

pub const duration_boundaries = [_]f64{ 50, 100, 200, 400, 800, 1_600, 3_200, 6_400, 12_800, 25_600, 51_200, 102_400, 204_800, std.math.inf(f64) };
pub const first_event_boundaries = [_]f64{ 25, 50, 100, 200, 400, 800, 1_600, 3_200, 6_400, 12_800, 25_600, 51_200, 102_400, std.math.inf(f64) };

pub const Label = struct { key: []const u8, value: []const u8 };
pub const Point = struct {
    name: []const u8,
    value: f64,
    boundaries: []const f64 = &.{},
    side: ?Side = null,
    outcome: ?Outcome = null,
    status: ?u16 = null,
    model: ?[]const u8 = null,
    token: ?TokenKind = null,
    labels: []const Label,
};

pub const Metrics = struct {
    context: ?*anyopaque,
    /// Structured dimensions take precedence over configured labels.
    record: *const fn (?*anyopaque, Io, Point) anyerror!void,
};

pub const Diagnostic = struct {
    context: ?*anyopaque,
    report: *const fn (?*anyopaque, Io, Stage, anyerror) void,
    pub const Stage = enum { start_span, span_attribute, end_span, metrics, log };
};

pub const Services = struct {
    tracer: ?observability.trace.Tracer = null,
    logger: ?observability.Logger = null,
    metrics: ?Metrics = null,
    diagnostic: ?Diagnostic = null,
    parent: ?Context = null,
    labels: []const Label = &.{},
    prices: pricing.Table = .standard,

    pub fn failed(services: Services, io: Io, stage: Diagnostic.Stage, err: anyerror) void {
        if (services.diagnostic) |sink| {
            sink.report(sink.context, io, stage, err);
        } else {
            std.log.warn("model proxy observability {s} failed with {s}", .{ @tagName(stage), @errorName(err) });
        }
    }
};

pub const HttpSpan = struct {
    span: observability.trace.Span,
    services: Services,
    io: Io,
    status: ?u16 = null,
    outcome: Outcome = .interrupted,

    pub fn begin(services: Services, io: Io, side: Side, parent: ?Context, method: std.http.Method) ?HttpSpan {
        const tracer = services.tracer orelse return null;
        var buf: [64]u8 = undefined;
        const span_name = std.fmt.bufPrint(&buf, "http.{s} {s}", .{ @tagName(side), @tagName(method) }) catch |err| {
            services.failed(io, .start_span, err);
            return null;
        };
        const span = tracer.begin(parent, .{
            .name = span_name,
            .kind = if (side == .client) .client else .server,
            .attributes = &.{.{ .key = "http.request.method", .value = str(@tagName(method)) }},
        }) catch |err| {
            services.failed(io, .start_span, err);
            return null;
        };
        return .{ .span = span, .services = services, .io = io };
    }

    pub fn finish(http: *HttpSpan) void {
        const previous = http.io.swapCancelProtection(.blocked);
        defer _ = http.io.swapCancelProtection(previous);
        defer http.span.deinit();
        if (http.status) |status| {
            _ = http.span.attribute(.{ .key = "http.response.status_code", .value = .{ .integer = status } }) catch |err| blk: {
                http.services.failed(http.io, .span_attribute, err);
                break :blk .ignored;
            };
        }
        const outcome: observability.trace.Exit = switch (http.outcome) {
            .interrupted => .interrupted,
            .failed => .{ .failure = &.{.{ .name = failure.ModelError.tag, .message = "transport" }} },
            else => .success,
        };
        _ = http.span.end(outcome) catch |err| {
            http.services.failed(http.io, .end_span, err);
            return;
        };
    }
};

pub const Call = struct {
    services: ?Services,
    side: Side,
    request_id: []const u8,
    invocation_id: ?[]const u8,
    clock: time.Clock,
    io: Io,
    started: i64,
    span: ?observability.trace.Span = null,
    status: ?u16 = null,
    model_id: ?[]const u8 = null,
    provider: ?[]const u8 = null,
    request_bytes: ?usize = null,
    first_ms: ?i64 = null,
    count: usize = 0,
    outcome: ?Outcome = null,
    code: ?failure.ModelErrorCode = null,
    error_tag: ?[]const u8 = null,
    produced: bool = false,
    usage: route.Usage = .{},

    pub fn begin(services: ?Services, side: Side, request_id: []const u8, invocation_id: ?[]const u8, remote: ?Context, clock: time.Clock, io: Io, started: i64) Call {
        var call: Call = .{ .services = services, .side = side, .request_id = request_id, .invocation_id = invocation_id, .clock = clock, .io = io, .started = started };
        if (services) |configured| {
            if (configured.tracer) |tracer| {
                const parent = configured.parent orelse remote;
                call.span = tracer.begin(parent, .{
                    .name = name(side),
                    .kind = if (side == .server and configured.parent == null) .server else .internal,
                }) catch |err| block: {
                    configured.failed(io, .start_span, err);
                    break :block null;
                };
            }
        }
        return call;
    }

    pub fn propagation(call: *const Call, parent: ?Context) ?observability.http_trace.Encoded {
        return observability.http_trace.encode(parent orelse call.context() orelse return null, null) catch |err| {
            call.services.?.failed(call.io, .span_attribute, err);
            return null;
        };
    }

    pub fn context(call: *const Call) ?Context {
        return if (call.span) |*span| span.current() else null;
    }

    pub fn event(call: *Call, observed: route.ModelEvent) void {
        call.count +|= 1;
        if (call.first_ms == null and call.services != null) call.first_ms = call.elapsed();
        switch (observed) {
            .retry => call.usage = .{},
            .usage => |usage| call.usage = call.usage.merge(usage),
            else => call.produced = true,
        }
    }

    pub fn finish(call: *Call, allocator: Allocator) void {
        const services = call.services orelse return;
        call.services = null;
        const protection = call.io.swapCancelProtection(.blocked);
        defer _ = call.io.swapCancelProtection(protection);
        defer if (call.span) |*span| {
            span.deinit();
            call.span = null;
        };
        const outcome = call.outcome orelse .interrupted;
        const duration = call.elapsed();
        if (call.span) |*span| {
            call.spanAttributes(services, span, outcome, duration) catch |err| services.failed(call.io, .span_attribute, err);
            const code = @tagName(call.code orelse .unknown);
            const exception: observability.trace.Exception = .{ .name = failure.ModelError.tag, .message = code };
            const result: observability.trace.Exit = switch (outcome) {
                .failed => .{ .failure = &.{exception} },
                .interrupted => .interrupted,
                else => .success,
            };
            _ = span.end(result) catch |err| block: {
                services.failed(call.io, .end_span, err);
                break :block .dropped;
            };
        }
        if (services.metrics) |metrics| call.measure(services, metrics, outcome, duration);
        if (services.logger) |logger| call.log(allocator, services, logger, outcome, duration) catch |err| services.failed(call.io, .log, err);
    }

    fn spanAttributes(call: *const Call, services: Services, span: *observability.trace.Span, outcome: Outcome, duration: i64) observability.trace.Error!void {
        if (call.side == .server) {
            for (services.labels) |label| _ = try span.attribute(.{ .key = label.key, .value = str(label.value) });
        }
        _ = try span.attribute(.{ .key = "smithers.model.proxy.request_id", .value = str(call.request_id) });
        if (call.invocation_id) |id| _ = try span.attribute(.{ .key = "smithers.model.proxy.invocation_id", .value = str(id) });
        _ = try span.attribute(.{ .key = "smithers.model.proxy.outcome", .value = str(@tagName(outcome)) });
        _ = try span.attribute(.{ .key = "smithers.model.proxy.events", .value = countValue(call.count) });
        _ = try span.attribute(.{ .key = "smithers.model.proxy.duration_ms", .value = .{ .integer = duration } });
        if (call.status) |status| _ = try span.attribute(.{ .key = "http.response.status_code", .value = .{ .integer = status } });
        if (call.first_ms) |first| _ = try span.attribute(.{ .key = "smithers.model.proxy.first_event_ms", .value = .{ .integer = first } });
        if (call.request_bytes) |bytes| _ = try span.attribute(.{ .key = "smithers.model.proxy.request_bytes", .value = countValue(bytes) });
        if (call.code) |code| _ = try span.attribute(.{ .key = "error.type", .value = str(@tagName(code)) });
        if (labelValue(call.model_id)) |model| _ = try span.attribute(.{ .key = "gen_ai.request.model", .value = str(model) });
        if (labelValue(call.provider)) |provider| _ = try span.attribute(.{ .key = "gen_ai.provider.name", .value = str(provider) });
    }

    fn measure(call: *const Call, services: Services, metrics: Metrics, outcome: Outcome, duration: i64) void {
        const labels = if (call.side == .server) services.labels else &.{};
        call.point(services, metrics, .{
            .name = "smithers_model_proxy_requests",
            .value = 1,
            .side = call.side,
            .outcome = outcome,
            .status = call.status orelse 0,
            .labels = labels,
        });
        call.point(services, metrics, .{
            .name = "smithers_model_proxy_duration_ms",
            .value = @floatFromInt(duration),
            .boundaries = &duration_boundaries,
            .side = call.side,
            .outcome = outcome,
            .labels = labels,
        });
        if (call.first_ms) |first| call.point(services, metrics, .{
            .name = "smithers_model_proxy_first_event_ms",
            .value = @floatFromInt(first),
            .boundaries = &first_event_boundaries,
            .side = call.side,
            .labels = labels,
        });
        if (call.side == .server) {
            const model = labelValue(call.model_id) orelse "";
            if (call.usage.inputTokens) |tokens| call.point(services, metrics, .{
                .name = "smithers_model_tokens",
                .model = model,
                .value = tokens,
                .token = .input,
                .labels = labels,
            });
            if (call.usage.outputTokens) |tokens| call.point(services, metrics, .{
                .name = "smithers_model_tokens",
                .model = model,
                .value = tokens,
                .token = .output,
                .labels = labels,
            });
        }
    }

    fn point(call: *const Call, services: Services, metrics: Metrics, value: Point) void {
        if (!std.math.isFinite(value.value)) return;
        metrics.record(metrics.context, call.io, value) catch |err| services.failed(call.io, .metrics, err);
    }

    fn log(call: *const Call, allocator: Allocator, services: Services, logger: observability.Logger, outcome: Outcome, duration: i64) anyerror!void {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        var fields: std.json.ObjectMap = .empty;
        if (call.side == .server) for (services.labels) |label| try fields.put(scratch, label.key, str(label.value));
        try fields.put(scratch, "requestId", str(call.request_id));
        if (call.invocation_id) |id| try fields.put(scratch, "invocationId", str(id));
        try fields.put(scratch, "side", str(@tagName(call.side)));
        try fields.put(scratch, "outcome", str(@tagName(outcome)));
        if (call.status) |status| try fields.put(scratch, "status", .{ .integer = status });
        try fields.put(scratch, "durationMs", .{ .integer = duration });
        try fields.put(scratch, "events", countValue(call.count));
        if (labelValue(call.model_id)) |model| try fields.put(scratch, "modelId", str(model));
        if (labelValue(call.provider)) |provider| try fields.put(scratch, "provider", str(provider));
        if (call.code) |code| try fields.put(scratch, "errorCode", str(@tagName(code)));
        if (call.error_tag) |tag| try fields.put(scratch, "errorTag", str(tag));
        if (call.first_ms) |first| try fields.put(scratch, "firstEventMs", .{ .integer = first });
        if (call.request_bytes) |bytes| try fields.put(scratch, "requestBytes", countValue(bytes));
        if (call.usage.inputTokens) |tokens| if (std.math.isFinite(tokens)) try fields.put(scratch, "inputTokens", .{ .float = tokens });
        if (call.usage.outputTokens) |tokens| if (std.math.isFinite(tokens)) try fields.put(scratch, "outputTokens", .{ .float = tokens });
        _ = try logger.log(.{
            .level = switch (outcome) {
                .failed => .err,
                .invalid, .refused => .warn,
                else => .info,
            },
            .message = str(name(call.side)),
            .annotations = fields,
            .span = if (call.span) |*span| span.current().ids else null,
        });
    }

    fn elapsed(call: *const Call) i64 {
        return call.clock.now(call.clock.context, call.io) -| call.started;
    }
};

fn name(side: Side) []const u8 {
    return if (side == .server) "model.proxy.serve" else "model.proxy.stream";
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}

fn countValue(value: usize) Json {
    return .{ .integer = @intCast(@min(@as(u64, value), 9_007_199_254_740_991)) };
}

pub fn labelValue(candidate: ?[]const u8) ?[]const u8 {
    const name_value = candidate orelse return null;
    if (name_value.len == 0 or name_value.len > 200) return null;
    for (name_value) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "_-.@/:", byte) == null) return null;
    }
    return name_value;
}

test "failed proxy observations emit safe status and stage evidence once despite a metrics sink failure" {
    const Fixture = struct {
        allocator: Allocator,
        span: ?[]u8 = null,
        logs: usize = 0,
        metric_calls: usize = 0,
        diagnostic: ?Diagnostic.Stage = null,

        fn fill(_: ?*anyopaque, _: Io, bytes: []u8) void {
            @memset(bytes, 0x71);
        }

        fn offer(pointer: *anyopaque, _: Io, value: Json) (Allocator.Error || Io.Cancelable)!observability.otlp_scope.Offer {
            const fixture: *@This() = @ptrCast(@alignCast(pointer));
            if (fixture.span != null) return .dropped;
            fixture.span = try std.json.Stringify.valueAlloc(fixture.allocator, value, .{});
            return .queued;
        }

        fn write(pointer: *anyopaque, _: Io, value: []const u8) anyerror!void {
            const fixture: *@This() = @ptrCast(@alignCast(pointer));
            fixture.logs += 1;
            try std.testing.expect(std.mem.find(u8, value, "authentication") != null);
            try std.testing.expect(std.mem.find(u8, value, "private fixture content") == null);
        }

        fn metric(pointer: ?*anyopaque, _: Io, point: Point) anyerror!void {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.metric_calls += 1;
            if (std.mem.eql(u8, point.name, "smithers_model_proxy_requests")) {
                try std.testing.expectEqual(.failed, point.outcome.?);
                try std.testing.expectEqual(@as(u16, 200), point.status.?);
                return error.SyntheticMetricFailure;
            }
        }

        fn failed(pointer: ?*anyopaque, _: Io, stage: Diagnostic.Stage, _: anyerror) void {
            const fixture: *@This() = @ptrCast(@alignCast(pointer.?));
            fixture.diagnostic = stage;
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{ .allocator = allocator };
    defer if (fixture.span) |bytes| allocator.free(bytes);
    const services: Services = .{
        .tracer = .{
            .allocator = allocator,
            .io = io,
            .clock = .standard,
            .ids = .{ .context = null, .fill = Fixture.fill },
            .sink = .{ .context = &fixture, .offer = Fixture.offer },
        },
        .logger = .{
            .runtime = .{ .allocator = allocator, .io = io, .clock = .standard, .redactor = .structural },
            .sink = .{ .context = &fixture, .write = Fixture.write },
        },
        .metrics = .{ .context = &fixture, .record = Fixture.metric },
        .diagnostic = .{ .context = &fixture, .report = Fixture.failed },
    };
    var call = Call.begin(services, .server, "fixture-request", "fixture-invocation", null, .realtime, io, Io.Clock.real.now(io).toMilliseconds());
    call.status = 200;
    call.outcome = .failed;
    call.code = .authentication;
    call.error_tag = failure.ModelError.tag;
    call.event(.{ .@"text-delta" = .{ .id = "one", .text = "private fixture content" } });
    call.finish(allocator);
    call.finish(allocator);
    try std.testing.expectEqual(@as(usize, 3), fixture.metric_calls);
    try std.testing.expectEqual(@as(usize, 1), fixture.logs);
    try std.testing.expectEqual(.metrics, fixture.diagnostic.?);
    const trace_wire = fixture.span orelse return error.MissingProxyTrace;
    try std.testing.expect(std.mem.find(u8, trace_wire, "authentication") != null);
    try std.testing.expect(std.mem.find(u8, trace_wire, "private fixture content") == null);
    try std.testing.expect(std.mem.find(u8, trace_wire, "smithers.model.proxy.first_event_ms") != null);
}
