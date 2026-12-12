const std = @import("std");
const builtin = @import("builtin");
const canonical = @import("../canonical.zig");
const secrets = @import("../secrets/binding.zig");
const native_http = @import("../model_host/http.zig");
const evaluator = @import("evaluator.zig");
const gateway = @import("evaluator_gateway.zig");
const route = @import("route.zig");
const wire = @import("responses/request_wire.zig");

const questions: []const evaluator.NamedQuestion = &.{
    .{ .id = "ok", .question = .{ .boolean = .{ .instructions = "Evidence?" } } },
};
const state_literal = "{\"state\":{\"state\":true},\"questions\":{\"ok\":{\"type\":\"boolean\",\"instructions\":\"The original JSON state is wrapped in the object's state property. Answer about that original value, not the wrapper.\\n\\nEvidence?\"}},\"providerOptions\":{\"gateway\":{\"zeroDataRetention\":true}}}";
const state_record = "{\"state\":{\"2\":3,\"10\":2,\"z\":1,\"a\":true},\"questions\":{\"ok\":{\"type\":\"boolean\",\"instructions\":\"Evidence?\"}},\"providerOptions\":{\"gateway\":{\"zeroDataRetention\":false}}}";

const Fixture = struct {
    granted: bool = true,
    secrets_read: usize = 0,
    requests: usize = 0,
    closed: usize = 0,
    offset: usize = 0,
    status: u16 = 200,
    body: []const u8 = "",
    expected_body: []const u8 = state_literal,
    mode: enum { normal, too_large, timeout } = .normal,

    fn from(pointer: ?*anyopaque) *Fixture {
        return @ptrCast(@alignCast(pointer.?));
    }

    fn authorize(pointer: ?*anyopaque, _: std.Io, model: []const u8, url: []const u8) route.RuntimeError!void {
        const fixture = from(pointer);
        if (!fixture.granted) return error.PermissionRequired;
        if (!std.mem.eql(u8, model, gateway.default_model)) return error.PermissionDenied;
        if (!std.mem.eql(u8, url, gateway.default_base_url) and !std.mem.startsWith(u8, url, "http://127.0.0.1:"))
            return error.PermissionDenied;
    }

    fn readSecret(pointer: ?*anyopaque, _: std.Io) route.RuntimeError!?secrets.Redacted {
        from(pointer).secrets_read += 1;
        return secrets.Redacted.init("synthetic-loopback-key");
    }

    fn send(pointer: ?*anyopaque, _: std.Io, request: route.Request, timeout: std.Io.Timeout) route.RuntimeError!route.Response {
        const fixture = from(pointer);
        if (timeout != .deadline or request.signed.len != 1 or !std.mem.eql(u8, request.signed[0].value, "Bearer synthetic-loopback-key") or
            !std.mem.eql(u8, request.public.body, fixture.expected_body) or request.public.publicHeaders.len != 5)
            return error.Transport;
        fixture.requests += 1;
        fixture.offset = 0;
        return .{ .context = fixture, .status = fixture.status, .read = readBody, .close = closeBody };
    }

    fn readBody(pointer: ?*anyopaque, _: std.Io, buffer: []u8, timeout: std.Io.Timeout) route.RuntimeError!usize {
        const fixture = from(pointer);
        if (timeout != .deadline) return error.Transport;
        switch (fixture.mode) {
            .timeout => return error.CallTimeout,
            .too_large => {
                @memset(buffer, ' ');
                return buffer.len;
            },
            .normal => {},
        }
        const available = fixture.body[fixture.offset..];
        const size = @min(available.len, buffer.len, 31);
        @memcpy(buffer[0..size], available[0..size]);
        fixture.offset += size;
        return size;
    }

    fn closeBody(pointer: ?*anyopaque, _: std.Io) void {
        from(pointer).closed += 1;
    }

    fn build(fixture: *Fixture) gateway.Gateway {
        return .{
            .permission = .{ .context = fixture, .check = authorize },
            .credential = .{ .context = fixture, .read = readSecret },
            .transport = .{ .context = fixture, .send = send },
            .clock = .standard,
        };
    }
};

test "gateway evaluator wraps scalars and retains ordered bodies, metering, and typed body refusals" {
    const allocator = std.testing.allocator;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    var fixture: Fixture = .{
        .body = "\xef\xbb\xbf{\"answers\":{\"ok\":{\"type\":\"boolean\",\"probability\":0.81}},\"usage\":{\"inputTokens\":12,\"outputTokens\":3},\"providerMetadata\":{\"typesafe\":{\"confidence\":{\"ok\":0.72,\"junk\":\"not numeric\"}}}}",
    };
    var bound = fixture.build();
    const service = bound.service();
    var request: evaluator.Request = .{ .state = .{ .bool = true }, .questions = questions, .seat_note = "Only generation seats need this note." };
    const first = (try service.evaluate(service.context, arena, std.testing.io, request)).ok;
    try std.testing.expectEqual(@as(f64, 0.81), first.answers[0].answer.boolean);
    try std.testing.expectEqual(@as(f64, 0.72), first.confidence.?[0].value);
    try std.testing.expectEqual(@as(usize, 1), first.confidence.?.len);
    try std.testing.expectEqual(@as(f64, 12), first.usage.?.inputTokens);
    try std.testing.expectEqualStrings(gateway.default_model, first.usage.?.modelId.?);
    try std.testing.expectEqual(@as(i64, 1), wire.field(first.timing.?, "attempts").?.integer);
    try std.testing.expectEqual(@as(i64, state_literal.len), wire.field(first.timing.?, "requestBytes").?.integer);

    var record = try canonical.parseDocument(arena, "{\"z\":1,\"10\":2,\"2\":3,\"a\":true}");
    defer record.deinit();
    bound.zero_data_retention = false;
    fixture.expected_body = state_record;
    request.state = record.value;
    _ = (try service.evaluate(service.context, arena, std.testing.io, request)).ok;
    bound.zero_data_retention = true;
    fixture.expected_body = state_literal;
    request.state = .{ .bool = true };
    fixture.status = 422;
    const bad_question = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.invalid_question, bad_question.code);
    try std.testing.expectEqual(@as(u16, 422), bad_question.status.?);
    fixture.status = 429;
    const refused = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.refused, refused.code);
    fixture.status = 200;
    fixture.body = "{\"answers\":{\"ok\":{\"type\":\"boolean\",\"probability\":\"invalid\"}},\"usage\":{\"inputTokens\":4,\"outputTokens\":3}}";
    const bad_answer = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.invalid_answer, bad_answer.code);
    try std.testing.expectEqual(@as(f64, 4), bad_answer.usage.?.inputTokens);
    fixture.body = "{\"usage\":{\"inputTokens\":4,\"outputTokens\":3}}";
    const missing = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.empty, missing.code);
    try std.testing.expectEqual(@as(f64, 3), missing.usage.?.outputTokens);
    fixture.mode = .too_large;
    const large = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqualStrings("The body exceeds 1048576 bytes", large.message);
    fixture.mode = .timeout;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.timeout, (try service.evaluate(service.context, arena, std.testing.io, request)).failure.code);
    try std.testing.expectEqual(@as(usize, 8), fixture.closed);
    try std.testing.expectEqual(@as(usize, 8), fixture.requests);
    try std.testing.expectEqual(@as(usize, 8), fixture.secrets_read);
    fixture.granted = false;
    const permission = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expect(permission.permission.? == .required);
    bound.base_url = "https://user:password@fixture.invalid/path";
    const endpoint = (try service.evaluate(service.context, arena, std.testing.io, request)).failure;
    try std.testing.expectEqual(evaluator.EvaluatorErrorCode.@"unreachable", endpoint.code);
    try std.testing.expect(std.mem.find(u8, endpoint.message, "password") == null);
    try std.testing.expectEqual(@as(usize, 8), fixture.secrets_read);
}

test "native judgment gateway reaches an authorized loopback endpoint and closes its one response" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const Peer = struct {
        fn answer(listener: *std.Io.net.Server, io: std.Io) !void {
            const socket = try listener.accept(io);
            defer socket.close(io);
            var incoming: [4096]u8 = undefined;
            var outgoing: [4096]u8 = undefined;
            var input = socket.reader(io, &incoming);
            var output = socket.writer(io, &outgoing);
            var server = std.http.Server.init(&input.interface, &output.interface);
            var request = try server.receiveHead();
            try std.testing.expectEqual(.POST, request.head.method);
            try std.testing.expectEqualStrings("/v4/ai/evaluation-model", request.head.target);
            var auth = false;
            var specification = false;
            var headers = request.iterateHeaders();
            while (headers.next()) |header| {
                if (std.ascii.eqlIgnoreCase(header.name, "Authorization"))
                    auth = std.mem.eql(u8, header.value, "Bearer synthetic-loopback-key");
                if (std.ascii.eqlIgnoreCase(header.name, "ai-evaluation-model-specification-version"))
                    specification = std.mem.eql(u8, header.value, "4");
            }
            try std.testing.expect(auth and specification);
            var body: [state_literal.len]u8 = undefined;
            try (try request.readerExpectContinue(&.{})).readSliceAll(&body);
            try std.testing.expectEqualStrings(state_literal, &body);
            try request.respond("{\"answers\":{\"ok\":{\"type\":\"boolean\",\"probability\":1}}}", .{ .keep_alive = false });
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    var transport: native_http.HttpTransport = .{ .allocator = allocator, .client = &client, .allow_loopback_http = true };
    var fixture: Fixture = .{};
    var bound = fixture.build();
    bound.base_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}/v4/ai/evaluation-model", .{listener.socket.address.getPort()});
    bound.transport = transport.service();
    var peer = try io.concurrent(Peer.answer, .{ &listener, io });
    defer peer.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("loopback evaluator fixture: {t}", .{err}),
    };
    const evaluator_service = bound.service();
    const reply = try evaluator_service.evaluate(evaluator_service.context, arena, io, .{ .state = .{ .bool = true }, .questions = questions });
    try peer.await(io);
    try std.testing.expectEqual(@as(f64, 1), reply.ok.answers[0].answer.boolean);
    try std.testing.expectEqual(@as(usize, 1), fixture.secrets_read);
}
