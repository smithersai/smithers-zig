const std = @import("std");
const proxy = @import("proxy.zig");
const framing = @import("proxy_wire.zig");
const route = @import("route.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const input = "{\"messages\":[],\"system\":[],\"params\":{\"topP\":null},\"tools\":[],\"modelId\":\"native-fixture\"}";
const exact_body = "{\"modelId\":\"native-fixture\",\"system\":[],\"messages\":[],\"tools\":[],\"params\":{\"topP\":null}}";
const target = "http://127.0.0.1:8080/api/model?version=1&max_tokens=20";

test "proxy public preparation preserves URL identity and exact body and refuses embedded credentials" {
    const allocator = std.testing.allocator;
    const data = try std.json.parseFromSlice(std.json.Value, allocator, input, .{});
    defer data.deinit();
    const relative = "/api/model?version=1&max_tokens=20";
    var prepared = try proxy.prepare(allocator, relative, data.value, 512);
    defer prepared.deinit();
    try std.testing.expectEqualStrings(relative, prepared.request.url);
    try std.testing.expectEqualStrings(exact_body, prepared.request.body);
    try std.testing.expectEqualStrings("model-proxy", prepared.request.routeId);
    try std.testing.expectEqualStrings("model-proxy/ndjson", prepared.request.protocolId);
    try std.testing.expectEqual(@as(usize, 2), prepared.request.publicHeaders.len);
    try std.testing.expectEqualStrings(framing.content_type, prepared.request.publicHeaders[0].value);
    for ([_][]const u8{
        "https://private-user:private-password@example.invalid/api/model",
        "https://example.invalid/api/model?api_key=private-key",
        "/api/model?access%5Ftoken=private-token",
        "https://[private-host",
        "https://example.invalid/api/model#private-fragment",
    }) |url| {
        const result = proxy.prepare(allocator, url, data.value, 512);
        if (result) |value| {
            var unexpected = value;
            unexpected.deinit();
            return error.TestExpectedError;
        } else |err| try std.testing.expectEqual(error.InvalidProxyEndpoint, err);
    }
}

test "proxy client checks authority before credentials and keeps streaming and terminal outcomes typed" {
    var fixture: Fixture = .{};
    var client = fixture.client();
    const model = client.model();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const data = try std.json.parseFromSliceLeaky(std.json.Value, allocator, input, .{});
    const sink: route.EventSink = .{ .context = &fixture, .receive = Fixture.receive };
    const alive: route.Liveness = .{ .context = &fixture, .beat = Fixture.alive };

    fixture.body = "\n{\"type\":\"text-delta\",\"id\":\"p\",\"text\":\"response\"}\n" ++
        "{\"type\":\"error\",\"code\":\"quota_exceeded\",\"message\":\"Model quota exhausted\",\"retryAfterMillis\":5.25,\"resetAtEpochMillis\":-1.25,\"resetSource\":\"retry-after\",\"quotaScope\":\"model\"}\n";
    const outcome = (try model.stream(model.context, allocator, std.testing.io, data, sink, alive)).?;
    try std.testing.expectEqual(.quota_exceeded, outcome.code);
    try std.testing.expectEqual(@as(f64, 5.25), outcome.retryAfterMillis.?);
    try std.testing.expectEqual(@as(f64, -1.25), outcome.resetAtEpochMillis.?);
    try std.testing.expectEqualStrings("retry-after", outcome.resetSource.?);
    try std.testing.expectEqualStrings("abababababababababababababababab", outcome.requestId.?);
    try std.testing.expectEqual(@as(usize, 1), fixture.closed);
    try std.testing.expectEqual(@as(usize, 1), fixture.events);
    try std.testing.expectEqual((fixture.body.len + Fixture.chunk - 1) / Fixture.chunk, fixture.beats);
    try std.testing.expectEqual(@as(usize, 1), fixture.signed);

    fixture.authorized = false;
    try std.testing.expectError(error.PermissionDenied, model.stream(model.context, allocator, std.testing.io, data, sink, alive));
    try std.testing.expectEqual(@as(usize, 1), fixture.signed);
    try std.testing.expectEqual(@as(usize, 1), fixture.sent);

    fixture.authorized = true;
    client.url = "https://example.invalid?api_key=synthetic-private-key";
    const blocked = (try model.stream(model.context, allocator, std.testing.io, data, sink, alive)).?;
    try std.testing.expectEqual(.invalid_request, blocked.code);
    try std.testing.expect(std.mem.find(u8, blocked.message, "private-key") == null);
    try std.testing.expectEqual(@as(usize, 1), fixture.signed);
}

test "proxy client closes streams on consumer failure, classified HTTP refusal and truncation" {
    var fixture: Fixture = .{};
    var client = fixture.client();
    const model = client.model();
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const data = try std.json.parseFromSliceLeaky(std.json.Value, allocator, input, .{});
    const sink: route.EventSink = .{ .context = &fixture, .receive = Fixture.receive };
    fixture.status = 403;
    fixture.body = "{\"code\":\"context_overflow\",\"message\":\"Shorten input.\",\"requestId\":\"host-correlation\"}";
    const status = (try model.stream(model.context, allocator, std.testing.io, data, sink, null)).?;
    try std.testing.expectEqual(.context_overflow, status.code);
    try std.testing.expectEqual(@as(u16, 403), status.httpStatus.?);
    try std.testing.expectEqualStrings("abababababababababababababababab", status.requestId.?);
    try std.testing.expectEqualStrings("Shorten input.", status.message);

    fixture.status = 503;
    fixture.body = "unexpected private body";
    const opaque_status = (try model.stream(model.context, allocator, std.testing.io, data, sink, null)).?;
    try std.testing.expectEqual(.provider_internal, opaque_status.code);
    try std.testing.expectEqualStrings("The model host answered HTTP 503.", opaque_status.message);

    fixture.status = 200;
    fixture.body = "{\"type\":\"end\"}";
    const truncated = (try model.stream(model.context, allocator, std.testing.io, data, sink, null)).?;
    try std.testing.expectEqual(.transport, truncated.code);
    try std.testing.expectEqualStrings("The model stream ended before it finished.", truncated.message);

    fixture.body = "{\"type\":\"text-delta\",\"id\":\"p\",\"text\":\"response\"}\n{\"type\":\"end\"}\n";
    fixture.consumer_refused = true;
    try std.testing.expectError(error.InvalidProxyLine, model.stream(model.context, allocator, std.testing.io, data, sink, null));
    try std.testing.expectEqual(@as(usize, 4), fixture.closed);
    try std.testing.expect(fixture.position < fixture.body.len);
}

const Fixture = struct {
    const chunk = 7;
    status: u16 = 200,
    body: []const u8 = "{\"type\":\"end\"}\n",
    position: usize = 0,
    closed: usize = 0,
    sent: usize = 0,
    signed: usize = 0,
    events: usize = 0,
    beats: usize = 0,
    authorized: bool = true,
    checked: bool = false,
    consumer_refused: bool = false,

    fn client(fixture: *Fixture) proxy.Client {
        return .{
            .url = "/api/model?version=1&max_tokens=20",
            .base_url = "http://127.0.0.1:8080/",
            .permission = .{ .context = fixture, .check = check },
            .credentials = .{ .context = fixture, .headers = sign },
            .transport = .{ .context = fixture, .send = send },
            .ids = .{ .bytes = id },
        };
    }

    fn id(_: ?*anyopaque, _: Io, bytes: *[16]u8) route.RuntimeError!void {
        @memset(bytes, 0xab);
    }

    fn check(pointer: ?*anyopaque, _: Io, model: []const u8, url: []const u8) route.RuntimeError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        if (!fixture.authorized or !std.mem.eql(u8, target, url) or !std.mem.eql(u8, model, "native-fixture"))
            return error.PermissionDenied;
        fixture.checked = true;
    }

    fn sign(pointer: ?*anyopaque, _: Allocator, _: Io, _: route.PublicRequest) route.RuntimeError![]const route.Header {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        if (!fixture.checked) return error.Transport;
        fixture.checked = false;
        fixture.signed += 1;
        return &.{.{ .name = "authorization", .value = "Bearer synthetic-fixture" }};
    }

    fn send(pointer: ?*anyopaque, _: Io, request: route.Request, timeout: Io.Timeout) route.RuntimeError!route.Response {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        if (timeout != .duration or !std.mem.eql(u8, target, request.public.url) or !std.mem.eql(u8, exact_body, request.public.body) or
            request.public.publicHeaders.len != 3 or request.signed.len != 1 or
            !std.mem.eql(u8, "authorization", request.signed[0].name)) return error.Transport;
        fixture.sent += 1;
        fixture.position = 0;
        return .{ .context = fixture, .status = fixture.status, .read = read, .close = close };
    }

    fn read(pointer: ?*anyopaque, _: Io, bytes: []u8, _: Io.Timeout) route.RuntimeError!usize {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        const len = @min(bytes.len, chunk, fixture.body.len - fixture.position);
        @memcpy(bytes[0..len], fixture.body[fixture.position..][0..len]);
        fixture.position += len;
        return len;
    }

    fn close(pointer: ?*anyopaque, _: Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        fixture.closed += 1;
    }

    fn receive(pointer: ?*anyopaque, event: route.ModelEvent) anyerror!void {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        if (fixture.consumer_refused) return error.InvalidProxyLine;
        try std.testing.expectEqual(.@"text-delta", std.meta.activeTag(event));
        try std.testing.expectEqualStrings("response", event.@"text-delta".text);
        fixture.events += 1;
    }

    fn alive(pointer: ?*anyopaque, _: Io) Io.Cancelable!void {
        const fixture: *Fixture = @ptrCast(@alignCast(pointer.?));
        fixture.beats += 1;
    }
};
