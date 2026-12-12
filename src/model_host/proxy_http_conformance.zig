const std = @import("std");
const builtin = @import("builtin");
const client_proxy = @import("../model/proxy.zig");
const server_proxy = @import("../model/proxy_server.zig");
const model = @import("../model/route.zig");
const failure = @import("../model/failure.zig");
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
    var host: Host = .{};
    var future = try io.concurrent(Host.answer, .{ &host, allocator, io, &listener });
    defer future.cancel(io) catch |err| std.log.err("proxy fixture listener cleanup failed with {s}", .{@errorName(err)});
    var client: client_proxy.Client = .{
        .url = url,
        .transport = http_transport.service(),
        .permission = .{ .context = null, .check = Host.permit },
        .credentials = .{ .context = null, .headers = Host.headers },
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
}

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
        const status = try native.serve(.{ .context = host, .prepare = prepare, .on_end = meter }, allocator, io, &head);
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
        try sink.receive(sink.context, .{ .usage = .{ .outputTokens = 2 } });
        try sink.receive(sink.context, .{ .settle = .{ .stopReason = .stop } });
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
