//! Provider shape, typed outcome and actual no-redirect transport conformance.
const std = @import("std");
const channels = @import("channels.zig");
const http = @import("channel_http.zig");
const webhook = @import("alert_webhook.zig");
const alert_channels = @import("alert_channels.zig");
const policy = @import("alert_policy.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

test "notification channels validate destinations, emitted provider data and sanitized outcomes" {
    const Fixture = struct {
        sent: usize = 0,
        response: http.Response = .{ .status = 200, .body = "{\"id\":\"fixture-message\"}" },
        observed: ?channels.Observation = null,

        fn send(context: ?*anyopaque, _: Allocator, _: Io, request: http.Request, timeout: Io.Timeout) http.Error!http.Response {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.sent += 1;
            std.testing.expectEqual(.manual, request.redirects) catch return error.Unreachable;
            std.testing.expectEqual(.disabled, request.tracing) catch return error.Unreachable;
            std.testing.expectEqual(Io.Duration.fromSeconds(10), timeout.duration.raw) catch return error.Unreachable;
            if (std.mem.endsWith(u8, request.url.reveal(), "/emails")) {
                std.testing.expectEqualStrings("Bearer fixture-key", request.headers[0].value.reveal()) catch return error.Unreachable;
                std.testing.expectEqualStrings("alert:run:1", request.headers[1].value.reveal()) catch return error.Unreachable;
                std.testing.expectEqualStrings("{\"from\":\"sender@example.invalid\",\"to\":[\"mail@example.invalid\"],\"subject\":\"Alert\",\"text\":\"Fixture\"}", request.body) catch return error.Unreachable;
            } else {
                std.testing.expectEqualStrings("https://api.telegram.org/bot123:fixture/sendMessage", request.url.reveal()) catch return error.Unreachable;
                std.testing.expectEqualStrings("{\"chat_id\":\"@chat_name\",\"text\":\"Alert\\n\\nFixture\",\"link_preview_options\":{\"is_disabled\":true}}", request.body) catch return error.Unreachable;
            }
            return fixture.response;
        }

        fn observe(context: ?*anyopaque, _: Io, result: channels.Observation) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.observed = result;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var storage: std.heap.ArenaAllocator = .init(allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    var fixture: Fixture = .{};
    const port = try channels.Channels.init(.{ .context = &fixture, .send = Fixture.send }, .{
        .email = .{ .api_key = .init("fixture-key"), .from = "sender@example.invalid" },
        .telegram = .{ .token = .init("123:fixture") },
    }, .{ .context = &fixture, .finished = Fixture.observe });
    const message: channels.Message = .{ .id = "alert:run:1", .subject = "Alert", .text = "Fixture" };
    const mail: channels.Destination = .{ .email = &.{"mail@example.invalid"} };
    const telegram: channels.Destination = .{ .telegram = "@chat_name" };
    const invalid = try port.send(allocator, arena, io, .{ .email = &.{"mail@example"} }, message);
    try std.testing.expectEqualStrings("invalid_message", invalid.refused.reason.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.sent);
    try std.testing.expectEqualStrings("fixture-message", (try port.send(allocator, arena, io, mail, message)).sent.provider_id.?);
    fixture.response = .{ .status = 200, .body = "{\"ok\":true,\"result\":{\"message_id\":17}}" };
    try std.testing.expectEqualStrings("17", (try port.send(allocator, arena, io, telegram, message)).sent.provider_id.?);
    fixture.response = .{ .status = 429, .retry_after = " 2 ", .body = "{\"description\":\"arbitrary diagnostic\",\"parameters\":{\"retry_after\":5}}" };
    const held = (try port.send(allocator, arena, io, telegram, message)).failed;
    try std.testing.expectEqual(.rate_limited, held.code);
    try std.testing.expectEqual(@as(?u53, 2000), held.retry_after_ms);
    try std.testing.expectEqualStrings("provider_rejected", held.reason.?);
    try std.testing.expectEqual(@as(?u16, 429), fixture.observed.?.status);
    try std.testing.expectEqual(@as(?u53, 1000), channels.waitMillis(.{ .string = "\u{a0}1\u{feff}" }));
    fixture.response = .{ .status = 200, .body = "{\"ok\":true}" };
    try std.testing.expectEqualStrings("invalid_response", (try port.send(allocator, arena, io, telegram, message)).failed.reason.?);
    fixture.response = .{ .status = 403, .body = "{\"name\":\"validation_error\"}" };
    try std.testing.expectEqual(.unauthorized, (try port.send(allocator, arena, io, mail, message)).refused.code);
    try std.testing.expectEqual(@as(usize, 5), fixture.sent);
}

test "notification channel sink maps permanent refusal and preserves receiver backoff" {
    const Fixture = struct {
        status: u16 = 401,
        fn send(context: ?*anyopaque, _: Allocator, _: Io, _: http.Request, _: Io.Timeout) http.Error!http.Response {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            return .{ .status = fixture.status, .retry_after = "3" };
        }
    };
    var fixture: Fixture = .{};
    var storage: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    const io = std.testing.io;
    const port = try channels.Channels.init(.{ .context = &fixture, .send = Fixture.send }, .{
        .email = .{ .api_key = .init("fixture-key"), .from = "sender@example.invalid" },
    }, null);
    var sender: alert_channels.ChannelSink = .{
        .channels = port,
        .destination = .{ .email = &.{"mail@example.invalid"} },
        .digest = .standard,
    };
    const service = sender.service();
    const alert: policy.Alert = .{
        .run_id = "run",
        .condition = "disk",
        .since = 0,
        .opening = 7,
        .fired_at = 0,
        .severity = .critical,
        .coalescing_key = "run:disk",
    };
    const id = try policy.alertId(arena, alert);
    const denied = (try service.deliver(service.context, arena, io, id, alert)).failed;
    try std.testing.expectEqual(.sink_rejected, denied.code);
    try std.testing.expectEqual(@as(?bool, false), denied.retryable);
    try std.testing.expectEqualStrings("unauthorized", denied.reason.?);
    fixture.status = 429;
    const blocked = (try service.deliver(service.context, arena, io, id, alert)).failed;
    try std.testing.expectEqual(@as(?bool, null), blocked.retryable);
    try std.testing.expectEqual(@as(?u53, 3000), blocked.retry_after_ms);
}

test "notification webhook sends the stable id once and surfaces a loopback redirect" {
    const platform = @import("builtin").os.tag;
    if (platform != .linux and platform != .macos) return error.SkipZigTest;
    const Peer = struct {
        fn answer(listener: *Io.net.Server, io: Io, redirect_to: []const u8) !void {
            const client = try listener.accept(io);
            defer client.close(io);
            var in_buffer: [1024]u8 = undefined;
            var out_buffer: [1024]u8 = undefined;
            var input = client.reader(io, &in_buffer);
            var output = client.writer(io, &out_buffer);
            var server = std.http.Server.init(&input.interface, &output.interface);
            var request = try server.receiveHead();
            try std.testing.expectEqual(.POST, request.head.method);
            try std.testing.expectEqualStrings("/fixture?token=synthetic-only", request.head.target);
            var headers = request.iterateHeaders();
            var checked: usize = 0;
            while (headers.next()) |header| {
                if (std.ascii.eqlIgnoreCase(header.name, "idempotency-key")) {
                    try std.testing.expectEqualStrings("alert:run:disk:0:s7", header.value);
                    checked += 1;
                }
                if (std.ascii.eqlIgnoreCase(header.name, "authorization")) {
                    try std.testing.expectEqualStrings("Bearer fixture-only", header.value);
                    checked += 1;
                }
                if (std.ascii.eqlIgnoreCase(header.name, "traceparent")) return error.UnexpectedTrace;
            }
            try std.testing.expectEqual(@as(usize, 2), checked);
            const body = try (try request.readerExpectContinue(&.{})).allocRemaining(std.testing.allocator, .limited(2048));
            defer std.testing.allocator.free(body);
            const wire = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
            defer wire.deinit();
            try std.testing.expectEqualStrings("alert:run:disk:0:s7", wire.value.object.get("alertId").?.string);
            try std.testing.expect(!wire.value.object.contains("summary"));
            try request.respond("", .{ .status = .found, .keep_alive = false, .extra_headers = &.{.{ .name = "location", .value = redirect_to }} });
        }
    };
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const memory = arena.allocator();
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const url = try std.fmt.allocPrint(memory, "http://127.0.0.1:{d}/fixture?token=synthetic-only", .{listener.socket.address.getPort()});
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    var native: http.Native = .{ .client = &client };
    var sender = try webhook.Webhook.init(native.service(), .{
        .url = .init(url),
        .headers = &.{
            .{ .name = "authorization", .value = .init("Bearer fixture-only") },
            .{ .name = "Idempotency-Key", .value = .init("ignored-duplicate") },
        },
    });
    const alert: policy.Alert = .{
        .run_id = "run",
        .condition = "disk",
        .since = 0,
        .opening = 7,
        .fired_at = 10_000,
        .severity = .critical,
        .coalescing_key = "run:disk",
    };
    const text = try alert_channels.messageOf(memory, .standard, alert);
    try std.testing.expectEqualStrings("[critical] disk", text.subject);
    try std.testing.expectEqualStrings("Run: run\nSince: 1970-01-01T00:00:00.000Z\nAlert: alert:run:disk:0:s7", text.text);
    var peer = try io.concurrent(Peer.answer, .{ &listener, io, "http://127.0.0.1:1/unused" });
    defer peer.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => std.log.err("webhook response fixture: {t}", .{err}),
    };
    const service = sender.service();
    const result = try service.deliver(service.context, memory, io, text.id, alert);
    try peer.await(io);
    try std.testing.expectEqual(.sink_rejected, result.failed.code);
    try std.testing.expectEqual(@as(?u16, 302), result.failed.status);
    try std.testing.expectEqualStrings("Alert webhook answered 302", result.failed.message);
}
