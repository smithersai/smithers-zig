const std = @import("std");
const proxy = @import("proxy_wire.zig");
const route = @import("route.zig");
const timing = @import("timing.zig");

test "proxy frames are independent of fragmentation and stop at the first terminal line" {
    const Capture = struct {
        events: usize = 0,

        fn receive(pointer: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            const capture: *@This() = @ptrCast(@alignCast(pointer.?));
            capture.events += 1;
            switch (capture.events) {
                1 => {
                    try std.testing.expectEqual(.@"text-delta", std.meta.activeTag(event));
                    try std.testing.expectEqualStrings("repaired � text", event.@"text-delta".text);
                },
                2 => {
                    try std.testing.expectEqual(.retry, std.meta.activeTag(event));
                    try std.testing.expectEqual(@as(i64, 2), event.retry.attempt);
                    try std.testing.expectEqual(@as(f64, 0), event.retry.delayMillis);
                },
                else => return error.UnexpectedFrame,
            }
        }
    };

    const input = "\xef\xbb\xbf\n\t \r\n" ++
        "{\"type\":\"text-delta\",\"id\":\"part\",\"text\":\"repaired \xff text\",\"strip\":true}\r" ++
        "{\"type\":\"retry\",\"attempt\":2,\"code\":\"transport\"}\n" ++
        "{\"type\":\"end\"}\n";
    const ignored: [1024]u8 = @splat('x');
    const all = input ++ ignored;
    for (1..all.len + 1) |stride| {
        var capture: Capture = .{};
        var decoder = proxy.Decoder.init(std.testing.allocator, 160);
        defer decoder.deinit();
        const sink: route.EventSink = .{ .context = &capture, .receive = Capture.receive };
        var start: usize = 0;
        while (start < all.len) {
            const end = @min(start + stride, all.len);
            try decoder.feed(all[start..end], sink);
            start = end;
        }
        try std.testing.expectEqual(.end, std.meta.activeTag(try decoder.finish()));
        try std.testing.expectEqual(@as(usize, 2), capture.events);
    }
}

test "proxy distinguishes oversized and malformed lines from a response that ended without its terminal" {
    const Sink = struct {
        fn receive(_: ?*anyopaque, _: route.ModelEvent) anyerror!void {
            return error.UnexpectedFrame;
        }
    };
    const sink: route.EventSink = .{ .context = null, .receive = Sink.receive };
    const cases = [_]struct { wire: []const u8, expected: anyerror }{
        .{ .wire = "{\"type\":\"end\"}", .expected = error.TruncatedProxyStream },
        .{ .wire = "{\"type\":\"end\"}\r", .expected = error.TruncatedProxyStream },
        .{ .wire = " \t\n", .expected = error.TruncatedProxyStream },
        .{ .wire = "{not-json}\n", .expected = error.InvalidProxyLine },
        .{ .wire = "{\"type\":\"text-start\",\"id\":null}\n", .expected = error.InvalidProxyLine },
        .{ .wire = "{\"type\":\"retry\",\"attempt\":9007199254740992,\"code\":\"x\"}\n", .expected = error.InvalidProxyLine },
        .{ .wire = "{\"type\":\"error\",\"code\":\"rate_limited\",\"message\":\"limit\",\"retryAfterMillis\":-1}\n", .expected = error.InvalidProxyLine },
        .{ .wire = "{\"type\":\"error\",\"code\":\"rate_limited\",\"message\":\"limit\",\"quotaScope\":null}\n", .expected = error.InvalidProxyLine },
    };
    for (cases) |fixture| {
        var decoder = proxy.Decoder.init(std.testing.allocator, proxy.max_line_bytes);
        defer decoder.deinit();
        const result: anyerror!proxy.Terminal = blk: {
            decoder.feed(fixture.wire, sink) catch |err| break :blk err;
            break :blk decoder.finish();
        };
        try std.testing.expectError(fixture.expected, result);
    }
    var limited = proxy.Decoder.init(std.testing.allocator, 5);
    defer limited.deinit();
    try limited.feed("    ", sink);
    try std.testing.expectError(error.ProxyLineTooLarge, limited.feed("  \n", sink));
}

test "proxy wire retains exact reset evidence while suppressing the provider's failure text" {
    const allocator = std.testing.allocator;
    const Sink = struct {
        fn receive(_: ?*anyopaque, event: route.ModelEvent) anyerror!void {
            try std.testing.expectEqual(.settle, std.meta.activeTag(event));
            try std.testing.expectEqualStrings("\xed\xa0\xbd", event.settle.responseId.?);
            try std.testing.expectEqual(@as(f64, 0), event.settle.timing.?.closedMs.?);
        }
    };
    const sink: route.EventSink = .{ .context = null, .receive = Sink.receive };
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    const watch: timing.Timing = .{ .closedMs = 0 };
    const reset = (try @import("reset_metadata.zig").fromResponse(allocator, &.{.{ .name = "retry-after-ms", .value = "75" }}, "", 25)).?;
    try proxy.writeEvent(allocator, &output.writer, .{ .settle = .{ .stopReason = .stop, .responseId = "\xed\xa0\xbd", .timing = &watch } });
    try proxy.writeTerminal(allocator, &output.writer, .{ .failure = proxy.ErrorLine.fromFailure(&.{
        .code = .quota_exceeded,
        .message = "secret provider evidence",
        .retryAfterMillis = 75,
        .resetAtEpochMillis = 100,
        .reported_reset_source = reset.source,
        .quotaScope = .account,
        .httpStatus = 402,
    }) });
    const expected = "{\"type\":\"settle\",\"stopReason\":\"stop\",\"responseId\":\"\\ud83d\",\"timing\":{\"closedMs\":0}}\n" ++
        "{\"type\":\"error\",\"code\":\"quota_exceeded\",\"message\":\"Model quota exhausted\",\"retryAfterMillis\":75,\"resetAtEpochMillis\":100,\"resetSource\":\"retry-after-ms\",\"quotaScope\":\"account\"}\n";
    try std.testing.expectEqualStrings(expected, output.written());
    var decoder = proxy.Decoder.init(allocator, proxy.max_line_bytes);
    defer decoder.deinit();
    try decoder.feed(output.written(), sink);
    output.clearRetainingCapacity();
    try std.testing.expectEqual(@as(f64, 100), (try decoder.finish()).failure.resetAtEpochMillis.?);
    try std.testing.expectEqualStrings("retry-after-ms", (try decoder.finish()).failure.resetSource.?);

    var fractional = proxy.Decoder.init(allocator, proxy.max_line_bytes);
    defer fractional.deinit();
    try fractional.feed("{\"type\":\"error\",\"code\":\"quota_exceeded\",\"message\":\"bounded\",\"retryAfterMillis\":1.25,\"resetAtEpochMillis\":-1.25}\n", sink);
    const metadata = (try fractional.finish()).failure;
    try std.testing.expectEqual(@as(f64, 1.25), metadata.retryAfterMillis.?);
    try std.testing.expectEqual(@as(f64, -1.25), metadata.resetAtEpochMillis.?);

    try proxy.writeErrorBody(allocator, &output.writer, .{ .code = .authentication, .message = "Sign in.", .requestId = "client:42" });
    try std.testing.expectEqualStrings("{\"code\":\"authentication\",\"message\":\"Sign in.\",\"requestId\":\"client:42\"}", output.written());
    var body = try proxy.readErrorBody(allocator, output.written());
    defer body.deinit();
    try std.testing.expectEqualStrings("client:42", body.wire.requestId);
    try std.testing.expectEqualStrings("opaque_.:42-a", proxy.requestId("opaque_.:42-a").?);
    try std.testing.expect(proxy.requestId("user\ntext") == null);
    try std.testing.expect(proxy.requestId("é") == null);
}
