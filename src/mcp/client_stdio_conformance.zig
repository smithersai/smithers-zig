const std = @import("std");
const stdio = @import("client_stdio.zig");
const client = @import("client.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const request_bytes = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
const list: client.Request = .{ .id = 1, .bytes = request_bytes, .timeout_ms = 40, .method = "tools/list" };

const Harness = struct {
    input: []const u8,
    output: [4096]u8 = undefined,
    used: usize = 0,
    offset: usize = 0,
    chunk: usize = 4096,
    time: u64 = 0,
    timeout_at: ?usize = null,
    write_failure: bool = false,
    closes: usize = 0,

    fn open(harness: *Harness, limits: stdio.Limits) !stdio.Session {
        return stdio.Session.init(allocator, io, .{
            .context = harness,
            .read = read,
            .write = write,
            .try_send = send,
            .close = close,
        }, .{ .context = harness, .milliseconds = millis }, limits);
    }

    fn read(context: *anyopaque, _: std.Io, buffer: []u8, remaining: u64) client.McpError!usize {
        const harness: *Harness = @ptrCast(@alignCast(context));
        if (harness.timeout_at == harness.offset) {
            harness.timeout_at = null;
            harness.time += remaining;
            return error.Timeout;
        }
        const count = @min(buffer.len, harness.chunk, harness.input.len - harness.offset);
        @memcpy(buffer[0..count], harness.input[harness.offset..][0..count]);
        harness.offset += count;
        return count;
    }

    fn write(context: *anyopaque, _: std.Io, frame: []const u8, remaining: u64) client.McpError!void {
        const harness: *Harness = @ptrCast(@alignCast(context));
        if (remaining == 0 or harness.closes != 0) return error.ProtocolError;
        if (harness.write_failure) return error.ConnectionClosed;
        if (!harness.append(frame)) return error.ProtocolError;
    }

    fn send(context: *anyopaque, _: std.Io, frame: []const u8) bool {
        const harness: *Harness = @ptrCast(@alignCast(context));
        return harness.append(frame);
    }

    fn append(harness: *Harness, frame: []const u8) bool {
        if (frame.len > harness.output.len - harness.used) return false;
        @memcpy(harness.output[harness.used..][0..frame.len], frame);
        harness.used += frame.len;
        return true;
    }

    fn millis(context: ?*anyopaque, _: std.Io) u64 {
        const harness: *Harness = @ptrCast(@alignCast(context.?));
        return harness.time;
    }

    fn close(context: *anyopaque, _: std.Io) void {
        const harness: *Harness = @ptrCast(@alignCast(context));
        harness.closes += 1;
    }
};

test "outbound stdio connects through split noise and CRLF, answers server requests, and consumes an EOF reply" {
    var harness: Harness = .{
        .chunk = 1,
        .input = "information from peer\n\r\n" ++
            "[{\"ignored\":true},{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}," ++
            "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\"}}}]\r\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":\"server-2\",\"method\":\"unknown\"}\n" ++
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"unknown\"}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"météo\",\"inputSchema\":{\"type\":\"object\"}}]}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"λ\"}]}}",
    };
    var session = try harness.open(.{});
    defer session.deinit();
    var connection = try client.McpClient.connect(allocator, io, .{ .server = "fixture" }, session.transport());
    defer connection.deinit();
    try std.testing.expectEqualStrings("2025-03-26", connection.protocol);
    try std.testing.expectEqualStrings("météo", connection.tools[0].name);
    var result = try connection.callTool(allocator, "météo", .{ .object = .{} });
    defer result.deinit();
    try std.testing.expectEqualStrings("λ", result.content[0].get("text").?.string);
    try std.testing.expectError(error.ConnectionClosed, connection.callTool(allocator, "météo", .{ .object = .{} }));
    try std.testing.expectEqual(@as(usize, 1), harness.closes);
    var sent = std.mem.splitScalar(u8, harness.output[0..harness.used], '\n');
    try std.testing.expect(std.mem.indexOf(u8, sent.next().?, "\"method\":\"initialize\"") != null);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}", sent.next().?);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", sent.next().?);
    try std.testing.expect(std.mem.indexOf(u8, sent.next().?, "\"method\":\"tools/list\"") != null);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":\"server-2\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}", sent.next().?);
    try std.testing.expect(std.mem.indexOf(u8, sent.next().?, "\"method\":\"tools/call\"") != null);
    try std.testing.expectEqualStrings("", sent.next().?);
}

test "outbound stdio cancels a timed-out request and resumes a split late reply without crossing request ids" {
    var harness: Harness = .{
        .chunk = 8,
        .timeout_at = 16,
        .input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1}\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":2}\n",
    };
    var session = try harness.open(.{});
    defer session.deinit();
    const transport = session.transport();
    try std.testing.expectError(error.Timeout, transport.exchange(transport.context, allocator, io, list));
    try std.testing.expectEqualStrings(request_bytes ++ "\n" ++
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1,\"reason\":\"request no longer awaited\"}}\n", harness.output[0..harness.used]);
    const next: client.Request = .{
        .id = 2,
        .bytes = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
        .timeout_ms = 40,
        .method = "tools/list",
    };
    const reply = try transport.exchange(transport.context, allocator, io, next);
    defer allocator.free(reply);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":2}", reply);
    try std.testing.expectEqual(@as(usize, 0), harness.closes);
}

test "outbound stdio initialization timeout sends no request cancellation" {
    var harness: Harness = .{ .input = "", .timeout_at = 0 };
    var session = try harness.open(.{});
    defer session.deinit();
    try std.testing.expectError(error.Timeout, client.McpClient.connect(allocator, io, .{ .server = "fixture" }, session.transport()));
    const output = harness.output[0..harness.used];
    try std.testing.expect(std.mem.indexOf(u8, output, "\"method\":\"initialize\"") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output, "\n"));
    try std.testing.expectEqual(@as(usize, 1), harness.closes);
}

test "outbound stdio enforces frame limits and permanently closes on invalid tagged input or partial write failure" {
    const exact = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":0}";
    var complete: Harness = .{ .input = exact ++ "\r\n", .chunk = 1 };
    var exact_session = try complete.open(.{ .inbound = exact.len, .outbound = request_bytes.len + 1 });
    defer exact_session.deinit();
    const transport = exact_session.transport();
    const reply = try transport.exchange(transport.context, allocator, io, list);
    defer allocator.free(reply);
    try std.testing.expectEqualStrings(exact, reply);
    for ([_]Harness{
        .{ .input = exact ++ " \r\n", .chunk = 1 },
        .{ .input = "{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":0}\n" },
        .{ .input = exact, .write_failure = true },
    }) |fixture| {
        var harness = fixture;
        var session = try harness.open(.{ .inbound = exact.len, .outbound = request_bytes.len + 1 });
        defer session.deinit();
        const current = session.transport();
        try std.testing.expectError(if (harness.write_failure) error.ConnectionClosed else error.ProtocolError, current.exchange(current.context, allocator, io, list));
        try std.testing.expectError(error.ConnectionClosed, current.exchange(current.context, allocator, io, list));
        try std.testing.expectEqual(@as(usize, 1), harness.closes);
    }
}
