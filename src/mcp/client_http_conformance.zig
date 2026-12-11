const std = @import("std");
const client = @import("client.zig");
const http = @import("client_http.zig");
const events = @import("client_events.zig");
const secret = @import("../secrets/binding.zig");
const check = std.testing;
const io = check.io;
const allocator = check.allocator;
const Error = client.McpError;
const endpoint = "https://example.invalid/mcp?fixture=synthetic";
const session_id = "fixture-session";
const protocol = "2025-03-26";
const initialized = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"" ++ protocol ++ "\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\"}}}";
const tool_row = "{\"jsonrpc\":\"2.0\",\"id\":\"2\",\"result\":{\"tools\":[{\"name\":\"fixture\",\"inputSchema\":{\"type\":\"object\"}}]}}";

const Step = struct {
    contains: []const u8 = "",
    deletion: bool = false,
    established: bool = true,
    status: u16 = 200,
    new_session: ?[]const u8 = null,
    media: []const u8 = "application/json",
    bytes: ?[]const u8 = null,
    chunk: usize = 4096,
    timed_out: bool = false,
    offset: usize = 0,
    finished: usize = 0,
    complete: bool = false,

    fn read(context: ?*anyopaque, _: std.Io, out: []u8, timeout: std.Io.Timeout) Error!usize {
        const step: *Step = @ptrCast(@alignCast(context.?));
        if (timeout != .deadline or step.finished != 0) return error.ProtocolError;
        if (step.timed_out) return error.Timeout;
        const bytes = step.bytes.?;
        const count = @min(out.len, step.chunk, bytes.len - step.offset);
        @memcpy(out[0..count], bytes[step.offset..][0..count]);
        step.offset += count;
        return count;
    }

    fn finish(context: ?*anyopaque, _: std.Io, complete: bool) void {
        const step: *Step = @ptrCast(@alignCast(context.?));
        step.finished += 1;
        step.complete = complete;
    }
};

const Harness = struct {
    steps: []Step,
    next: usize = 0,
    token_calls: usize = 0,
    auth: bool = true,
    canceled: bool = false,
    close_failure: ?Error = null,

    fn open(harness: *Harness, limits: http.Limits) !http.Session {
        return http.Session.init(allocator, io, .{ .context = harness, .send = send, .cancel = cancel }, .{
            .endpoint = endpoint,
            .authorization = if (harness.auth) .{ .context = harness, .get = token } else null,
            .limits = limits,
            .diagnostics = .{ .context = harness, .close_failed = closeFailed },
        });
    }

    fn token(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, timeout: std.Io.Timeout) Error!secret.Redacted {
        const harness: *Harness = @ptrCast(@alignCast(context.?));
        if (timeout != .deadline) return error.ProtocolError;
        harness.token_calls += 1;
        return .init(try std.fmt.allocPrint(arena, "fixture-token-{d}", .{harness.token_calls}));
    }

    fn send(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, request: http.Request) Error!http.Response {
        const harness: *Harness = @ptrCast(@alignCast(context.?));
        if (harness.next >= harness.steps.len or request.deadline != .deadline) return error.ProtocolError;
        const step = &harness.steps[harness.next];
        harness.next += 1;
        if (!std.mem.eql(u8, endpoint, request.endpoint.reveal()) or request.redirect != .manual or request.tracing != .redacted)
            return error.ProtocolError;
        if (harness.auth) {
            if (harness.token_calls != harness.next) return error.ProtocolError;
            const expected = try std.fmt.allocPrint(arena, "fixture-token-{d}", .{harness.next});
            if (!std.mem.eql(u8, expected, (request.bearer orelse return error.ProtocolError).reveal())) return error.ProtocolError;
        } else if (request.bearer != null) return error.ProtocolError;
        if (step.established) {
            if (!std.mem.eql(u8, session_id, (request.headers.session orelse return error.ProtocolError).reveal()) or
                !std.mem.eql(u8, protocol, request.headers.protocol orelse return error.ProtocolError)) return error.ProtocolError;
        } else if (request.headers.session != null or request.headers.protocol != null) return error.ProtocolError;
        if (step.deletion) {
            if (request.method != .delete or request.body.len != 0) return error.ProtocolError;
        } else if (request.method != .post or std.mem.indexOf(u8, request.body, step.contains) == null) return error.ProtocolError;
        return .{
            .status = step.status,
            .content_type = step.media,
            .session = if (step.new_session) |value| .init(value) else null,
            .body = if (step.bytes != null) .{ .context = step, .read = Step.read, .finish = Step.finish } else null,
        };
    }

    fn cancel(context: ?*anyopaque, _: std.Io, request: http.Cancellation) bool {
        const harness: *Harness = @ptrCast(@alignCast(context.?));
        harness.canceled = request.deadline == .deadline and request.authorization != null and
            std.mem.eql(u8, (request.headers.session orelse return false).reveal(), session_id) and
            std.mem.indexOf(u8, request.body, "\"method\":\"notifications/cancelled\"") != null and
            std.mem.indexOf(u8, request.body, "\"requestId\":3") != null;
        return harness.canceled;
    }

    fn closeFailed(context: ?*anyopaque, err: Error) void {
        const harness: *Harness = @ptrCast(@alignCast(context.?));
        harness.close_failure = err;
    }
};

test "outbound MCP HTTP negotiates, serves a peer ping, and releases unread events" {
    const stream = "id: zero\r\ndata:\r\n\r\n: comment\r" ++
        "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\r\r" ++
        "data: " ++ tool_row ++ "\n\n" ++ "data: ignored after reply\n\n";
    var steps = [_]Step{
        .{ .established = false, .contains = "initialize", .new_session = session_id, .bytes = initialized, .chunk = 2 },
        .{ .contains = "notifications/initialized", .status = 202, .bytes = "" },
        .{ .contains = "tools/list", .media = "Text/Event-Stream; charset=UTF-8", .bytes = stream, .chunk = 1 },
        .{ .contains = "\"id\":2,\"result\":{}", .status = 202 },
        .{ .contains = "tools/call", .bytes = "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"http fixture\"}]}}" },
        .{ .deletion = true, .status = 204 },
    };
    var harness: Harness = .{ .steps = &steps };
    var session = try harness.open(.{});
    defer session.deinit();
    var connection = try client.McpClient.connect(allocator, io, .{ .server = "fixture" }, session.transport());
    defer connection.deinit();
    try check.expectEqualStrings(protocol, connection.protocol);
    var result = try connection.callTool(allocator, "fixture", .{ .object = .{} });
    defer result.deinit();
    try check.expectEqualStrings("http fixture", result.content[0].get("text").?.string);
    connection.close();
    try check.expectEqual(steps.len, harness.next);
    try check.expectEqual(steps.len, harness.token_calls);
    try check.expectEqual(@as(usize, 1), steps[0].finished);
    try check.expectEqual(@as(usize, 1), steps[1].finished);
    try check.expectEqual(@as(usize, 1), steps[2].finished);
    try check.expect(steps[0].complete and steps[1].complete and !steps[2].complete and steps[4].complete);
    try check.expect(steps[2].offset < stream.len);
    try check.expectEqual(@as(?Error, null), harness.close_failure);
}

test "outbound MCP HTTP redirects and expired sessions prevent further sends" {
    for ([_]u16{ 302, 0, 404 }) |status| {
        var steps = [_]Step{
            .{ .established = false, .contains = "initialize", .new_session = session_id, .bytes = initialized },
            .{ .contains = "notifications/initialized", .status = 202 },
            .{ .contains = "tools/list", .status = status, .bytes = "unread" },
        };
        var harness: Harness = .{ .steps = &steps };
        var session = try harness.open(.{});
        defer session.deinit();
        try check.expectError(if (status == 404) error.ConnectionClosed else error.ProtocolError, client.McpClient.connect(allocator, io, .{ .server = "fixture" }, session.transport()));
        try check.expectEqual(steps.len, harness.next);
        try check.expectEqual(steps.len, harness.token_calls);
        try check.expectEqual(@as(usize, 0), steps[2].offset);
        try check.expectEqual(@as(usize, 1), steps[2].finished);
        try check.expectEqual(@as(?Error, null), harness.close_failure);
    }
}

test "outbound MCP HTTP queues cancellation after dispatch and preserves its session" {
    var steps = [_]Step{
        .{ .established = false, .contains = "initialize", .new_session = session_id, .bytes = initialized },
        .{ .contains = "notifications/initialized", .status = 202 },
        .{ .contains = "tools/list", .bytes = tool_row },
        .{ .contains = "tools/call", .bytes = "", .timed_out = true },
        .{ .contains = "tools/call", .bytes = "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"content\":[]}}" },
        .{ .deletion = true, .status = 204 },
    };
    var harness: Harness = .{ .steps = &steps };
    var session = try harness.open(.{});
    defer session.deinit();
    var connection = try client.McpClient.connect(allocator, io, .{ .server = "fixture" }, session.transport());
    defer connection.deinit();
    try check.expectError(error.Timeout, connection.callTool(allocator, "fixture", .{ .object = .{} }));
    try check.expect(harness.canceled);
    try check.expectEqual(@as(usize, 1), steps[3].finished);
    try check.expect(!steps[3].complete);
    var result = try connection.callTool(allocator, "fixture", .{ .object = .{} });
    defer result.deinit();
    try check.expectEqual(@as(usize, 0), result.content.len);
}

test "outbound MCP HTTP refuses credentials for ambiguous or remote cleartext endpoints before issuing auth" {
    var harness: Harness = .{ .steps = &.{} };
    const transport: http.Transport = .{ .context = &harness, .send = Harness.send };
    const token: http.Token = .{ .context = &harness, .get = Harness.token };
    for ([_][]const u8{
        "http://example.invalid/mcp",
        "http://127.0.0.1.example.invalid/mcp",
        "http://localhost.example.invalid/mcp",
        "https://localhost@untrusted.invalid/mcp",
        "https://localhost/mcp#unexpected",
        "https://localhost/\r\ninvalid",
        "file:///local",
    }) |url| {
        try check.expectError(error.ProtocolError, http.Session.init(allocator, io, transport, .{ .endpoint = url, .authorization = token }));
    }
    for ([_][]const u8{ "http://localhost:8080/mcp", "http://127.4.5.6/mcp", "http://[::1]/mcp" }) |url| {
        var session = try http.Session.init(allocator, io, transport, .{ .endpoint = url, .authorization = token });
        session.deinit();
    }
    try check.expectEqual(@as(usize, 0), harness.token_calls);
}

test "outbound MCP HTTP data decoder retains partial events and clamps line event and response sizes" {
    var decoder = events.Decoder.init(allocator, 9, 32);
    defer decoder.deinit();
    var empty: []const u8 = "data:\n\n";
    try decoder.admit(empty.len);
    try check.expectEqual(@as(?[]const u8, null), try decoder.next(&empty));
    var part: []const u8 = "data: 12\r";
    try decoder.admit(part.len);
    try check.expectEqual(@as(?[]const u8, null), try decoder.next(&part));
    var rest: []const u8 = "\ndata: 34\n\n";
    try decoder.admit(rest.len);
    try check.expectEqualStrings("12\n34", (try decoder.next(&rest)).?);
    try check.expectError(error.FrameLimit, decoder.admit(9));
    var long: []const u8 = "data: 1234";
    try check.expectError(error.FrameLimit, decoder.next(&long));
    var limited = events.Decoder.init(allocator, 9, 128);
    defer limited.deinit();
    var joined: []const u8 = "data: 123\ndata: 456\ndata: 789\n\n";
    try limited.admit(joined.len);
    try check.expectError(error.FrameLimit, limited.next(&joined));
}
