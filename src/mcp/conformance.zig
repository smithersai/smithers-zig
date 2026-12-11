const std = @import("std");
const mcp = @import("../mcp.zig");
const json = @import("../rpc/json.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

const initialize =
    \\{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}
;
const initialized =
    \\{"jsonrpc":"2.0","method":"notifications/initialized"}
;
const list =
    \\{"jsonrpc":"2.0","method":"tools/list","id":"list"}
;

const Fixture = struct {
    calls: usize = 0,

    const principal: mcp.Principal = .{ .id = "fixture-operator", .mcp_read = true, .repository = "example/project" };

    fn authorize(_: ?*anyopaque, _: std.Io, actor: mcp.Principal, tool: mcp.Tool, arguments: ?json.Object) mcp.ToolError!bool {
        if (std.mem.eql(u8, tool.name, "hidden_repo")) return false;
        const args = arguments orelse return true;
        const repo = json.field(args, "repository") catch return false;
        return if (actor.repository) |granted| std.mem.eql(u8, repo, granted) else false;
    }

    fn validate(args: json.Object) error{InvalidParams}!void {
        if (args.contains("unknown")) return error.InvalidParams;
        _ = json.field(args, "repository") catch return error.InvalidParams;
    }

    fn validateOutput(value: json.Json) error{InvalidResponse}!void {
        const record = json.object(value) catch return error.InvalidResponse;
        _ = json.field(record, "repository") catch return error.InvalidResponse;
    }

    fn read(context: ?*anyopaque, arena: std.mem.Allocator, _: std.Io, call: mcp.Invocation) mcp.ToolError!json.Json {
        const fixture: *Fixture = @ptrCast(@alignCast(context orelse return error.ToolFailed));
        const repository = call.principal.repository orelse return error.Unauthorized;
        fixture.calls += 1;
        var document: json.Object = .{};
        try document.put(arena, "repository", .{ .string = repository });
        return .{ .object = document };
    }

    fn registration(fixture: *Fixture, name: []const u8, description: []const u8, schema: json.Json) mcp.Tool {
        return .{
            .name = name,
            .description = description,
            .input_schema = schema,
            .output_schema = schema,
            .context = fixture,
            .validate_input = validate,
            .validate_output = validateOutput,
            .read = read,
        };
    }

    fn server(tools: []const mcp.Tool) mcp.Server {
        return .{ .info = .{ .version = "0.1.0" }, .catalog = .{ .tools = tools, .authorizer = .{ .context = null, .allow = authorize } } };
    }
};

fn result(session: *mcp.Session, request: []const u8) !std.json.Parsed(json.Json) {
    const reply = (try session.handle(allocator, io, request)) orelse return error.MissingReply;
    defer allocator.free(reply);
    return json.parse(allocator, reply, .{});
}

fn expectCode(session: *mcp.Session, request: []const u8, expected: mcp.wire.Code) !void {
    const reply = try result(session, request);
    defer reply.deinit();
    const record = try json.object(reply.value);
    const err = try json.object(try json.require(record, "error"));
    try std.testing.expectEqual(@as(i64, @backingInt(expected)), try json.integer(try json.require(err, "code")));
}

fn handshake(session: *mcp.Session) !void {
    const reply = try result(session, initialize);
    defer reply.deinit();
    const wire = try json.object(reply.value);
    const response = try json.object(try json.require(wire, "result"));
    try std.testing.expectEqualStrings("2025-06-18", try json.field(response, "protocolVersion"));
    try std.testing.expectEqualStrings("smthrs", try json.field(try json.object(try json.require(response, "serverInfo")), "name"));
    try std.testing.expect((try session.handle(allocator, io, initialized)) == null);
}

fn toolCall(session: *mcp.Session, request: []const u8) !std.json.Parsed(json.Json) {
    const reply = try result(session, request);
    defer reply.deinit();
    const body = try json.object(reply.value);
    const outcome = try json.object(try json.require(body, "result"));
    const content = try json.require(outcome, "content");
    try std.testing.expect(content == .array and content.array.items.len == 1);
    const text = try json.field(try json.object(content.array.items[0]), "text");
    return json.parse(allocator, text, .{});
}

test "MCP negotiation preserves IDs and requires the initialized notification" {
    const server = Fixture.server(&.{});
    var session = try server.open(Fixture.principal);
    try expectCode(&session, "{", .parse_error);
    try expectCode(&session, "[]", .invalid_request);
    try expectCode(&session, "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}", .invalid_request);
    try expectCode(&session, list, .not_initialized);
    const ping = try result(&session, "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":\"probe\"}");
    defer ping.deinit();
    try std.testing.expectEqualStrings("probe", try json.field(try json.object(ping.value), "id"));
    const pong = try json.object(try json.require(try json.object(ping.value), "result"));
    try std.testing.expectEqual(@as(usize, 0), pong.count());
    const opened = try result(&session, initialize);
    defer opened.deinit();
    try expectCode(&session, list, .not_initialized);
    try expectCode(&session, initialize, .invalid_request);
    try expectCode(&session, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"notifications/initialized\"}", .method_not_found);
    try std.testing.expect((try session.handle(allocator, io, initialized)) == null);
    const listed = try result(&session, list);
    defer listed.deinit();
    try std.testing.expectEqualStrings("list", try json.field(try json.object(listed.value), "id"));
    session.close();
    try std.testing.expectError(error.ConnectionClosed, session.handle(allocator, io, list));
}

test "MCP progressive discovery hides unavailable tools and paginates visible matches" {
    const schemas = try json.parse(allocator, "{\"type\":\"object\"}", .{});
    defer schemas.deinit();
    var fixture: Fixture = .{};
    const tools = [_]mcp.Tool{
        fixture.registration("work_list", "List workspace files", schemas.value),
        fixture.registration("hidden_repo", "Hidden fixture", schemas.value),
        fixture.registration("docs_get", "Read workspace documentation", schemas.value),
    };
    const server = Fixture.server(&tools);
    var session = try server.open(Fixture.principal);
    try handshake(&session);
    const listed = try result(&session, list);
    defer listed.deinit();
    const definitions = try json.require(try json.object(try json.require(try json.object(listed.value), "result")), "tools");
    try std.testing.expectEqual(@as(usize, 3), definitions.array.items.len);
    try std.testing.expectEqualStrings("call_read_tool", try json.field(try json.object(definitions.array.items[2]), "name"));
    const first = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"search_tools","arguments":{"query":"workspace","limit":1}}}
    );
    defer first.deinit();
    const matches = try json.object(first.value);
    try std.testing.expectEqual(@as(u64, 1), try json.natur(matches, "nextOffset"));
    const matches_list = try json.require(matches, "tools");
    try std.testing.expectEqualStrings("docs_get", try json.field(try json.object(matches_list.array.items[0]), "name"));
    const second = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":3,"params":{"name":"search_tools","arguments":{"query":"workspace","limit":1,"offset":1}}}
    );
    defer second.deinit();
    const second_page = try json.object(second.value);
    try std.testing.expect(!second_page.contains("nextOffset"));
    const second_matches = try json.require(second_page, "tools");
    try std.testing.expectEqualStrings("work_list", try json.field(try json.object(second_matches.array.items[0]), "name"));
    const details = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":4,"params":{"name":"get_tool_details","arguments":{"name":"docs_get"}}}
    );
    defer details.deinit();
    try std.testing.expect((try json.object(details.value)).contains("inputSchema"));
    const hidden = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":5,"params":{"name":"get_tool_details","arguments":{"name":"hidden_repo"}}}
    );
    defer hidden.deinit();
    try std.testing.expectEqualStrings("Unknown tool", try json.field(try json.object(hidden.value), "error"));
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
}

test "MCP scope, argument validation, notifications and raw calls fail closed" {
    const schema = try json.parse(allocator, "{\"type\":\"object\"}", .{});
    defer schema.deinit();
    var fixture: Fixture = .{};
    const tools = [_]mcp.Tool{fixture.registration("repo_read", "Read repository", schema.value)};
    const server = Fixture.server(&tools);
    var session = try server.open(Fixture.principal);
    try handshake(&session);
    const malformed = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"call_read_tool","arguments":{"name":"repo_read","arguments":{"repository":"example/project","unknown":0}}}}
    );
    defer malformed.deinit();
    try std.testing.expectEqualStrings("Invalid tool arguments", try json.field(try json.object(malformed.value), "error"));
    const wrong_scope = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":3,"params":{"name":"call_read_tool","arguments":{"name":"repo_read","arguments":{"repository":"example/other"}}}}
    );
    defer wrong_scope.deinit();
    try std.testing.expectEqualStrings("Unknown tool", try json.field(try json.object(wrong_scope.value), "error"));
    try std.testing.expect((try session.handle(allocator, io,
        \\{"jsonrpc":"2.0","method":"tools/call","params":{"name":"call_read_tool","arguments":{"name":"repo_read","arguments":{"repository":"example/project"}}}}
    )) == null);
    const write = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":4,"params":{"name":"call_write_tool","arguments":{"name":"repo_read"}}}
    );
    defer write.deinit();
    try std.testing.expectEqualStrings("Unknown tool", try json.field(try json.object(write.value), "error"));
    const direct = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":5,"params":{"name":"repo_read","arguments":{"repository":"example/project"}}}
    );
    defer direct.deinit();
    try std.testing.expectEqualStrings("Unknown tool", try json.field(try json.object(direct.value), "error"));
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    const right = try result(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":6,"params":{"name":"call_read_tool","arguments":{"name":"repo_read","arguments":{"repository":"example/project"}}}}
    );
    defer right.deinit();
    const response = try json.object(try json.require(try json.object(right.value), "result"));
    try std.testing.expect(!response.contains("isError"));
    const structured = try json.object(try json.require(response, "structuredContent"));
    try std.testing.expectEqualStrings("example/project", try json.field(structured, "repository"));
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
}

test "stdio emits a parse error and continues with fragmented request frames" {
    const server = Fixture.server(&.{});
    var session = try server.open(Fixture.principal);
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var transport = mcp.Stdio.init(&session, allocator, io, &output.writer);
    defer transport.deinit();
    try transport.push("{\n" ++ initialize[0..30]);
    try transport.push(initialize[30..] ++ "\r\n" ++ initialized ++ "\n" ++ list ++ "\n");
    try transport.finish();
    var lines = std.mem.tokenizeScalar(u8, output.written(), '\n');
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}", lines.next().?);
    try std.testing.expect(std.mem.find(u8, lines.next().?, "\"protocolVersion\":\"2025-06-18\"") != null);
    try std.testing.expect(std.mem.find(u8, lines.next().?, "\"tools\":[]") != null);
    try std.testing.expect(lines.next() == null);
}

test "unsupported MCP handshake proposals negotiate the pinned legacy default" {
    const server = Fixture.server(&.{});
    var session = try server.open(Fixture.principal);
    const response = try result(&session,
        \\{"jsonrpc":"2.0","method":"initialize","id":7,"params":{"protocolVersion":"unknown","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}
    );
    defer response.deinit();
    const message = try json.object(try json.require(try json.object(response.value), "result"));
    try std.testing.expectEqualStrings("2025-11-25", try json.field(message, "protocolVersion"));
}

test "a session without MCP read scope cannot list or invoke registered tools" {
    const schema = try json.parse(allocator, "{\"type\":\"object\"}", .{});
    defer schema.deinit();
    var fixture: Fixture = .{};
    const tools = [_]mcp.Tool{fixture.registration("repo_read", "Read repository", schema.value)};
    const server = Fixture.server(&tools);
    var principal = Fixture.principal;
    principal.mcp_read = false;
    var session = try server.open(principal);
    try handshake(&session);
    const listed = try result(&session, list);
    defer listed.deinit();
    const definitions = try json.require(try json.object(try json.require(try json.object(listed.value), "result")), "tools");
    try std.testing.expectEqual(@as(usize, 0), definitions.array.items.len);
    const refused = try toolCall(&session,
        \\{"jsonrpc":"2.0","method":"tools/call","id":5,"params":{"name":"call_read_tool","arguments":{"name":"repo_read","arguments":{"repository":"example/project"}}}}
    );
    defer refused.deinit();
    try std.testing.expectEqualStrings("Unknown tool", try json.field(try json.object(refused.value), "error"));
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
}

test "stdio closes a session when one request exceeds the framing limit" {
    var server = Fixture.server(&.{});
    server.limits.max_frame = 4;
    var session = try server.open(Fixture.principal);
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var transport = mcp.Stdio.init(&session, allocator, io, &output.writer);
    defer transport.deinit();
    try transport.push("123");
    try std.testing.expectError(error.McpInputTooLarge, transport.push("45\n"));
    try std.testing.expectError(error.ConnectionClosed, transport.push("{}\n"));
    try std.testing.expectEqual(@as(usize, 0), output.written().len);
}
