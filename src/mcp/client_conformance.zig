const std = @import("std");
const json = @import("../rpc/json.zig");
const client = @import("client.zig");
const rpc = @import("client_rpc.zig");
const unicode = @import("client_unicode.zig");
const native_server = @import("server.zig");
const native_catalog = @import("catalog.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const options: client.Options = .{ .server = "fixture" };
const empty: client.Json = .{ .object = .{} };

const initialized =
    \\{"jsonrpc":"2.0","id":"1","result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"upstream"}}}
;
const first_page =
    \\{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"get_notes","description":"Read \u202erepository\u200d notes\n\t","inputSchema":{"type":"object"},"outputSchema":{"type":"object","required":["kind","items"],"properties":{"kind":{"enum":[{"b":true,"a":1}]},"items":{"type":"array","items":{"type":["null","integer"]}}}}}],"nextCursor":"page-next"}}
;
const last_page =
    \\{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"météo 世","inputSchema":{"type":"object"}}]}}
;

const Step = struct {
    method: []const u8,
    reply: []const u8 = "",
    error_reply: ?client.McpError = null,
    cursor: ?[]const u8 = null,
};

const Fixture = struct {
    steps: []const Step,
    calls: usize = 0,
    notifications: usize = 0,
    closes: usize = 0,

    fn transport(fixture: *Fixture) client.Transport {
        return .{ .context = fixture, .exchange = exchange, .notify = notify, .close = close };
    }

    fn exchange(context: *anyopaque, memory: std.mem.Allocator, _: std.Io, request: client.Request) client.McpError![]u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (fixture.closes != 0 or fixture.calls == fixture.steps.len) return error.ProtocolError;
        const entry = fixture.steps[fixture.calls];
        fixture.calls += 1;
        const doc = json.parse(memory, request.bytes, .{}) catch return error.ProtocolError;
        defer doc.deinit();
        const frame = json.object(doc.value) catch return error.ProtocolError;
        const method = json.field(frame, "method") catch return error.ProtocolError;
        if (!std.mem.eql(u8, entry.method, method)) return error.ProtocolError;
        if ((json.natur(frame, "id") catch return error.ProtocolError) != request.id or request.id != fixture.calls) return error.ProtocolError;
        const parameters = json.object(frame.get("params") orelse return error.ProtocolError) catch return error.ProtocolError;
        if (entry.cursor) |expected| {
            const cursor = json.field(parameters, "cursor") catch return error.ProtocolError;
            if (!std.mem.eql(u8, expected, cursor)) return error.ProtocolError;
        }
        if (std.mem.eql(u8, method, "initialize")) {
            const offered = json.field(parameters, "protocolVersion") catch return error.ProtocolError;
            _ = json.object(parameters.get("capabilities") orelse return error.ProtocolError) catch return error.ProtocolError;
            if (!std.mem.eql(u8, offered, "2025-06-18") or request.timeout_ms != 10_000) return error.ProtocolError;
        } else if (fixture.notifications != 1) return error.ProtocolError;
        if (std.mem.eql(u8, method, "tools/call") and request.timeout_ms != 120_000) return error.ProtocolError;
        if (entry.error_reply) |failure| return failure;
        return memory.dupe(u8, entry.reply);
    }

    fn notify(context: *anyopaque, _: std.Io, bytes: []const u8, timeout_ms: u64) client.McpError!void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (fixture.calls != 1 or fixture.notifications != 0 or timeout_ms != 10_000) return error.ProtocolError;
        if (!std.mem.eql(u8, bytes, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")) return error.ProtocolError;
        fixture.notifications += 1;
    }

    fn close(context: *anyopaque, _: std.Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        fixture.closes += 1;
    }
};

test "outbound MCP negotiates, snapshots a paginated catalog and validates tool responses" {
    var fixture: Fixture = .{ .steps = &.{
        .{ .method = "initialize", .reply = initialized },
        .{ .method = "tools/list", .reply = first_page },
        .{ .method = "tools/list", .reply = last_page, .cursor = "page-next" },
        .{ .method = "tools/call", .reply =
        \\[{"jsonrpc":"2.0","method":"notifications/tools/list_changed"},{"jsonrpc":"2.0","id":4,"result":{"structuredContent":{"kind":{"a":1,"b":true},"items":[2,null,3]}}}]
        },
        .{ .method = "tools/call", .reply =
        \\{"jsonrpc":"2.0","id":5,"result":{"structuredContent":{"kind":{"b":true,"a":1},"items":[1.5]}}}
        },
        .{ .method = "tools/call", .reply =
        \\{"jsonrpc":"2.0","id":6,"result":{"isError":true,"content":[{"type":"text","text":"refused"}]}}
        },
        .{ .method = "tools/call", .reply =
        \\{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Requested TOOL not found"}}
        },
        .{ .method = "tools/call", .reply =
        \\{"jsonrpc":"2.0","id":8,"result":{"content":[{"type":"text","text":"ok"}]}}
        },
    } };
    var opened = try client.McpClient.connect(allocator, io, options, fixture.transport());
    defer opened.deinit();
    try std.testing.expectEqualStrings("2025-03-26", opened.protocol);
    try std.testing.expectEqual(@as(usize, 2), opened.tools.len);
    try std.testing.expectEqualStrings("Read repository notes\n\t", opened.tools[0].description.?);
    try std.testing.expectEqualStrings("météo 世", opened.tools[1].name);
    try std.testing.expectError(error.ToolNotFound, opened.callTool(allocator, "missing", empty));
    try std.testing.expectError(error.ProtocolError, opened.callTool(allocator, "get_notes", .null));
    try std.testing.expectEqual(@as(usize, 3), fixture.calls);
    var valid = try opened.callTool(allocator, "get_notes", empty);
    defer valid.deinit();
    try std.testing.expect(!valid.is_error and valid.content.len == 0);
    try std.testing.expectEqual(@as(usize, 3), valid.structured_content.?.get("items").?.array.items.len);
    try std.testing.expectError(error.InvalidResponse, opened.callTool(allocator, "get_notes", empty));
    var refusal = try opened.callTool(allocator, "get_notes", empty);
    defer refusal.deinit();
    try std.testing.expect(refusal.is_error);
    try std.testing.expectEqualStrings("refused", try json.field(refusal.content[0], "text"));
    try std.testing.expectError(error.ToolNotFound, opened.callTool(allocator, "get_notes", empty));
    var fetched = try opened.callTool(allocator, "météo 世", empty);
    defer fetched.deinit();
    try std.testing.expectEqualStrings("ok", try json.field(fetched.content[0], "text"));
    opened.close();
    opened.close();
    try std.testing.expectEqual(@as(usize, 1), fixture.closes);
}

test "outbound MCP closes failed handshake and repeated cursors exactly once" {
    var no_tools: Fixture = .{ .steps = &.{.{ .method = "initialize", .reply =
        \\{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}
    }} };
    try std.testing.expectError(error.ProtocolError, client.McpClient.connect(allocator, io, options, no_tools.transport()));
    try std.testing.expectEqual(@as(usize, 0), no_tools.notifications);
    try std.testing.expectEqual(@as(usize, 1), no_tools.closes);
    var repeats: Fixture = .{ .steps = &.{
        .{ .method = "initialize", .reply = initialized },
        .{ .method = "tools/list", .reply = first_page },
        .{ .method = "tools/list", .cursor = "page-next", .reply =
        \\{"jsonrpc":"2.0","id":3,"result":{"tools":[],"nextCursor":"page-next"}}
        },
    } };
    try std.testing.expectError(error.InvalidResponse, client.McpClient.connect(allocator, io, options, repeats.transport()));
    try std.testing.expectEqual(@as(usize, 1), repeats.closes);
}

test "outbound MCP admits frame-bounded output documents separately from the input document budget" {
    var page: std.Io.Writer.Allocating = .init(allocator);
    defer page.deinit();
    try page.writer.writeAll(
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"documents\",\"inputSchema\":{\"type\":\"object\"},\"outputSchema\":{\"type\":\"object\",\"examples\":[",
    );
    // JSON.stringify expands each number spelling to 0.000001. An artificial
    // compact output byte limit could exceed the original whole frame length.
    for (0..128) |index| {
        if (index != 0) try page.writer.writeByte(',');
        try page.writer.writeAll("1e-6");
    }
    try page.writer.writeAll("]}}]}}");
    const input_bytes = "{\"type\":\"object\"}".len;
    var limits: client.Options = .{
        .server = "fixture",
        .max_frame_bytes = page.written().len,
        .max_tool_document_bytes = input_bytes,
        .max_catalog_document_bytes = input_bytes,
    };
    const steps: []const Step = &.{
        .{ .method = "initialize", .reply = initialized },
        .{ .method = "tools/list", .reply = page.written() },
        .{ .method = "tools/call", .reply = "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"structuredContent\":{}}}" },
    };
    var fixture: Fixture = .{ .steps = steps };
    var opened = try client.McpClient.connect(allocator, io, limits, fixture.transport());
    defer opened.deinit();
    const examples = opened.tools[0].output_schema.?.get("examples").?.array.items;
    try std.testing.expectEqual(@as(usize, 128), examples.len);
    try std.testing.expectEqual(@as(f64, 0.000001), examples[127].float);
    var result = try opened.callTool(allocator, "documents", empty);
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 0), result.structured_content.?.count());

    limits.max_catalog_document_bytes = input_bytes - 1;
    var refused: Fixture = .{ .steps = steps };
    try std.testing.expectError(error.InvalidResponse, client.McpClient.connect(allocator, io, limits, refused.transport()));
    try std.testing.expectEqual(@as(usize, 1), refused.closes);
}

test "outbound MCP retains terminal failure across later calls while a timeout can recover" {
    var fixture: Fixture = .{ .steps = &.{
        .{ .method = "initialize", .reply = initialized },
        .{ .method = "tools/list", .reply = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"read\",\"inputSchema\":{\"type\":\"object\"}}]}}" },
        .{ .method = "tools/call", .error_reply = error.Timeout },
        .{ .method = "tools/call", .reply = "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"content\":[]}}" },
        .{ .method = "tools/call", .reply = "{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"content\":[]}}" },
    } };
    var opened = try client.McpClient.connect(allocator, io, options, fixture.transport());
    defer opened.deinit();
    try std.testing.expectError(error.Timeout, opened.callTool(allocator, "read", empty));
    var valid = try opened.callTool(allocator, "read", empty);
    defer valid.deinit();
    try std.testing.expectError(error.ProtocolError, opened.callTool(allocator, "read", empty));
    try std.testing.expectError(error.ProtocolError, opened.callTool(allocator, "anything", empty));
    try std.testing.expectEqual(@as(usize, 1), fixture.closes);
    try std.testing.expectEqual(@as(usize, 5), fixture.calls);
}

test "MCP client text accepts visible NFC and refuses structurally misleading names" {
    for ([_][]const u8{ "visible name", "météo 世", "한", "q\u{323}\u{307}" }) |good| {
        try std.testing.expect(unicode.validName(good, 128));
    }
    for ([_][]const u8{
        "",         ".",        "..",              "escape/path",              " a",        "a ",        "a  b",      "a\u{a0}b", "a\u{feff}b", "a\u{200d}b",
        "\u{301}a", "e\u{301}", "q\u{307}\u{323}", "\u{1112}\u{1161}\u{11ab}", "a\u{2800}", "a\u{e000}", "a\u{0378}",
    }) |bad| try std.testing.expect(!unicode.validName(bad, 128));
}

test "MCP reply IDs accept canonical string numerals and reject empty or duplicate correlation" {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const arena = memory.allocator();
    const valid = try rpc.frame(arena, "{\"jsonrpc\":\"2.0\",\"id\":\"2\",\"result\":null}", 1000, 2, "tools/call");
    try std.testing.expect(valid == .null);
    for ([_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"id\":\"02\",\"result\":null}",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":null,\"error\":{}}",
        "[{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":null},{\"jsonrpc\":\"2.0\",\"id\":\"2\",\"result\":{}}]",
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":null}",
    }) |bad| try std.testing.expectError(error.ProtocolError, rpc.frame(arena, bad, 1000, 2, "tools/call"));
}

test "outbound MCP interoperates with native progressive read-only server" {
    const Loop = struct {
        session: native_server.Session,
        allocator: std.mem.Allocator,

        fn authorize(_: ?*anyopaque, _: std.Io, principal: native_catalog.Principal, _: native_catalog.Tool, _: ?json.Object) native_catalog.ToolError!bool {
            return principal.mcp_read;
        }

        fn validate(args: json.Object) error{InvalidParams}!void {
            if (args.count() != 0) return error.InvalidParams;
        }

        fn read(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: native_catalog.Invocation) native_catalog.ToolError!json.Json {
            return .{ .string = "fixture page" };
        }

        fn exchange(context: *anyopaque, scratch: std.mem.Allocator, input_io: std.Io, request: client.Request) client.McpError![]u8 {
            const loop: *@This() = @ptrCast(@alignCast(context));
            return (loop.session.handle(scratch, input_io, request.bytes) catch return error.ProtocolError) orelse error.ProtocolError;
        }

        fn notify(context: *anyopaque, input_io: std.Io, frame: []const u8, _: u64) client.McpError!void {
            const loop: *@This() = @ptrCast(@alignCast(context));
            const reply = loop.session.handle(loop.allocator, input_io, frame) catch return error.ProtocolError;
            if (reply) |unexpected| {
                loop.allocator.free(unexpected);
                return error.ProtocolError;
            }
        }

        fn close(context: *anyopaque, _: std.Io) void {
            const loop: *@This() = @ptrCast(@alignCast(context));
            loop.session.close();
        }
    };

    const schema = try json.parse(allocator, "{\"type\":\"object\"}", .{});
    defer schema.deinit();
    const tools = [_]native_catalog.Tool{.{
        .name = "docs_get",
        .description = "Read one document",
        .input_schema = schema.value,
        .context = null,
        .validate_input = Loop.validate,
        .read = Loop.read,
    }};
    const server: native_server.Server = .{
        .info = .{ .version = "fixture" },
        .catalog = .{ .tools = &tools, .authorizer = .{ .context = null, .allow = Loop.authorize } },
    };
    var loop: Loop = .{ .session = try server.open(.{ .id = "fixture", .mcp_read = true, .repository = "example/docs" }), .allocator = allocator };
    var opened = try client.McpClient.connect(allocator, io, options, .{ .context = &loop, .exchange = Loop.exchange, .notify = Loop.notify, .close = Loop.close });
    defer opened.deinit();
    try std.testing.expectEqualStrings("2025-06-18", opened.protocol);
    try std.testing.expectEqual(@as(usize, 3), opened.tools.len);
    const call = try json.parse(allocator, "{\"name\":\"docs_get\",\"arguments\":{}}", .{});
    defer call.deinit();
    var reply = try opened.callTool(allocator, "call_read_tool", call.value);
    defer reply.deinit();
    try std.testing.expect(!reply.is_error);
    try std.testing.expectEqualStrings("\"fixture page\"", try json.field(reply.content[0], "text"));
}

test "outbound MCP limits catalog bytes and stops paging before another request" {
    var pages: Fixture = .{ .steps = &.{
        .{ .method = "initialize", .reply = initialized },
        .{ .method = "tools/list", .reply = first_page },
    } };
    var constrained = options;
    constrained.max_catalog_pages = 1;
    try std.testing.expectError(error.InvalidResponse, client.McpClient.connect(allocator, io, constrained, pages.transport()));
    try std.testing.expectEqual(@as(usize, 2), pages.calls);
    try std.testing.expectEqual(@as(usize, 1), pages.closes);

    var bytes: Fixture = .{ .steps = &.{
        .{ .method = "initialize", .reply = initialized },
        .{ .method = "tools/list", .reply = first_page },
    } };
    constrained = options;
    constrained.max_tool_document_bytes = 16;
    try std.testing.expectError(error.InvalidResponse, client.McpClient.connect(allocator, io, constrained, bytes.transport()));
    try std.testing.expectEqual(@as(usize, 2), bytes.calls);
    try std.testing.expectEqual(@as(usize, 1), bytes.closes);
}
