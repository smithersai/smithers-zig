const std = @import("std");
const client = @import("client.zig");
const capability = @import("../capability.zig");
const flows = @import("flows.zig");
const catalog = @import("../codemode/catalog.zig");
const scope = @import("../scope.zig");
const canonical = @import("../canonical.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const tools =
    \\{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"first","inputSchema":{"type":"object"}},{"name":"second","description":"remote \u202etext","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}}
;
const slot: catalog.CallSlot = .{ .chain = "fixture", .key = .{ .link = 0, .scriptDigest = "a", .ordinal = 0, .entryDigest = "b" } };
const Fixture = struct {
    connected: ?client.McpClient = null,
    opens: usize = 0,
    closes: usize = 0,
    tools_called: usize = 0,
    empty_arguments: bool = false,
    nullable_argument: bool = false,

    fn acquire(context: ?*anyopaque, mem: std.mem.Allocator, run_io: std.Io) client.McpError!flows.Lease {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (fixture.connected != null) return error.ProtocolError;
        fixture.opens += 1;
        fixture.connected = try client.McpClient.connect(mem, run_io, .{ .server = "fixture" }, .{
            .context = fixture,
            .exchange = exchange,
            .notify = notify,
            .close = close,
        });
        return .{ .client = &fixture.connected.?, .context = fixture, .release = release };
    }

    fn release(context: ?*anyopaque, _: std.Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        if (fixture.connected) |*remote| remote.deinit();
        fixture.connected = null;
    }

    fn exchange(context: *anyopaque, mem: std.mem.Allocator, _: std.Io, request: client.Request) client.McpError![]u8 {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        if (std.mem.eql(u8, request.method, "initialize")) return mem.dupe(u8, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"fixture\"}}}");
        if (std.mem.eql(u8, request.method, "tools/list")) return mem.dupe(u8, tools);
        if (!std.mem.eql(u8, request.method, "tools/call") or std.mem.indexOf(u8, request.bytes, "\"name\":\"second\"") == null)
            return error.ProtocolError;
        fixture.tools_called += 1;
        switch (request.id) {
            3 => {
                fixture.empty_arguments = std.mem.indexOf(u8, request.bytes, "\"arguments\":{}") != null;
                return mem.dupe(u8, "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],\"structuredContent\":{\"a\":1}}}");
            },
            4 => {
                fixture.nullable_argument = std.mem.indexOf(u8, request.bytes, "\"arguments\":{\"q\":null}") != null;
                return mem.dupe(u8, "{\"jsonrpc\":\"2.0\",\"id\":4,\"error\":{\"code\":-32000,\"message\":\"untrusted diagnostic\"}}");
            },
            5 => return mem.dupe(u8, "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"content\":[]}}"),
            else => return error.ProtocolError,
        }
    }

    fn notify(_: *anyopaque, _: std.Io, _: []const u8, _: u64) client.McpError!void {}

    fn close(context: *anyopaque, _: std.Io) void {
        const fixture: *Fixture = @ptrCast(@alignCast(context));
        fixture.closes += 1;
    }
};

test "MCP flow projection keeps remote input documents, filtered catalog order and authority declarations" {
    var fixture: Fixture = .{};
    const lease = try Fixture.acquire(&fixture, allocator, io);
    defer Fixture.release(&fixture, io);
    var source = try flows.Source.project(allocator, io, .standard, lease.client, .{
        .include = &.{ "second", "first" },
        .exclude = &.{"first"},
        .prefix = "remote/fixture",
    });
    defer source.deinit();
    try std.testing.expectEqualStrings("remote/fixture", source.name);
    try std.testing.expectEqual(@as(usize, 1), source.descriptors.len);
    const entry = source.tools.lookup("remote/fixture/second").?;
    try std.testing.expectEqualStrings("MCP tool \"second\" on server \"fixture\". Server-supplied description: remote text", entry.description);
    try std.testing.expectEqualStrings("{\"properties\":{\"q\":{\"type\":\"string\"}},\"type\":\"object\"}", entry.input_schema_json.?);
    const doc = source.descriptors[0].value.object.get("input").?.object.get("document").?;
    try std.testing.expectEqualStrings("string", doc.object.get("properties").?.object.get("q").?.object.get("type").?.string);
    try std.testing.expectEqualStrings("irreversible", source.descriptors[0].value.object.get("effects").?.object.get("tier").?.string);
    try std.testing.expectEqual(@typeInfo(capability.Action).@"enum".field_names.len, entry.capabilities.?.len);
    for (entry.capabilities.?) |claim| {
        _ = try capability.parse(claim);
        try std.testing.expect(std.mem.endsWith(u8, claim, ":**"));
    }
    var invocation = std.heap.ArenaAllocator.init(allocator);
    defer invocation.deinit();
    const arena = invocation.allocator();
    // Generated by the pinned Smithers schemaIdentity over Effect 4.1.1.
    const expected = try std.json.parseFromSliceLeaky(client.Json, arena,
        \\{"dialect":"draft-2020-12","schema":{"type":"object","properties":{"content":{"type":"array","items":{"type":"object"}},"isError":{"type":"boolean"},"structuredContent":{"anyOf":[{"type":"object"},{"type":"null"}]}},"required":["content","isError"],"additionalProperties":false},"definitions":{}}
    , .{});
    const output = source.descriptors[0].value.object.get("output").?.object.get("document").?;
    try std.testing.expectEqualStrings(try canonical.serialize(arena, expected), try canonical.serialize(arena, output));
    const value = (try entry.invoke(entry.context, arena, io, .null, slot)).value.object;
    try std.testing.expect(!value.get("isError").?.bool);
    try std.testing.expectEqual(@as(i64, 1), value.get("structuredContent").?.object.get("a").?.integer);
    try std.testing.expect(fixture.empty_arguments);
    const args = try std.json.parseFromSliceLeaky(client.Json, arena, "{\"q\":null}", .{});
    const refused = (try entry.invoke(entry.context, arena, io, args, slot)).failure;
    try std.testing.expectEqualStrings("The MCP server reported a tool failure", refused.message);
    try std.testing.expect(fixture.nullable_argument);
    const absent = (try entry.invoke(entry.context, arena, io, .{ .object = .empty }, slot)).value;
    try std.testing.expectEqualStrings("{\"content\":[],\"isError\":false}", try canonical.serialize(arena, absent));
    const array: client.Json = .{ .array = std.json.Array.init(arena) };
    try std.testing.expectEqualStrings("MCP tool arguments must be an object", (try entry.invoke(entry.context, arena, io, array, slot)).failure.message);
    try std.testing.expectEqual(@as(usize, 3), fixture.tools_called);
}

test "MCP checked flow binding closes a rejected catalog and closes successful ownership with its scope" {
    var fixture: Fixture = .{};
    const opener: flows.Open = .{ .context = &fixture, .acquire = Fixture.acquire };
    try std.testing.expectError(error.ProtocolError, flows.Source.connect(allocator, io, .standard, opener, .{ .prefix = "" }));
    try std.testing.expectEqual(@as(usize, 0), fixture.opens);
    try std.testing.expectError(error.ToolNotFound, flows.Source.connect(allocator, io, .standard, opener, .{ .exclude = &.{"absent"} }));
    try std.testing.expectEqual(@as(usize, 1), fixture.closes);
    try std.testing.expectEqual(true, fixture.connected == null);

    var source = try flows.Source.connect(allocator, io, .standard, opener, .{});
    defer source.deinit();
    var owner = scope.Scope.init(allocator, io, .sequential);
    try source.bindScope(&owner);
    try std.testing.expectEqualStrings("mcp/fixture/first", source.descriptors[0].name);
    try std.testing.expectEqualStrings("mcp/fixture/second", source.descriptors[1].name);
    var report = owner.close(.success);
    defer report.deinit();
    try std.testing.expectEqual(@as(usize, 2), fixture.closes);
    const entry = source.tools.lookup("mcp/fixture/second").?;
    try std.testing.expectEqualStrings("The MCP client scope is closed", (try entry.invoke(entry.context, allocator, io, .{ .object = .empty }, slot)).failure.message);
    try std.testing.expectEqual(@as(usize, 0), fixture.tools_called);
}
