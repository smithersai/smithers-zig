const std = @import("std");
const client = @import("client.zig");
const capability = @import("../capability.zig");
const flows = @import("flows.zig");
const catalog = @import("../codemode/catalog.zig");
const scope = @import("../scope.zig");
const canonical = @import("../canonical.zig");
const chain = @import("../codemode/chain.zig");
const runner = @import("../codemode/runner.zig");
const storage = @import("../engine_store.zig");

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

test "MCP projected identities reproduce pinned Smithers digests when selected by the host" {
    var fixture: Fixture = .{};
    const lease = try Fixture.acquire(&fixture, allocator, io);
    defer Fixture.release(&fixture, io);
    // Receipts from pinned McpFlows, FlowBinding, Descriptor, and Digest with
    // Effect 4.1.1. The second tool's description contains a format control.
    const expected = [_]struct {
        prefix: ?[]const u8,
        bodies: [2][]const u8,
        entries: [2][]const u8,
    }{
        .{
            .prefix = null,
            .bodies = .{
                "07c8380aad6b0f4321aa90c8920b3b409fcf836d683edf2e3d091bdb3bc24d10",
                "68674595bb63a8c2b93b65e03908acfaf81ea852e462d9782e6d6a448b593c3d",
            },
            .entries = .{
                "f82f20655a02c93692f7aca1db1d6f0be1f5db35e2045427be7023e16714d850",
                "d39e2e40445798a8134b92a206fe2557c2e8627adbe7b7808ed547eea10e649a",
            },
        },
        .{
            .prefix = "remote/fixture",
            .bodies = .{
                "584d42dc2e4aed163eeb3f7ac060f01085f17e26e01a53656e46ad43098e2fb5",
                "76c829b8e20941c93513247ac8af84e086e8770e262c3e4f8c39e80f88a45182",
            },
            .entries = .{
                "1beecbf4467624c84dc96fe83eaa06aabecb819b61e40e73ba451ad73f64e51c",
                "16c008d2096e45214b2be16e4cb8345e7d4f72d8527ada241dbeb784cb552a9e",
            },
        },
    };
    for (expected) |receipt| {
        var projected = try flows.Source.project(allocator, io, .standard, lease.client, .{
            .prefix = receipt.prefix,
            .body_identity = .smithers_declaration,
        });
        defer projected.deinit();
        try std.testing.expectEqual(receipt.bodies.len, projected.descriptors.len);
        for (projected.descriptors, receipt.bodies, receipt.entries) |item, body, entry| {
            try std.testing.expectEqualStrings(body, &item.content_digest.?);
            try std.testing.expectEqualStrings(entry, projected.tools.lookup(item.name).?.digest.?);
        }
    }

    const native_identity = "1e40a0835f7e9f16023c991bd7bd629112ac19c2b58572a4f5b8f2731a135b5c";
    var native = try flows.Source.project(allocator, io, .standard, lease.client, .{ .include = &.{"second"} });
    defer native.deinit();
    try std.testing.expectEqualStrings(native_identity, &native.descriptors[0].content_digest.?);
    try std.testing.expectEqualStrings("def44c52891c82c0afb50f980fe14b169b96b9c89e274e21730b79ae05d8f3a7", native.tools.entries[0].digest.?);
    var versioned = try flows.Source.project(allocator, io, .standard, lease.client, .{
        .include = &.{"second"},
        .body_identity = .smithers_declaration,
        .body_digest = native_identity.*,
    });
    defer versioned.deinit();
    try std.testing.expectEqualStrings(native.tools.entries[0].digest.?, versioned.tools.entries[0].digest.?);
}

test "MCP identity selection preserves exact journal replay and refuses a changed declaration" {
    const Replay = struct {
        approvals: usize = 0,

        fn authorize(context: ?*anyopaque, _: std.Io, request: chain.Authorization) chain.AuthorizeError!void {
            const replay: *@This() = @ptrCast(@alignCast(context.?));
            replay.approvals += 1;
            if (request.capabilities.len != flows.capabilities.len) return error.Denied;
            for (request.capabilities, flows.capabilities) |actual, declared|
                if (!std.mem.eql(u8, actual, declared)) return error.Denied;
        }

        fn interpret(_: *const anyopaque, memory: std.mem.Allocator, run_io: std.Io, _: runner.Script, handler: runner.Handler) runner.ScriptFailure!runner.OwnedOutcome {
            var input: std.Io.Reader = .fixed(
                \\{"call":{"name":"mcp/fixture/second","payload":null}}
                \\{"outcome":{"_tag":"Done","value":null}}
                \\
            );
            var output: [1024]u8 = undefined;
            var writer: std.Io.Writer = .fixed(&output);
            return runner.exchange(memory, run_io, .standard, &input, &writer, handler, 1);
        }
    };
    var fixture: Fixture = .{};
    const lease = try Fixture.acquire(&fixture, allocator, io);
    defer Fixture.release(&fixture, io);
    var native = try flows.Source.project(allocator, io, .standard, lease.client, .{});
    defer native.deinit();
    var selected = try flows.Source.project(allocator, io, .standard, lease.client, .{ .body_identity = .smithers_declaration });
    defer selected.deinit();
    var directory = std.testing.tmpDir(.{});
    defer directory.cleanup();
    const store: storage.FileStore = .{ .directory = directory.dir, .digest = .standard };
    var replay: Replay = .{};
    var service: chain.Chain = .{
        .interpreter = .{ .context = &replay, .run_fn = Replay.interpret },
        .store = store.service(),
        .catalog = &native.tools,
        .authorize = .{ .context = &replay, .check = Replay.authorize },
        .digest = .standard,
    };
    const script = try runner.Script.make(.standard, "fixture");
    for (0..2) |_| {
        var result = try service.runLink(allocator, io, "fixture-chain", 0, script);
        defer result.deinit();
        try std.testing.expect(result.value.done == .null);
    }
    service.catalog = &selected.tools;
    try std.testing.expectError(error.ReplayDivergence, service.runLink(allocator, io, "fixture-chain", 0, script));
    try std.testing.expectEqual(@as(usize, 1), fixture.tools_called);
    try std.testing.expectEqual(@as(usize, 1), replay.approvals);
}
