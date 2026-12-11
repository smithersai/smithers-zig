//! Stateful MCP handshake and progressive read-only discovery.
const std = @import("std");
const json = @import("../rpc/json.zig");
const bounded_json = @import("../bounded_json.zig");
const wire = @import("wire.zig");
const catalog = @import("catalog.zig");

const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const McpError = catalog.ToolError || error{ ConnectionClosed, Timeout, ProtocolError, InvalidTool, DuplicateTool };
pub const Protocol = enum {
    @"2025-11-25",
    @"2025-06-18",
    @"2025-03-26",
    @"2024-11-05",
    @"2024-10-07",
};

pub const Info = struct {
    name: []const u8 = "smthrs",
    version: []const u8,
    title: ?[]const u8 = null,
};

pub const Server = struct {
    info: Info,
    catalog: catalog.Catalog,
    instructions: ?[]const u8 = null,
    limits: json.Limits = wire.default_limits,

    pub fn open(server: *const Server, principal: catalog.Principal) McpError!Session {
        if (principal.id.len == 0 or !std.unicode.utf8ValidateSlice(principal.id)) return error.Unauthorized;
        if (principal.repository) |repo| if (repo.len == 0 or !std.unicode.utf8ValidateSlice(repo)) return error.Unauthorized;
        if (server.info.name.len == 0 or server.info.version.len == 0 or server.limits.max_frame == 0) return error.ProtocolError;
        try server.catalog.validate();
        return .{ .server = server, .principal = principal };
    }
};

pub const Session = struct {
    server: *const Server,
    principal: catalog.Principal,
    phase: enum { awaiting_initialize, awaiting_confirmation, ready, closed } = .awaiting_initialize,
    protocol: ?Protocol = null,

    pub fn close(session: *Session) void {
        session.phase = .closed;
    }

    /// Handles one complete UTF-8 JSON message. The caller owns the reply, when present.
    /// The transport serializes state transitions and supplies authenticated principals.
    pub fn handle(session: *Session, allocator: Allocator, io: std.Io, bytes: []const u8) McpError!?[]u8 {
        if (session.phase == .closed) return error.ConnectionClosed;
        const doc = json.parse(allocator, bytes, session.server.limits) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidJson => return try wire.failure(allocator, null, .parse_error),
            else => return try wire.failure(allocator, null, .invalid_request),
        };
        defer doc.deinit();
        const request = wire.Request.decode(doc.value) catch return try wire.failure(allocator, null, .invalid_request);
        const args = request.arguments() catch {
            const id = request.id orelse return null;
            return try wire.failure(allocator, id, .invalid_params);
        };
        const id = request.id orelse {
            if (eql(u8, request.method, "notifications/initialized") and session.phase == .awaiting_confirmation) {
                session.phase = .ready;
            }
            return null;
        };

        if (eql(u8, request.method, "ping")) return try wire.result(allocator, id, wire.Json{ .object = .{} });
        if (eql(u8, request.method, "initialize")) return try session.initialize(allocator, id, args);
        const listing = eql(u8, request.method, "tools/list");
        if (!listing and !eql(u8, request.method, "tools/call")) return try wire.failure(allocator, id, .method_not_found);
        if (session.phase != .ready) return try wire.failure(allocator, id, .not_initialized);
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const response = if (listing)
            try session.list(allocator, arena, id, args)
        else
            try session.call(allocator, arena, io, id, args);
        if (response.len <= session.server.limits.max_frame) return response;
        allocator.free(response);
        return try wire.failure(allocator, id, .internal_error);
    }

    fn initialize(session: *Session, allocator: Allocator, id: wire.Id, args: wire.Object) McpError![]u8 {
        if (session.phase != .awaiting_initialize) return wire.failure(allocator, id, .invalid_request);
        const requested = requestedProtocol(args) catch return wire.failure(allocator, id, .invalid_params);
        const capabilities: struct { tools: ?struct { listChanged: bool } = null } = .{
            .tools = if (session.principal.mcp_read and session.server.catalog.tools.len != 0) .{ .listChanged = false } else null,
        };
        const result = try wire.result(allocator, id, .{
            .protocolVersion = @tagName(requested),
            .capabilities = capabilities,
            .serverInfo = session.server.info,
            .instructions = session.server.instructions,
        });
        if (result.len > session.server.limits.max_frame) {
            allocator.free(result);
            return wire.failure(allocator, id, .internal_error);
        }
        session.protocol = requested;
        session.phase = .awaiting_confirmation;
        return result;
    }

    fn list(session: *const Session, allocator: Allocator, arena: Allocator, id: wire.Id, args: wire.Object) McpError![]u8 {
        if (args.contains("cursor")) return wire.failure(allocator, id, .invalid_params);
        if (!session.principal.mcp_read or session.server.catalog.tools.len == 0) return wire.result(allocator, id, .{ .tools = [0]ToolSpec{} });
        var specs: [3]ToolSpec = undefined;
        for (discovery, &specs) |item, *spec| {
            const schema = std.json.parseFromSliceLeaky(wire.Json, arena, item.schema, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ProtocolError,
            };
            spec.* = .{ .name = item.name, .description = item.description, .inputSchema = schema, .annotations = item.annotations };
        }
        return wire.result(allocator, id, .{ .tools = &specs });
    }

    fn call(session: *const Session, allocator: Allocator, arena: Allocator, io: std.Io, id: wire.Id, input: wire.Object) McpError![]u8 {
        const name = json.field(input, "name") catch return wire.failure(allocator, id, .invalid_params);
        if (name.len == 0) return wire.failure(allocator, id, .invalid_params);
        const args = objectArguments(input) catch return wire.failure(allocator, id, .invalid_params);
        if (!session.principal.mcp_read or session.server.catalog.tools.len == 0) return toolFailure(allocator, arena, id, "Unknown tool");
        if (eql(u8, name, discovery[0].name)) return session.search(allocator, arena, io, id, args);
        if (eql(u8, name, discovery[1].name)) return session.detail(allocator, arena, io, id, args);
        if (eql(u8, name, discovery[2].name)) return session.invoke(allocator, arena, io, id, args);
        return toolFailure(allocator, arena, id, "Unknown tool");
    }

    fn search(session: *const Session, allocator: Allocator, arena: Allocator, io: std.Io, id: wire.Id, args: wire.Object) McpError![]u8 {
        const input = SearchInput.decode(args) catch return wire.failure(allocator, id, .invalid_params);
        const ranked = try catalog.rank(arena, session.server.catalog.tools, input.query);
        const page = try arena.alloc(catalog.Summary, input.limit);
        var matched: usize = 0;
        var count: usize = 0;
        var next: ?usize = null;
        for (ranked) |item| {
            const visible = session.server.catalog.visible(io, session.principal, item.tool) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => return err,
                else => return toolFailure(allocator, arena, id, "Tool catalog unavailable"),
            };
            if (!visible) continue;
            if (matched >= input.offset) {
                if (count == page.len) {
                    next = matched;
                    break;
                }
                page[count] = catalog.summary(item.tool);
                count += 1;
            }
            matched += 1;
        }
        return toolContent(allocator, arena, id, .{ .tools = page[0..count], .nextOffset = next }, null, false);
    }

    fn detail(session: *const Session, allocator: Allocator, arena: Allocator, io: std.Io, id: wire.Id, args: wire.Object) McpError![]u8 {
        const name = requiredName(args) catch return wire.failure(allocator, id, .invalid_params);
        const found = session.server.catalog.find(io, session.principal, name) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => return toolFailure(allocator, arena, id, "Tool catalog unavailable"),
        };
        const tool = found orelse return toolFailure(allocator, arena, id, "Unknown tool");
        return toolContent(allocator, arena, id, catalog.details(tool), null, false);
    }

    fn invoke(session: *const Session, allocator: Allocator, arena: Allocator, io: std.Io, id: wire.Id, args: wire.Object) McpError![]u8 {
        const name = requiredName(args) catch return wire.failure(allocator, id, .invalid_params);
        const arguments = objectArguments(args) catch return wire.failure(allocator, id, .invalid_params);
        const found = session.server.catalog.find(io, session.principal, name) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            else => return toolFailure(allocator, arena, id, "Tool catalog unavailable"),
        };
        const tool = found orelse return toolFailure(allocator, arena, id, "Unknown tool");
        const value = session.server.catalog.invoke(arena, io, session.principal, tool, arguments) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => return err,
            error.ToolNotFound, error.Unauthorized => return toolFailure(allocator, arena, id, "Unknown tool"),
            error.InvalidRequest => return toolFailure(allocator, arena, id, "Invalid tool arguments"),
            else => return toolFailure(allocator, arena, id, "Tool failed"),
        };
        var bounded = try bounded_json.admit(allocator, value, .{
            .max_depth = session.server.limits.max_depth,
            .max_members = session.server.limits.max_tokens,
            .max_nodes = session.server.limits.max_tokens,
            .max_bytes = session.server.limits.max_frame,
        }, .{});
        defer bounded.deinit();
        if (bounded == .refused) return toolFailure(allocator, arena, id, "Tool response exceeds its limits or is invalid");
        const data = bounded.ok.value;
        return toolContent(allocator, arena, id, data, if (tool.output_schema == null) null else data, false);
    }
};

fn requestedProtocol(args: wire.Object) error{InvalidPayload}!Protocol {
    const protocol = try json.field(args, "protocolVersion");
    if (protocol.len == 0) return error.InvalidPayload;
    _ = try json.object(try json.require(args, "capabilities"));
    const info = try json.object(try json.require(args, "clientInfo"));
    if ((try json.field(info, "name")).len == 0 or (try json.field(info, "version")).len == 0) return error.InvalidPayload;
    return std.meta.stringToEnum(Protocol, protocol) orelse .@"2025-11-25";
}

fn requiredName(args: wire.Object) error{InvalidPayload}![]const u8 {
    const name = try json.field(args, "name");
    if (name.len == 0 or name.len > 128) return error.InvalidPayload;
    return name;
}

fn objectArguments(input: wire.Object) error{InvalidPayload}!wire.Object {
    return if (input.get("arguments")) |value| json.object(value) else .{};
}

const SearchInput = struct {
    limit: usize = 5,
    offset: usize = 0,
    query: []const u8 = "",

    fn decode(args: wire.Object) error{InvalidPayload}!SearchInput {
        var input: SearchInput = .{};
        if (args.get("limit")) |value| {
            const n = try json.integer(value);
            if (n < 1 or n > 20) return error.InvalidPayload;
            input.limit = @intCast(n);
        }
        if (args.get("offset")) |value| input.offset = std.math.cast(usize, try json.integer(value)) orelse return error.InvalidPayload;
        if (args.get("query")) |value| {
            input.query = try json.string(value);
            if (input.query.len > 4096) return error.InvalidPayload;
        }
        return input;
    }
};

fn toolContent(allocator: Allocator, arena: Allocator, id: wire.Id, value: anytype, structured: ?wire.Json, is_error: bool) McpError![]u8 {
    const text = try std.json.Stringify.valueAlloc(arena, value, .{ .emit_null_optional_fields = false });
    return wire.result(allocator, id, .{
        .content = [_]struct { type: []const u8, text: []const u8 }{.{ .type = "text", .text = text }},
        .structuredContent = structured,
        .isError = if (is_error) @as(?bool, true) else null,
    });
}

fn toolFailure(allocator: Allocator, arena: Allocator, id: wire.Id, message: []const u8) McpError![]u8 {
    return toolContent(allocator, arena, id, .{ .@"error" = message }, null, true);
}

const ToolSpec = struct { name: []const u8, description: []const u8, inputSchema: wire.Json, annotations: catalog.Annotations };
const Discovery = struct { name: []const u8, description: []const u8, schema: []const u8, annotations: catalog.Annotations = .{} };
const discovery = [_]Discovery{
    .{
        .name = "search_tools",
        .description = "Search or page through available tools by capability. Returns names and descriptions without loading their schemas. Inspect a result before calling it.",
        .schema =
        \\{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":20,"default":5,"description":"Maximum matches."},"offset":{"type":"integer","minimum":0,"default":0,"description":"Matches to skip."},"query":{"type":"string","default":"","description":"Capability to find. Empty lists all tools."}}}
        ,
    },
    .{
        .name = "get_tool_details",
        .description = "Inspect one tool returned by search_tools. Returns its complete input schema and metadata.",
        .schema =
        \\{"type":"object","properties":{"name":{"type":"string","minLength":1,"description":"Exact tool name."}},"required":["name"]}
        ,
    },
    .{
        .name = "call_read_tool",
        .description = "Execute a tool marked read-only after inspecting its schema with get_tool_details.",
        .schema =
        \\{"type":"object","properties":{"name":{"type":"string","minLength":1,"description":"Exact tool name."},"arguments":{"type":"object","additionalProperties":{},"default":{},"description":"Arguments from its schema."}},"required":["name"]}
        ,
        .annotations = .{ .openWorldHint = true },
    },
};
