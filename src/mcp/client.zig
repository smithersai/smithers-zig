//! Scoped outbound MCP handshake, catalog snapshot, and correlated tool calls.
const std = @import("std");
const json = @import("../rpc/json.zig");
const bounded_json = @import("../bounded_json.zig");
const rpc = @import("client_rpc.zig");
const text = @import("client_unicode.zig");
const schema = @import("client_schema.zig");
const diagnostics = @import("diagnostics.zig");

const Allocator = std.mem.Allocator;
const eql = std.mem.eql;
pub const Json = json.Json;
pub const Transport = rpc.Transport;
pub const Request = rpc.Request;
pub const McpError = rpc.Error;

pub const McpErrorCode = enum { spawn_failed, connection_closed, timeout, protocol_error, tool_not_found, tool_failed, invalid_response };

pub fn errorCode(err: McpError) ?McpErrorCode {
    return switch (err) {
        error.SpawnFailed => .spawn_failed,
        error.ConnectionClosed => .connection_closed,
        error.Timeout => .timeout,
        error.ProtocolError => .protocol_error,
        error.ToolNotFound => .tool_not_found,
        error.ToolFailed => .tool_failed,
        error.InvalidResponse => .invalid_response,
        error.Canceled, error.OutOfMemory => null,
    };
}

pub const supported_protocols = [_][]const u8{ "2025-06-18", "2025-03-26", "2024-11-05" };
pub const default_max_frame_bytes = 1024 * 1024;
pub const default_max_tool_name_bytes = 128;

pub const Options = struct {
    server: []const u8,
    handshake_timeout_ms: u64 = 10_000,
    request_timeout_ms: u64 = 120_000,
    max_frame_bytes: usize = default_max_frame_bytes,
    max_outbound_frame_bytes: usize = default_max_frame_bytes,
    max_tools: usize = 256,
    max_tool_name_bytes: usize = default_max_tool_name_bytes,
    max_tool_document_bytes: usize = 65_536,
    max_catalog_document_bytes: usize = 1024 * 1024,
    max_catalog_pages: usize = 32,
    diagnostics: ?diagnostics.Reporter = null,

    pub fn validate(options: Options) McpError!void {
        if (!text.validName(options.server, default_max_tool_name_bytes)) return error.ProtocolError;
        if (options.handshake_timeout_ms == 0 or options.request_timeout_ms == 0 or options.max_frame_bytes == 0 or
            options.max_outbound_frame_bytes == 0 or options.max_tools == 0 or options.max_tool_name_bytes == 0 or
            options.max_tool_document_bytes == 0 or options.max_catalog_document_bytes == 0 or options.max_catalog_pages == 0)
            return error.ProtocolError;
    }
};

pub const ToolDescription = struct {
    name: []const u8,
    description: ?[]const u8,
    input_schema: json.Object,
    output_schema: ?json.Object,
};

pub const ToolResult = struct {
    arena: *std.heap.ArenaAllocator,
    content: []const json.Object,
    is_error: bool,
    structured_content: ?json.Object,

    pub fn deinit(result: *ToolResult) void {
        destroyArena(result.arena);
        result.* = undefined;
    }
};

pub const McpClient = struct {
    arena: *std.heap.ArenaAllocator,
    server: []const u8,
    protocol: []const u8,
    tools: []const ToolDescription,
    documents: []bounded_json.Result,
    validators: []const ?*const schema.Validator,
    by_name: std.StringHashMapUnmanaged(usize),
    connection: Connection,
    request_timeout_ms: u64,
    gate: std.Io.Mutex = .init,

    /// Takes ownership of the opened transport, even if connection setup fails.
    /// Callers join their client operations before destroying the client.
    pub fn connect(allocator: Allocator, io: std.Io, options: Options, transport: Transport) McpError!McpClient {
        var connection: Connection = .{
            .transport = transport,
            .io = io,
            .max_frame = options.max_frame_bytes,
            .max_outbound_frame = options.max_outbound_frame_bytes,
        };
        errdefer connection.terminate(error.ConnectionClosed);
        try options.validate();
        const memory = try createArena(allocator);
        errdefer destroyArena(memory);
        const arena = memory.allocator();
        const server = try arena.dupe(u8, options.server);
        if (options.diagnostics) |reporter| connection.diagnostic = .{ .reporter = reporter, .server = server };
        var startup: std.heap.ArenaAllocator = .init(allocator);
        defer startup.deinit();
        const scratch = startup.allocator();
        const initialized = try connection.call(scratch, "initialize", .{
            .protocolVersion = supported_protocols[0],
            .capabilities = Json{ .object = .{} },
            .clientInfo = .{ .name = "smithers", .version = "1.0.0-rc.24" },
        }, options.handshake_timeout_ms);
        const protocol = try negotiated(initialized);
        try connection.notify(scratch, "notifications/initialized", options.handshake_timeout_ms);

        var catalog: Catalog = .{ .remaining_bytes = options.max_catalog_document_bytes };
        errdefer releaseDocuments(catalog.documents.items);
        var cursors: std.StringHashMapUnmanaged(void) = .empty;
        var cursor: ?[]const u8 = null;
        for (0..options.max_catalog_pages) |page_index| {
            var page_memory: std.heap.ArenaAllocator = .init(allocator);
            defer page_memory.deinit();
            const page_arena = page_memory.allocator();
            const page = if (cursor) |value|
                try connection.call(page_arena, "tools/list", .{ .cursor = value }, options.handshake_timeout_ms)
            else
                try connection.call(page_arena, "tools/list", Json{ .object = .{} }, options.handshake_timeout_ms);
            const next = (try catalog.addPage(allocator, arena, io, page, options)) orelse break;
            if (page_index + 1 == options.max_catalog_pages or cursors.contains(next)) return error.InvalidResponse;
            const key = try scratch.dupe(u8, next);
            try cursors.put(scratch, key, {});
            cursor = key;
        }

        const validators = try arena.alloc(?*const schema.Validator, catalog.tools.items.len);
        for (catalog.tools.items, validators) |tool, *validator| {
            validator.* = if (tool.output_schema) |declared| try schema.Validator.compile(arena, io, declared) else null;
        }
        return .{
            .arena = memory,
            .server = server,
            .protocol = protocol,
            .tools = catalog.tools.items,
            .documents = catalog.documents.items,
            .validators = validators,
            .by_name = catalog.by_name,
            .connection = connection,
            .request_timeout_ms = options.request_timeout_ms,
        };
    }

    pub fn close(client: *McpClient) void {
        client.gate.lockUncancelable(client.connection.io);
        defer client.gate.unlock(client.connection.io);
        client.connection.terminate(error.ConnectionClosed);
    }

    pub fn deinit(client: *McpClient) void {
        client.close();
        releaseDocuments(client.documents);
        destroyArena(client.arena);
        client.* = undefined;
    }

    pub fn callTool(client: *McpClient, allocator: Allocator, name: []const u8, args: Json) McpError!ToolResult {
        const io = client.connection.io;
        try client.gate.lock(io);
        defer client.gate.unlock(io);
        if (client.connection.terminal) |failure| return failure;
        const tool = client.by_name.get(name) orelse return error.ToolNotFound;
        if (args != .object) {
            client.connection.report(allocator, .@"invalid-arguments", .{ .string = "tool arguments must be a JSON object" });
            return error.ProtocolError;
        }
        var bounded = try bounded_json.admit(allocator, args, .{
            .max_depth = 128,
            .max_nodes = 1_000_000,
            .max_members = 1_000_000,
            .max_bytes = client.connection.max_outbound_frame,
        }, .{});
        defer bounded.deinit();
        if (bounded == .refused) {
            client.connection.report(allocator, .@"invalid-arguments", .{ .string = @tagName(bounded.refused.code) });
            return error.ProtocolError;
        }
        const arena = try createArena(allocator);
        errdefer destroyArena(arena);
        const owned = arena.allocator();
        const params = .{ .name = client.tools[tool].name, .arguments = bounded.ok.value };
        const value = try client.connection.call(owned, "tools/call", params, client.request_timeout_ms);
        return toolResult(arena, io, value, client.validators[tool]) catch |err| {
            if (err == error.InvalidResponse) client.connection.report(allocator, .@"invalid-response", value);
            return err;
        };
    }
};

const Connection = struct {
    transport: Transport,
    io: std.Io,
    max_frame: usize,
    max_outbound_frame: usize,
    next_id: u64 = 0,
    terminal: ?McpError = null,
    diagnostic: ?rpc.Diagnostic = null,

    fn report(connection: *const Connection, allocator: Allocator, source: diagnostics.Source, detail: Json) void {
        if (connection.diagnostic) |host| host.reporter.report(allocator, host.server, source, detail);
    }

    fn terminate(connection: *Connection, failure: McpError) void {
        if (connection.terminal != null) return;
        connection.terminal = failure;
        const previous = connection.io.swapCancelProtection(.blocked);
        defer _ = connection.io.swapCancelProtection(previous);
        connection.transport.close(connection.transport.context, connection.io);
    }

    fn call(connection: *Connection, arena: Allocator, method: []const u8, params: anytype, timeout_ms: u64) McpError!Json {
        if (connection.next_id >= json.max_safe_integer) {
            connection.terminate(error.ProtocolError);
            return error.ProtocolError;
        }
        connection.next_id += 1;
        const id = connection.next_id;
        const bytes = try rpc.request(arena, id, method, params);
        defer arena.free(bytes);
        if (bytes.len >= connection.max_outbound_frame) return error.ProtocolError;
        const frame = connection.transport.exchange(connection.transport.context, arena, connection.io, .{
            .id = id,
            .bytes = bytes,
            .timeout_ms = timeout_ms,
            .method = method,
        }) catch |err| {
            if (err != error.Canceled and err != error.OutOfMemory)
                connection.report(arena, if (err == error.SpawnFailed) .spawn else .transport, .{ .string = @errorName(err) });
            switch (err) {
                error.ConnectionClosed, error.SpawnFailed, error.ProtocolError => connection.terminate(err),
                else => {},
            }
            return err;
        };
        defer arena.free(frame);
        return rpc.frameObserved(arena, frame, connection.max_frame, id, method, connection.diagnostic) catch |err| {
            if (err == error.ProtocolError) connection.terminate(err);
            return err;
        };
    }

    fn notify(connection: *Connection, arena: Allocator, method: []const u8, timeout_ms: u64) McpError!void {
        const body = try rpc.notification(arena, method);
        defer arena.free(body);
        if (body.len >= connection.max_outbound_frame) return error.ProtocolError;
        return connection.transport.notify(connection.transport.context, connection.io, body, timeout_ms);
    }
};

const Catalog = struct {
    remaining_bytes: usize,
    tools: std.ArrayList(ToolDescription) = .empty,
    documents: std.ArrayList(bounded_json.Result) = .empty,
    by_name: std.StringHashMapUnmanaged(usize) = .empty,

    fn addPage(catalog: *Catalog, allocator: Allocator, arena: Allocator, io: std.Io, page: Json, options: Options) McpError!?[]const u8 {
        const record = json.object(page) catch return error.InvalidResponse;
        const entries = record.get("tools") orelse return error.InvalidResponse;
        if (entries != .array or entries.array.items.len > options.max_tools - catalog.tools.items.len) return error.InvalidResponse;
        for (entries.array.items) |entry| {
            try io.checkCancel();
            const tool = json.object(entry) catch return error.InvalidResponse;
            const name = json.field(tool, "name") catch return error.InvalidResponse;
            if (!text.validName(name, options.max_tool_name_bytes) or catalog.by_name.contains(name)) return error.InvalidResponse;
            const input = tool.get("inputSchema") orelse return error.InvalidResponse;
            const input_schema = json.object(input) catch return error.InvalidResponse;
            const input_type = json.field(input_schema, "type") catch return error.InvalidResponse;
            if (!eql(u8, input_type, "object")) return error.InvalidResponse;
            const description: ?[]const u8 = if (tool.get("description")) |value|
                if (value == .string) try text.visible(arena, value.string) else null
            else
                null;
            const max_document = @min(options.max_tool_document_bytes, catalog.remaining_bytes);
            const description_len = if (description) |value| value.len else 0;
            if (description_len >= max_document) return error.InvalidResponse;
            const owned_input = try catalog.copyDocument(allocator, arena, input, max_document - description_len);
            catalog.remaining_bytes -= owned_input.bytes + description_len;
            // The frame already bounds the output schema. Only the input
            // document and description count toward the catalog byte budget.
            const output: ?json.Object = if (tool.get("outputSchema")) |value|
                (try catalog.copyDocument(allocator, arena, value, null)).value.object
            else
                null;
            const key = try arena.dupe(u8, name);
            try catalog.by_name.put(arena, key, catalog.tools.items.len);
            try catalog.tools.append(arena, .{
                .name = key,
                .description = description,
                .input_schema = owned_input.value.object,
                .output_schema = output,
            });
        }
        const next = record.get("nextCursor") orelse return null;
        if (next != .string or next.string.len == 0) return error.InvalidResponse;
        return next.string;
    }

    fn copyDocument(catalog: *Catalog, allocator: Allocator, arena: Allocator, value: Json, max_bytes: ?usize) McpError!bounded_json.Admitted {
        if (value != .object) return error.InvalidResponse;
        const limits: json.Limits = .{};
        var document = try bounded_json.admit(allocator, value, .{
            .max_bytes = max_bytes,
            .max_depth = limits.max_depth,
            .max_members = limits.max_tokens,
            .max_nodes = limits.max_tokens,
        }, .{});
        errdefer document.deinit();
        if (document == .refused) return error.InvalidResponse;
        try catalog.documents.append(arena, document);
        return document.ok;
    }
};

fn releaseDocuments(documents: []bounded_json.Result) void {
    for (documents) |*document| document.deinit();
}

fn negotiated(value: Json) McpError![]const u8 {
    const result = json.object(value) catch return error.ProtocolError;
    const protocol = json.field(result, "protocolVersion") catch return error.ProtocolError;
    const capabilities = json.object(result.get("capabilities") orelse return error.ProtocolError) catch return error.ProtocolError;
    _ = json.object(capabilities.get("tools") orelse return error.ProtocolError) catch return error.ProtocolError;
    for (supported_protocols) |supported| if (eql(u8, supported, protocol)) return supported;
    return error.ProtocolError;
}

fn toolResult(memory: *std.heap.ArenaAllocator, io: std.Io, value: Json, validator: ?*const schema.Validator) McpError!ToolResult {
    const arena = memory.allocator();
    const result = json.object(value) catch return error.InvalidResponse;
    const blocks = result.get("content");
    const structured = result.get("structuredContent");
    if (blocks == null and structured == null) return error.InvalidResponse;
    const is_error = if (result.get("isError")) |field| field: {
        if (field != .bool) return error.InvalidResponse;
        break :field field.bool;
    } else false;
    const content: []const json.Object = if (blocks) |list| content: {
        if (list != .array) return error.InvalidResponse;
        const objects = try arena.alloc(json.Object, list.array.items.len);
        for (list.array.items, objects) |item, *object| object.* = json.object(item) catch return error.InvalidResponse;
        break :content objects;
    } else &.{};
    const object: ?json.Object = if (structured) |field| json.object(field) catch return error.InvalidResponse else null;
    if (validator) |validate| if (!is_error) {
        if (!try validate.matches(arena, io, structured orelse return error.InvalidResponse)) return error.InvalidResponse;
    };
    return .{ .arena = memory, .content = content, .structured_content = object, .is_error = is_error };
}

fn createArena(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

fn destroyArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

test {
    _ = @import("client_conformance.zig");
}
