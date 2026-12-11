//! Read-only tool registration with scope-aware discovery and invocation.
const std = @import("std");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Json = json.Json;
pub const Object = json.Object;

/// Constructed by the host after authenticating the connection.
pub const Principal = struct {
    id: []const u8,
    mcp_read: bool,
    repository: ?[]const u8 = null,
};

pub const Tool = struct {
    name: []const u8,
    description: ?[]const u8 = null,
    instructions: ?[]const u8 = null,
    input_schema: Json,
    output_schema: ?Json = null,
    scope: enum { installation, repository } = .repository,
    open_world: bool = true,
    context: ?*anyopaque,
    validate_input: *const fn (Object) error{InvalidParams}!void,
    validate_output: ?*const fn (Json) error{InvalidResponse}!void = null,
    read: *const fn (?*anyopaque, Allocator, std.Io, Invocation) ToolError!Json,
};

pub const ToolError = Allocator.Error || std.Io.Cancelable || error{ ToolNotFound, ToolFailed, InvalidRequest, InvalidResponse, Unauthorized };

pub const Invocation = struct { principal: Principal, arguments: Object };

pub const Authorizer = struct {
    context: ?*anyopaque,
    /// `arguments == null` checks discovery. A call checks both discovery and actual arguments.
    allow: *const fn (?*anyopaque, std.Io, Principal, Tool, ?Object) ToolError!bool,
};

pub const Annotations = struct {
    destructiveHint: bool = false,
    idempotentHint: bool = true,
    openWorldHint: bool = false,
    readOnlyHint: bool = true,
};

pub const Summary = struct {
    name: []const u8,
    description: ?[]const u8,
    annotations: Annotations,
};

pub const Details = struct {
    name: []const u8,
    description: ?[]const u8,
    inputSchema: Json,
    outputSchema: ?Json,
    annotations: Annotations,
    instructions: ?[]const u8,
};

pub const Catalog = struct {
    tools: []const Tool,
    authorizer: Authorizer,

    pub fn validate(catalog: Catalog) error{ InvalidTool, DuplicateTool }!void {
        for (catalog.tools, 0..) |tool, index| {
            if (!validName(tool.name) or !objectSchema(tool.input_schema)) return error.InvalidTool;
            if (tool.output_schema) |schema| {
                if (!objectSchema(schema) or tool.validate_output == null) return error.InvalidTool;
            }
            for (catalog.tools[0..index]) |prior| if (std.mem.eql(u8, tool.name, prior.name)) return error.DuplicateTool;
        }
    }

    pub fn find(catalog: Catalog, io: std.Io, principal: Principal, name: []const u8) ToolError!?Tool {
        for (catalog.tools) |tool| {
            if (!std.mem.eql(u8, tool.name, name)) continue;
            return if (try catalog.visible(io, principal, tool)) tool else null;
        }
        return null;
    }

    pub fn visible(catalog: Catalog, io: std.Io, principal: Principal, tool: Tool) ToolError!bool {
        if (!inScope(principal, tool)) return false;
        return catalog.authorizer.allow(catalog.authorizer.context, io, principal, tool, null) catch |err| switch (err) {
            error.Unauthorized, error.ToolNotFound => false,
            else => |other| return other,
        };
    }

    pub fn invoke(catalog: Catalog, arena: Allocator, io: std.Io, principal: Principal, tool: Tool, arguments: Object) ToolError!Json {
        if (!inScope(principal, tool)) return error.Unauthorized;
        if (!try catalog.authorizer.allow(catalog.authorizer.context, io, principal, tool, arguments)) return error.Unauthorized;
        tool.validate_input(arguments) catch return error.InvalidRequest;
        const outcome = try tool.read(tool.context, arena, io, .{ .principal = principal, .arguments = arguments });
        if (tool.validate_output) |validate_output| try validate_output(outcome);
        if (tool.output_schema != null and outcome != .object) return error.InvalidResponse;
        return outcome;
    }
};

fn inScope(principal: Principal, tool: Tool) bool {
    return principal.mcp_read and (tool.scope == .installation or principal.repository != null);
}

pub fn summary(tool: Tool) Summary {
    return .{ .name = tool.name, .description = tool.description, .annotations = .{ .openWorldHint = tool.open_world } };
}

pub fn details(tool: Tool) Details {
    return .{
        .name = tool.name,
        .description = tool.description,
        .inputSchema = tool.input_schema,
        .outputSchema = tool.output_schema,
        .annotations = .{ .openWorldHint = tool.open_world },
        .instructions = tool.instructions,
    };
}

fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    for (name) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-' and byte != '.') return false;
    for (discovery_names) |reserved| if (std.mem.eql(u8, reserved, name)) return false;
    return true;
}

fn objectSchema(value: Json) bool {
    const fields = json.object(value) catch return false;
    const tag = json.field(fields, "type") catch return false;
    return std.mem.eql(u8, tag, "object");
}

pub const discovery_names = [_][]const u8{ "search_tools", "get_tool_details", "call_read_tool", "call_write_tool" };

pub const Match = struct { tool: Tool, score: usize };

pub fn rank(arena: Allocator, tools: []const Tool, query: []const u8) Allocator.Error![]Match {
    const needle = try normalize(arena, query);
    var results: std.ArrayList(Match) = .empty;
    for (tools) |tool| {
        const name = try normalize(arena, tool.name);
        const desc = try normalize(arena, tool.description orelse "");
        const score = calculate(name, desc, needle);
        if (score != 0) try results.append(arena, .{ .tool = tool, .score = score });
    }
    std.mem.sortUnstable(Match, results.items, {}, less);
    return results.items;
}

fn normalize(arena: Allocator, text: []const u8) Allocator.Error![]const u8 {
    const bytes = try arena.alloc(u8, text.len);
    var count: usize = 0;
    var separator = false;
    for (text) |byte| {
        if (!std.ascii.isAlphanumeric(byte)) {
            separator = count != 0;
            continue;
        }
        if (separator) {
            bytes[count] = ' ';
            count += 1;
            separator = false;
        }
        bytes[count] = std.ascii.toLower(byte);
        count += 1;
    }
    return bytes[0..count];
}

fn calculate(name: []const u8, description: []const u8, query: []const u8) usize {
    if (std.mem.eql(u8, name, query)) return 1_000;
    var score: usize = if (std.mem.startsWith(u8, name, query)) 100 else if (std.mem.find(u8, name, query) != null) 50 else 0;
    var terms = std.mem.tokenizeScalar(u8, query, ' ');
    while (terms.next()) |term| {
        if (std.mem.find(u8, name, term) != null) {
            var words = std.mem.tokenizeScalar(u8, name, ' ');
            var amount: usize = 10;
            while (words.next()) |word| if (std.mem.eql(u8, word, term)) {
                amount = 20;
                break;
            };
            score += amount;
        }
        if (std.mem.find(u8, description, term) != null) score += 2;
    }
    return score;
}

fn less(_: void, a: Match, b: Match) bool {
    if (a.score != b.score) return a.score > b.score;
    return std.mem.lessThan(u8, a.tool.name, b.tool.name);
}
