//! Anthropic deferred tool declarations and transcript load points.
const std = @import("std");
const history = @import("../responses/request_deferred.zig");
const wire = @import("../responses/request_wire.zig");
const unicode_lower = @import("../../targets/unicode_lower.zig");
const text_rules = @import("../../review_workflows/text.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = wire.Error;
pub const Resolution = history.Resolution;

const models = [_][]const u8{
    "claude-fable-5-1",           "claude-mythos-5-1", "claude-fable-5",            "claude-mythos-5",
    "claude-opus-5",              "claude-opus-4-8",   "claude-opus-4-7",           "claude-opus-4-6",
    "claude-sonnet-4-6",          "claude-opus-4-5",   "claude-opus-4-5-20251101",  "claude-sonnet-4-5",
    "claude-sonnet-4-5-20250929", "claude-haiku-4-5",  "claude-haiku-4-5-20251001",
};

pub fn supportsDeferred(model: []const u8) bool {
    for (models) |entry| if (std.ascii.eqlIgnoreCase(model, entry)) return true;
    return false;
}

pub fn resolve(scratch: Allocator, raw: Json, declarations: []const Json, messages: []const Json, native: bool) Error!Resolution {
    if (try wire.optionalString(raw, "toolChoice")) |choice| {
        if (!wire.equal(choice, "none")) return error.InvalidRequest;
        for (declarations) |declaration| _ = try history.Tool.decode(declaration);
        return .{};
    }
    return .resolve(scratch, declarations, messages, native);
}

/// The pinned ModelRequest admits web search, and its Anthropic body omits it.
pub fn validateServerTools(raw: Json) Error!void {
    for (try wire.optionalArray(raw, "serverTools")) |declaration| {
        if (!wire.equal(try wire.string(declaration, "type"), "web_search")) return error.InvalidRequest;
        for (try wire.optionalArray(declaration, "allowedDomains")) |domain| {
            if ((try wire.text(domain)).len == 0) return error.InvalidRequest;
        }
    }
}

pub fn declare(allocator: Allocator, resolution: Resolution, output: *std.json.Array) Allocator.Error!usize {
    for (resolution.tools) |tool| {
        if (tool.placement == .immediate) try output.append(try definition(allocator, tool, false));
    }
    const immediate = output.items.len;
    for (resolution.tools) |tool| {
        if (tool.placement == .deferred) try output.append(try definition(allocator, tool, true));
    }
    return immediate;
}

fn definition(allocator: Allocator, tool: history.Tool, deferred: bool) Allocator.Error!Json {
    var result = try wire.object(allocator, .{ .name = tool.name, .description = tool.description, .input_schema = tool.parameters });
    if (deferred) try result.object.put(allocator, "defer_loading", .{ .bool = true });
    return result;
}

pub fn activationNames(part: Json) Error![]const Json {
    const names = try wire.optionalArray(part, "addedToolNames");
    for (names) |name| _ = try wire.text(name);
    return names;
}

pub fn lowerResult(allocator: Allocator, scratch: Allocator, resolution: *Resolution, content: []const u8, names: []const Json) Allocator.Error!Json {
    if (!resolution.any_deferred) return .{ .string = content };
    var blocks: std.json.Array = .init(allocator);
    for (names) |name| {
        const key = try unicode_lower.lower(scratch, text_rules.trim(name.string));
        defer scratch.free(key);
        const index = resolution.names.get(key) orelse continue;
        const tool = &resolution.tools[index];
        if (tool.placement != .deferred or tool.loaded) continue;
        try blocks.append(try wire.object(allocator, .{ .type = "tool_reference", .tool_name = tool.name }));
        tool.loaded = true;
    }
    if (blocks.items.len == 0) return .{ .string = content };
    try blocks.append(try wire.object(allocator, .{ .type = "text", .text = content }));
    return .{ .array = blocks };
}
