//! Chronological deferred-tool resolution and native load-point replay.
const std = @import("std");
const unicode_lower = @import("../../targets/unicode_lower.zig");
const text_rules = @import("../../review_workflows/text.zig");
const wire = @import("request_wire.zig");

const Allocator = wire.Allocator;
const Error = wire.Error;
const Json = wire.Json;
const Continuation = wire.Continuation;

const seat_models = [_][]const u8{ "gpt-6-sol", "gpt-6-astra", "gpt-6-luna" };
const api_models = [_][]const u8{
    "gpt-5.4",     "gpt-5.4-mini",  "gpt-5.4-pro",  "gpt-5.5",
    "gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna", "gpt-6.1-sol",
};

pub fn supportsDeferred(continuation: Continuation, model_id: []const u8) bool {
    for (seat_models) |model| if (std.ascii.eqlIgnoreCase(model, model_id)) return true;
    if (continuation == .stored) {
        for (api_models) |model| if (std.ascii.eqlIgnoreCase(model, model_id)) return true;
    }
    return false;
}

const Placement = enum { excluded, immediate, deferred };
pub const Tool = struct {
    name: []const u8,
    description: []const u8,
    parameters: Json,
    marked_deferred: bool,
    loader: bool,
    used: bool = false,
    activated: bool = false,
    used_before_activation: bool = false,
    loaded: bool = false,
    placement: Placement = .excluded,

    pub fn decode(item: Json) Error!Tool {
        const parameters = wire.field(item, "parameters") orelse return error.InvalidRequest;
        if (parameters != .object) return error.InvalidRequest;
        return .{
            .name = try wire.string(item, "name"),
            .description = try wire.string(item, "description"),
            .parameters = parameters,
            .marked_deferred = try wire.flag(item, "deferred"),
            .loader = try wire.flag(item, "loader"),
        };
    }

    pub fn encode(tool: Tool, allocator: Allocator, deferred: bool) Allocator.Error!Json {
        var result = try wire.object(allocator, .{
            .type = "function",
            .name = tool.name,
            .description = tool.description,
            .parameters = tool.parameters,
        });
        if (deferred) try result.object.put(allocator, "defer_loading", .{ .bool = true });
        return result;
    }
};

pub const Resolution = struct {
    tools: []Tool = &.{},
    names: std.StringHashMapUnmanaged(usize) = .empty,
    any_deferred: bool = false,

    /// These tool records and normalized keys live in the request scratch arena.
    pub fn resolve(allocator: Allocator, declarations: []const Json, messages: []const Json, native: bool) Error!Resolution {
        var result: Resolution = .{};
        var tools: std.ArrayList(Tool) = .empty;
        for (declarations) |item| {
            const tool = try Tool.decode(item);
            const normalized = try normalize(allocator, tool.name);
            if (normalized.len == 0 or result.names.contains(normalized)) {
                allocator.free(normalized);
                continue;
            }
            try result.names.putNoClobber(allocator, normalized, tools.items.len);
            try tools.append(allocator, tool);
        }
        result.tools = tools.items;
        if (result.tools.len == 0) return result;
        for (messages) |message| {
            for (try wire.array(message, "content")) |part| {
                const kind = try wire.string(part, "type");
                if (wire.equal(kind, "tool-call")) {
                    if (try result.index(allocator, try wire.string(part, "name"))) |n| result.tools[n].used = true;
                } else if (wire.equal(kind, "tool-result")) {
                    for (try wire.optionalArray(part, "addedToolNames")) |entry| {
                        const n = (try result.index(allocator, try wire.text(entry))) orelse continue;
                        const tool = &result.tools[n];
                        if (!tool.activated and tool.used) tool.used_before_activation = true;
                        tool.activated = true;
                    }
                }
            }
        }

        var any_immediate = false;
        for (result.tools) |*tool| {
            if (!native) {
                if (!tool.marked_deferred or tool.activated or tool.used_before_activation) tool.placement = .immediate;
                continue;
            }
            if (tool.loader or (!tool.marked_deferred and !tool.activated) or tool.used_before_activation) {
                tool.placement = .immediate;
                any_immediate = true;
            } else {
                tool.placement = .deferred;
                result.any_deferred = true;
            }
        }
        if (native and !any_immediate) {
            for (result.tools) |*tool| tool.placement = .immediate;
            result.any_deferred = false;
        }
        return result;
    }

    fn index(resolution: *const Resolution, allocator: Allocator, name: []const u8) Error!?usize {
        const key = try normalize(allocator, name);
        defer allocator.free(key);
        return resolution.names.get(key);
    }

    pub fn declare(resolution: Resolution, output: Allocator, declarations: *std.json.Array) Allocator.Error!void {
        for (resolution.tools) |tool| {
            if (tool.placement == .immediate) try declarations.append(try tool.encode(output, false));
        }
    }

    pub fn loadAt(
        resolution: *Resolution,
        output: Allocator,
        scratch: Allocator,
        input: *std.json.Array,
        call_id: []const u8,
        names: []const Json,
    ) Error!void {
        if (!resolution.any_deferred) return;
        var schema: std.json.Array = .init(output);
        var query: std.ArrayList(u8) = .empty;
        defer query.deinit(output);
        var hash: ShortHash = .{};
        try hash.update(call_id);
        try hash.update(":");
        for (names) |part| {
            const selected = (try resolution.index(scratch, try wire.text(part))) orelse continue;
            const tool = &resolution.tools[selected];
            if (tool.placement != .deferred or tool.loaded) continue;
            if (schema.items.len != 0) {
                try query.append(output, ' ');
                try hash.update(",");
            }
            try query.appendSlice(output, tool.name);
            try hash.update(tool.name);
            try schema.append(try tool.encode(output, true));
            tool.loaded = true;
        }
        if (schema.items.len == 0) return;
        const search_id = try hash.id(output);
        const args = try wire.object(output, .{
            .query = try query.toOwnedSlice(output),
            .limit = Json{ .integer = @intCast(schema.items.len) },
        });
        try input.append(try wire.object(output, .{
            .type = "tool_search_call",
            .call_id = search_id,
            .execution = "client",
            .status = "completed",
            .arguments = args,
        }));
        try input.append(try wire.object(output, .{
            .type = "tool_search_output",
            .call_id = search_id,
            .execution = "client",
            .status = "completed",
            .tools = Json{ .array = schema },
        }));
    }
};

fn normalize(allocator: Allocator, name: []const u8) Error![]u8 {
    if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidRequest;
    return unicode_lower.lower(allocator, text_rules.trim(name));
}

/// Pi's two 32-bit lanes mix JavaScript UTF-16 code units.
const ShortHash = struct {
    first: u32 = 0xdeadbeef,
    second: u32 = 0x41c6ce57,

    fn update(hash: *ShortHash, text: []const u8) Error!void {
        const view = std.unicode.Utf8View.init(text) catch return error.InvalidRequest;
        var cursor = view.iterator();
        while (cursor.nextCodepoint()) |point| {
            if (point < 0x10000) {
                hash.unit(point);
            } else {
                const pair = point - 0x10000;
                hash.unit(0xd800 + (pair >> 10));
                hash.unit(0xdc00 + (pair & 0x3ff));
            }
        }
    }

    fn unit(hash: *ShortHash, char: u32) void {
        hash.first = (hash.first ^ char) *% 2_654_435_761;
        hash.second = (hash.second ^ char) *% 1_597_334_677;
    }

    fn id(hash: ShortHash, allocator: Allocator) Allocator.Error![]u8 {
        const first = ((hash.first ^ (hash.first >> 16)) *% 2_246_822_507) ^ ((hash.second ^ (hash.second >> 13)) *% 3_266_489_909);
        const second = ((hash.second ^ (hash.second >> 16)) *% 2_246_822_507) ^ ((first ^ (first >> 13)) *% 3_266_489_909);
        var left: [7]u8 = undefined;
        var right: [7]u8 = undefined;
        return std.fmt.allocPrint(allocator, "pi_tool_load_{s}{s}", .{ base36(second, &left), base36(first, &right) });
    }

    fn base36(value: u32, buffer: *[7]u8) []const u8 {
        const digits = "0123456789abcdefghijklmnopqrstuvwxyz";
        var n = value;
        var at = buffer.len;
        while (true) {
            at -= 1;
            buffer[at] = digits[n % 36];
            n /= 36;
            if (n == 0) return buffer[at..];
        }
    }
};
