//! Lowering for the pinned Anthropic Messages protocol.
const std = @import("std");
const json = @import("../../rpc/json.zig");
const route = @import("../route.zig");
const tools_wire = @import("tools.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = route.ProtocolError;
const default_budget = 4096;
pub const redacted_prefix = "redacted:";
pub const supportsDeferred = tools_wire.supportsDeferred;

pub const Effort = enum { low, medium, high, xhigh, max };
pub const Support = struct { max: Effort, xhigh: bool, adaptive: bool };
pub const Policy = struct {
    max_output_tokens: ?u64 = null,
    adaptive_only: bool = false,
    effort: ?Support = null,
};

pub const Catalog = struct {
    context: ?*const anyopaque,
    lookup: *const fn (?*const anyopaque, []const u8) Policy,

    pub const pinned: Catalog = .{ .context = null, .lookup = modelPolicy };
};

/// The request arena owns the resulting body and its parsed tool arguments.
pub fn lower(allocator: Allocator, raw: Json, catalog: Catalog) Error!Json {
    return lowerWithDeferred(allocator, raw, catalog, true);
}

pub fn lowerWithDeferred(allocator: Allocator, raw: Json, catalog: Catalog, native: bool) Error!Json {
    const model = try requiredText(raw, "modelId");
    if (model.len == 0) return error.InvalidRequest;
    const params = field(raw, "params") orelse return error.InvalidRequest;
    if (params != .object) return error.InvalidRequest;
    const policy = catalog.lookup(catalog.context, model);
    const budget = try optionalNat(params, "thinkingBudget");
    const explicit_max = try optionalNat(params, "maxTokens");
    const parameter_names = [_][]const u8{ "temperature", "topP", "topK" };
    if (policy.adaptive_only) {
        if (budget != null) return error.InvalidRequest;
        for (parameter_names) |name| if (field(params, name) != null) return error.InvalidRequest;
    }

    try tools_wire.validateServerTools(raw);
    var temp: std.heap.ArenaAllocator = .init(allocator);
    defer temp.deinit();
    const scratch = temp.allocator();
    const messages = try requiredArray(raw, "messages");
    const declarations = try requiredArray(raw, "tools");
    var resolution = try tools_wire.resolve(scratch, raw, declarations, messages, native and supportsDeferred(model));
    const objects = try lowerTranscript(allocator, scratch, messages, try optionalNat(raw, "cacheBoundary"), &resolution);
    if (objects.items.len != 0 and equal(try requiredText(objects.items[0], "role"), "assistant")) return error.InvalidRequest;
    var system = try lowerText(allocator, try requiredArray(raw, "system"), true);
    var tools: std.json.Array = .init(allocator);
    const immediate = try tools_wire.declare(allocator, resolution, &tools);
    if (system.items.len != 0) {
        try mark(allocator, &system.items[system.items.len - 1]);
    } else if (immediate != 0) {
        try mark(allocator, &tools.items[immediate - 1]);
    }
    const count = policy.max_output_tokens orelse default_budget;
    var max_tokens = explicit_max orelse count;
    if (budget) |wanted| {
        if (wanted >= max_tokens) {
            if (explicit_max != null) return error.InvalidRequest;
            max_tokens = std.math.add(u64, wanted, default_budget) catch return error.InvalidRequest;
        }
    }
    if (max_tokens == 0 or max_tokens > 9_007_199_254_740_991) return error.InvalidRequest;
    var wire = try object(allocator, .{
        .model = model,
        .max_tokens = Json{ .integer = @intCast(max_tokens) },
        .messages = Json{ .array = objects },
        .stream = Json{ .bool = true },
    });
    if (system.items.len != 0) try wire.object.put(allocator, "system", .{ .array = system });
    if (tools.items.len != 0) try wire.object.put(allocator, "tools", .{ .array = tools });
    for (parameter_names, [_][]const u8{ "temperature", "top_p", "top_k" }) |from, to| {
        const value = field(params, from) orelse continue;
        if (value != .integer and (value != .float or !std.math.isFinite(value.float))) return error.InvalidRequest;
        try wire.object.put(allocator, to, value);
    }
    if (field(params, "stopSequences")) |sequences| {
        if (sequences != .array) return error.InvalidRequest;
        for (sequences.array.items) |member| if (member != .string) return error.InvalidRequest;
        if (sequences.array.items.len != 0) try wire.object.put(allocator, "stop_sequences", sequences);
    }
    if (try optionalText(params, "reasoningEffort")) |name| {
        const off = equal(name, "none") or equal(name, "minimal");
        const effort = if (off) .low else std.meta.stringToEnum(Effort, name) orelse return error.InvalidRequest;
        if (policy.effort) |support| {
            var selected: Effort = @fromBackingInt(@intCast(@min(@backingInt(support.max), @backingInt(effort))));
            if (selected == .xhigh and !support.xhigh) selected = .high;
            try wire.object.put(allocator, "output_config", try object(allocator, .{ .effort = @tagName(selected) }));
            if (!off and support.adaptive and budget == null) try wire.object.put(allocator, "thinking", try object(allocator, .{ .type = "adaptive" }));
        }
    }
    if (budget) |wanted| try wire.object.put(allocator, "thinking", try object(allocator, .{
        .type = "enabled",
        .budget_tokens = Json{ .integer = @intCast(wanted) },
    }));
    return wire;
}

fn lowerText(allocator: Allocator, parts: []const Json, system: bool) Error!std.json.Array {
    var content: std.json.Array = .init(allocator);
    for (parts) |part| {
        if (!equal(try requiredText(part, "type"), "text")) return error.InvalidRequest;
        const value = try requiredText(part, "text");
        if (value.len == 0 and !system) continue;
        try content.append(try object(allocator, .{ .type = "text", .text = value }));
    }
    return content;
}

fn lowerTranscript(allocator: Allocator, scratch: Allocator, messages: []const Json, boundary: ?u64, resolution: *tools_wire.Resolution) Error!std.json.Array {
    var wire: std.json.Array = .init(allocator);
    var dropped: std.StringHashMapUnmanaged(void) = .empty;
    defer dropped.deinit(scratch);
    var stable: usize = 0;
    const until = boundary orelse messages.len;
    for (messages, 0..) |message, index| {
        if (index == until) stable = wire.items.len;
        const role = try requiredText(message, "role");
        const parts = try requiredArray(message, "content");
        const assistant_role = equal(role, "assistant");
        const body = if (assistant_role)
            try assistant(allocator, scratch, message, parts, &dropped)
        else if (equal(role, "user"))
            try lowerText(allocator, parts, false)
        else if (equal(role, "tool"))
            try toolResults(allocator, scratch, parts, &dropped, resolution)
        else
            return error.InvalidRequest;
        if (body.items.len != 0) try wire.append(try object(allocator, .{
            .role = if (assistant_role) @as([]const u8, "assistant") else "user",
            .content = Json{ .array = body },
        }));
    }
    if (until >= messages.len) stable = wire.items.len;
    while (stable != 0) {
        stable -= 1;
        const content = wire.items[stable].object.getPtr("content") orelse return error.InvalidRequest;
        var index = content.array.items.len;
        while (index != 0) {
            index -= 1;
            const part = &content.array.items[index];
            const kind = try requiredText(part.*, "type");
            if (equal(kind, "thinking") or equal(kind, "redacted_thinking")) continue;
            try mark(allocator, part);
            return wire;
        }
    }
    return wire;
}

fn assistant(allocator: Allocator, scratch: Allocator, message: Json, parts: []const Json, dropped: *std.StringHashMapUnmanaged(void)) Error!std.json.Array {
    var body: std.json.Array = .init(allocator);
    const reason = std.meta.stringToEnum(route.StopReason, try requiredText(message, "stopReason")) orelse return error.InvalidRequest;
    const omitted = reason == .aborted or reason == .@"error";
    const truncated = reason == .length or reason == .@"content-filter";
    for (parts) |part| {
        const kind = try requiredText(part, "type");
        if (equal(kind, "tool-call")) {
            const id = try requiredText(part, "id");
            if (omitted) {
                try dropped.put(scratch, id, {});
                continue;
            }
            _ = dropped.remove(id);
            if (truncated) continue;
            const source = try requiredText(part, "arguments");
            json.preflight(allocator, source, .{ .max_frame = 4 * 1024 * 1024 }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRequest,
            };
            const arguments = std.json.parseFromSliceLeaky(Json, allocator, source, .{ .allocate = .alloc_always }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRequest,
            };
            if (arguments != .object) return error.InvalidRequest;
            try body.append(try object(allocator, .{
                .type = "tool_use",
                .id = id,
                .name = try requiredText(part, "name"),
                .input = arguments,
            }));
            continue;
        }
        if (omitted) continue;
        if (equal(kind, "text")) {
            const value = try requiredText(part, "text");
            if (value.len != 0) try body.append(try object(allocator, .{ .type = "text", .text = value }));
            continue;
        }
        if (!equal(kind, "thinking")) return error.InvalidRequest;
        const signature = (try optionalText(part, "signature")) orelse continue;
        if (signature.len == 0) continue;
        if (std.mem.startsWith(u8, signature, redacted_prefix)) {
            try body.append(try object(allocator, .{ .type = "redacted_thinking", .data = signature[redacted_prefix.len..] }));
        } else {
            try body.append(try object(allocator, .{ .type = "thinking", .thinking = try requiredText(part, "text"), .signature = signature }));
        }
    }
    return body;
}

fn toolResults(allocator: Allocator, scratch: Allocator, parts: []const Json, dropped: *const std.StringHashMapUnmanaged(void), resolution: *tools_wire.Resolution) Error!std.json.Array {
    var body: std.json.Array = .init(allocator);
    for (parts) |part| {
        if (!equal(try requiredText(part, "type"), "tool-result")) return error.InvalidRequest;
        const id = try requiredText(part, "toolCallId");
        const content = try requiredText(part, "content");
        const names = try tools_wire.activationNames(part);
        if (dropped.contains(id)) continue;
        try body.append(try object(allocator, .{
            .type = "tool_result",
            .tool_use_id = id,
            .content = try tools_wire.lowerResult(allocator, scratch, resolution, content, names),
        }));
    }
    return body;
}

fn mark(allocator: Allocator, part: *Json) Error!void {
    try part.object.put(allocator, "cache_control", try object(allocator, .{ .type = "ephemeral" }));
}

pub fn object(allocator: Allocator, fields: anytype) Allocator.Error!Json {
    var result: std.json.ObjectMap = .empty;
    errdefer result.deinit(allocator);
    inline for (@typeInfo(@TypeOf(fields)).@"struct".field_names) |name| {
        const value = @field(fields, name);
        try result.put(allocator, name, if (@TypeOf(value) == Json) value else Json{ .string = value });
    }
    return .{ .object = result };
}

pub fn field(value: Json, name: []const u8) ?Json {
    return if (value == .object) value.object.get(name) else null;
}

fn requiredArray(raw: Json, name: []const u8) Error![]const Json {
    const value = field(raw, name) orelse return error.InvalidRequest;
    if (value != .array) return error.InvalidRequest;
    return value.array.items;
}

fn requiredText(raw: Json, name: []const u8) Error![]const u8 {
    return (try optionalText(raw, name)) orelse error.InvalidRequest;
}

fn optionalText(raw: Json, name: []const u8) Error!?[]const u8 {
    const value = field(raw, name) orelse return null;
    if (value != .string) return error.InvalidRequest;
    return value.string;
}

fn optionalNat(raw: Json, name: []const u8) Error!?u64 {
    const value = field(raw, name) orelse return null;
    const numeric = json.integer(value) catch return error.InvalidRequest;
    if (numeric < 0 or numeric > 9_007_199_254_740_991) return error.InvalidRequest;
    return @intCast(numeric);
}

fn modelPolicy(_: ?*const anyopaque, name: []const u8) Policy {
    var buffer: [128]u8 = undefined;
    if (name.len > buffer.len) return .{};
    const model = std.ascii.lowerString(buffer[0..name.len], name);
    const family = if (model.len > 9 and model[model.len - 9] == '-' and digits(model[model.len - 8 ..])) model[0 .. model.len - 9] else model;
    const large = generation5(family, "claude-opus", false) or generation5(family, "claude-sonnet", false) or
        generation5(family, "claude-fable", true) or generation5(family, "claude-mythos", true) or
        oneOf(family, &.{ "claude-opus-4-6", "claude-opus-4-7", "claude-opus-4-8", "claude-sonnet-4-6" });
    const adaptive = generation5(family, "claude-opus", false) or generation5(family, "claude-sonnet", false) or
        generation5(family, "claude-haiku", false) or generation5(family, "claude-fable", false) or
        generation5(family, "claude-mythos", false) or oneOf(family, &.{ "claude-opus-4-7", "claude-opus-4-8", "claude-mythos-preview" });
    const effort: ?Support = if (generation5(model, "claude-opus", false) or generation5(model, "claude-sonnet", false) or
        generation5(model, "claude-fable", true) or generation5(model, "claude-mythos", true) or
        oneOf(model, &.{ "claude-opus-4-7", "claude-opus-4-8", "claude-haiku-5-5" }))
        .{ .max = .max, .xhigh = true, .adaptive = true }
    else if (oneOf(model, &.{ "claude-opus-4-6", "claude-sonnet-4-6" }))
        .{ .max = .max, .xhigh = false, .adaptive = true }
    else if (oneOf(model, &.{ "claude-opus-4-5", "claude-opus-4-5-20251101" }))
        .{ .max = .high, .xhigh = false, .adaptive = false }
    else
        null;
    return .{ .max_output_tokens = if (large) 128_000 else null, .adaptive_only = adaptive, .effort = effort };
}

fn generation5(model: []const u8, family: []const u8, multi: bool) bool {
    if (!std.mem.startsWith(u8, model, family)) return false;
    const version = model[family.len..];
    if (equal(version, "-5")) return true;
    if (!std.mem.startsWith(u8, version, "-5-")) return false;
    if (!multi) return version.len <= 5 and digits(version[3..]);
    var fields = std.mem.splitScalar(u8, version[3..], '-');
    while (fields.next()) |field_name| if (!digits(field_name)) return false;
    return true;
}

fn digits(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |byte| if (!std.ascii.isDigit(byte)) return false;
    return true;
}

fn oneOf(value: []const u8, choices: []const []const u8) bool {
    for (choices) |choice| if (equal(value, choice)) return true;
    return false;
}

fn equal(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
