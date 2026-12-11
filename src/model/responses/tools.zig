//! Bounded collection of function calls addressed by Responses output item id.
const std = @import("std");
const json = @import("../../rpc/json.zig");
const event = @import("event.zig");
const framing = @import("../framing.zig");
const route = @import("../route.zig");

const Allocator = std.mem.Allocator;
const Sink = route.EventSink;
const max_calls = 4096;
const max_arguments = framing.default_max_record_bytes;
const max_pending_arguments = 16 * 1024 * 1024;

const Tool = struct {
    fragments: std.ArrayList(u8) = .empty,
    saw_fragment: bool = false,
    done: bool = false,
};

pub const Tools = struct {
    allocator: Allocator,
    by_item: std.StringHashMapUnmanaged(usize) = .empty,
    by_call: std.StringArrayHashMapUnmanaged(Tool) = .empty,
    pending_bytes: usize = 0,

    pub fn deinit(tools: *Tools) void {
        for (tools.by_call.values()) |*tool| tool.fragments.deinit(tools.allocator);
    }

    pub fn open(tools: *Tools, arena: Allocator, sink: Sink, item_id: []const u8, item: json.Json) anyerror!void {
        const call_id = event.text(item, "call_id") orelse event.text(item, "id") orelse return error.InvalidProviderOutput;
        const name = event.text(item, "name") orelse return error.InvalidProviderOutput;
        if (!validId(item_id) or !validId(call_id) or !validId(name) or tools.by_call.count() == max_calls or
            tools.by_call.contains(call_id) or tools.by_item.contains(item_id)) return error.InvalidProviderOutput;
        const position = tools.by_call.count();
        try tools.by_call.put(arena, try arena.dupe(u8, call_id), .{});
        try tools.by_item.put(arena, try arena.dupe(u8, item_id), position);
        try sink.receive(sink.context, .{ .@"tool-call-start" = .{ .id = call_id, .name = name } });
        if (event.text(item, "arguments")) |initial| {
            if (initial.len > 0) try tools.append(sink, position, initial);
        }
    }

    pub fn delta(tools: *Tools, sink: Sink, item_id: []const u8, part: []const u8) anyerror!void {
        const position = tools.by_item.get(item_id) orelse return error.InvalidProviderOutput;
        if (!tools.by_call.values()[position].done) try tools.append(sink, position, part);
    }

    fn append(tools: *Tools, sink: Sink, position: usize, part: []const u8) anyerror!void {
        const tool = &tools.by_call.values()[position];
        if (part.len > max_arguments - tool.fragments.items.len or part.len > max_pending_arguments - tools.pending_bytes)
            return error.InvalidProviderOutput;
        try tool.fragments.appendSlice(tools.allocator, part);
        tool.saw_fragment = true;
        tools.pending_bytes += part.len;
        try sink.receive(sink.context, .{ .@"tool-call-delta" = .{ .id = tools.by_call.keys()[position], .arguments = part } });
    }

    pub fn complete(tools: *Tools, sink: Sink, item_id: []const u8, call_id: ?[]const u8, final: ?[]const u8) anyerror!void {
        const position = tools.by_item.get(item_id) orelse tools.by_call.getIndex(call_id orelse "") orelse return;
        const tool = tools.by_call.values()[position];
        if (tool.done) return;
        try tools.emitEnd(sink, position, try validateArguments(tools.allocator, tool, final));
    }

    /// Validate the final Response's function output before emitting terminal events.
    /// Returned entries borrow fragments or the terminal frame and are valid until delivered.
    pub fn prepare(tools: *const Tools, scratch: Allocator, output: json.Json) route.ProtocolError![]?[]const u8 {
        if (tools.by_call.count() == 0) return &.{};
        const final = try scratch.alloc(?[]const u8, tools.by_call.count());
        @memset(final, null);
        if (output == .array) for (output.array.items) |item| {
            const kind = event.text(item, "type") orelse continue;
            if (!std.mem.eql(u8, kind, "function_call")) continue;
            const named = tools.by_call.getIndex(event.text(item, "call_id") orelse "");
            const addressed = tools.by_item.get(event.text(item, "id") orelse "");
            if (named != null and addressed != null and named.? != addressed.?) return error.InvalidProviderOutput;
            const position = named orelse addressed orelse continue;
            if (final[position] == null) final[position] = event.text(item, "arguments") orelse "";
        };
        for (tools.by_call.values(), final) |tool, *bytes| {
            if (tool.done) {
                bytes.* = null;
                continue;
            }
            if (bytes.* == null and !tool.saw_fragment) return error.InvalidProviderOutput;
            bytes.* = try validateArguments(tools.allocator, tool, bytes.*);
        }
        return final;
    }

    pub fn finish(tools: *Tools, sink: Sink, completed: ?[]const ?[]const u8) anyerror!void {
        for (tools.by_call.values(), 0..) |tool, position| {
            if (tool.done) continue;
            const bytes = if (completed) |final| final[position] orelse return error.InvalidProviderOutput else tool.fragments.items;
            try tools.emitEnd(sink, position, bytes);
        }
    }

    fn emitEnd(tools: *Tools, sink: Sink, position: usize, bytes: []const u8) anyerror!void {
        const tool = &tools.by_call.values()[position];
        try sink.receive(sink.context, .{ .@"tool-call-end" = .{ .id = tools.by_call.keys()[position], .arguments = bytes } });
        tools.pending_bytes -= tool.fragments.items.len;
        tool.fragments.deinit(tools.allocator);
        tool.* = .{ .done = true };
    }
};

pub fn validId(id: []const u8) bool {
    return id.len != 0 and id.len <= 4096 and std.mem.findScalar(u8, id, 0) == null;
}

fn validateArguments(allocator: Allocator, tool: Tool, final: ?[]const u8) route.ProtocolError![]const u8 {
    const raw = if (tool.saw_fragment) tool.fragments.items else final orelse "";
    const bytes = if (raw.len > 0) raw else "{}";
    var parsed = json.parse(allocator, bytes, .{ .max_frame = max_arguments, .max_depth = 64 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidProviderOutput,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidProviderOutput;
    return bytes;
}
