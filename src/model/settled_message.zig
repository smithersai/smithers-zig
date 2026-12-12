//! Projects normalized model events into one detached assistant message.
const std = @import("std");
const route = @import("route.zig");

const Allocator = std.mem.Allocator;
const Event = route.ModelEvent;
pub const Error = Allocator.Error || error{ResourceLimit};

pub const Part = union(enum) {
    text: struct { text: []const u8 },
    thinking: struct { text: []const u8, signature: ?[]const u8 },
    @"tool-call": struct { id: []const u8, name: []const u8, arguments: []const u8 },

    pub fn jsonStringify(part: Part, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("type");
        try writer.write(@tagName(part));
        switch (part) {
            inline else => |value| inline for (@typeInfo(@TypeOf(value)).@"struct".field_names) |field| {
                const member = @field(value, field);
                if (@typeInfo(@TypeOf(member)) == .optional) {
                    if (member) |present| {
                        try writer.objectField(field);
                        try writer.write(present);
                    }
                } else {
                    try writer.objectField(field);
                    try writer.write(member);
                }
            },
        }
        try writer.endObject();
    }
};

pub const AssistantMessage = struct {
    content: []const Part,
    stopReason: route.StopReason,
    responseId: ?[]const u8,
    itemIds: ?[]const []const u8,

    pub fn jsonStringify(message: AssistantMessage, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.beginObject();
        try writer.objectField("role");
        try writer.write("assistant");
        try writer.objectField("content");
        try writer.write(message.content);
        try writer.objectField("stopReason");
        try writer.write(message.stopReason);
        if (message.responseId) |id| {
            try writer.objectField("responseId");
            try writer.write(id);
        }
        if (message.itemIds) |items| {
            try writer.objectField("itemIds");
            try writer.write(items);
        }
        try writer.endObject();
    }
};

pub const Limits = struct {
    max_parts: usize = 1024,
    max_bytes: usize = 16 * 1024 * 1024,
    max_item_ids: usize = 1024,
};

pub const Result = struct {
    arena: std.heap.ArenaAllocator,
    message: AssistantMessage,
    usage: route.Usage,

    pub fn deinit(result: *Result) void {
        result.arena.deinit();
        result.* = undefined;
    }
};

pub fn settledMessage(allocator: Allocator, events: []const Event, limits: Limits) Error!Result {
    var memory: std.heap.ArenaAllocator = .init(allocator);
    errdefer memory.deinit();
    var builder: Builder = .{ .arena = memory.allocator(), .limits = limits };
    for (events) |event| {
        if (event == .retry) {
            _ = memory.reset(.free_all);
            builder = .{ .arena = memory.allocator(), .limits = limits };
            continue;
        }
        try builder.consume(event);
    }
    const projected = try builder.finish();
    return .{ .arena = memory, .message = projected, .usage = builder.usage };
}

const Kind = std.meta.Tag(Part);
const Draft = struct {
    kind: Kind,
    id: []const u8,
    auxiliary: ?[]const u8 = null,
    data: std.ArrayList(u8) = .empty,
};

const Builder = struct {
    arena: Allocator,
    limits: Limits,
    parts: std.ArrayList(Draft) = .empty,
    by_id: std.StringHashMapUnmanaged(usize) = .empty,
    bytes: usize = 0,
    usage: route.Usage = .{},
    stop: ?route.StopReason = null,
    response: ?[]const u8 = null,
    items: ?[]const []const u8 = null,

    fn consume(builder: *Builder, event: Event) Error!void {
        switch (event) {
            .@"text-start" => |part| _ = try builder.open(part.id, .text, null),
            .@"text-delta" => |part| try builder.append(try builder.open(part.id, .text, null), .text, part.text),
            .@"thinking-start" => |part| {
                const opened = try builder.open(part.id, .thinking, null);
                if (opened.kind == .thinking) {
                    if (part.signature) |signature| opened.auxiliary = try builder.copy(signature);
                }
            },
            .@"thinking-delta" => |part| try builder.append(try builder.open(part.id, .thinking, null), .thinking, part.text),
            .@"tool-call-start" => |part| _ = try builder.open(part.id, .@"tool-call", part.name),
            .@"tool-call-delta" => |part| try builder.append(try builder.open(part.id, .@"tool-call", "unknown"), .@"tool-call", part.arguments),
            .@"tool-call-end" => |part| {
                const offset = builder.by_id.get(part.id) orelse return;
                const arguments = part.arguments orelse return;
                const opened = &builder.parts.items[offset];
                if (opened.kind == .@"tool-call") {
                    opened.data.clearRetainingCapacity();
                    try builder.append(opened, .@"tool-call", arguments);
                }
            },
            .usage => |value| builder.usage = builder.usage.merge(value),
            .settle => |value| {
                if (builder.stop != null) return;
                builder.stop = value.stopReason;
                if (value.responseId) |id| builder.response = try builder.copy(id);
                if (value.itemIds) |items| {
                    if (items.len > builder.limits.max_item_ids) return error.ResourceLimit;
                    const copied = try builder.arena.alloc([]const u8, items.len);
                    for (items, copied) |item, *stored| stored.* = try builder.copy(item);
                    builder.items = copied;
                }
            },
            else => {},
        }
    }

    fn open(builder: *Builder, id: []const u8, kind: Kind, auxiliary: ?[]const u8) Error!*Draft {
        if (builder.by_id.get(id)) |existing| return &builder.parts.items[existing];
        if (builder.parts.items.len >= builder.limits.max_parts) return error.ResourceLimit;
        const key = try builder.copy(id);
        try builder.by_id.put(builder.arena, key, builder.parts.items.len);
        const entry = try builder.parts.addOne(builder.arena);
        entry.* = .{ .kind = kind, .id = key, .auxiliary = if (auxiliary) |text| try builder.copy(text) else null };
        return entry;
    }

    fn append(builder: *Builder, part: *Draft, kind: Kind, bytes: []const u8) Error!void {
        if (part.kind != kind) return;
        try builder.charge(bytes.len);
        try part.data.appendSlice(builder.arena, bytes);
    }

    fn copy(builder: *Builder, text: []const u8) Error![]const u8 {
        try builder.charge(text.len);
        return builder.arena.dupe(u8, text);
    }

    fn charge(builder: *Builder, bytes: usize) Error!void {
        if (bytes > builder.limits.max_bytes - builder.bytes) return error.ResourceLimit;
        builder.bytes += bytes;
    }

    fn finish(builder: *Builder) Error!AssistantMessage {
        const content = try builder.arena.alloc(Part, builder.parts.items.len);
        for (builder.parts.items, content) |item, *part| {
            part.* = switch (item.kind) {
                .text => .{ .text = .{ .text = item.data.items } },
                .thinking => .{ .thinking = .{ .text = item.data.items, .signature = item.auxiliary } },
                .@"tool-call" => .{ .@"tool-call" = .{ .id = item.id, .name = item.auxiliary.?, .arguments = item.data.items } },
            };
        }
        return .{
            .content = content,
            .stopReason = builder.stop orelse .aborted,
            .responseId = builder.response,
            .itemIds = builder.items,
        };
    }
};

test {
    _ = @import("settled_message_conformance.zig");
}
