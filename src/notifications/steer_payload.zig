//! Human steering data carried at a durable notification boundary.
const std = @import("std");
const json = @import("../rpc/json.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const Thinking = enum { none, minimal, low, medium, high, xhigh };

pub const SteerPayload = union(enum) {
    message: []const u8,
    seat: []const u8,
    thinking: Thinking,
    tools: []const []const u8,

    /// Returned text borrows the notification. The supplied arena owns a Tools list.
    pub fn decode(arena: Allocator, notification: model.Notification) Allocator.Error!?SteerPayload {
        if (notification.tag == .@"system-event") return null;
        const fields = json.object(notification.payload) catch return null;
        const kind = (json.optional(fields, "kind") catch return null) orelse "Message";
        if (eql(u8, kind, "Message")) return .{ .message = json.field(fields, "body") catch return null };
        if (eql(u8, kind, "Seat")) {
            const seat = json.field(fields, "seat") catch return null;
            if (seat.len == 0) return null;
            return .{ .seat = seat };
        }
        if (eql(u8, kind, "Thinking")) {
            const name = json.field(fields, "thinking") catch return null;
            return .{ .thinking = std.meta.stringToEnum(Thinking, name) orelse return null };
        }
        if (!eql(u8, kind, "Tools")) return null;
        const value = fields.get("toolNames") orelse return null;
        if (value != .array or value.array.items.len == 0) return null;
        for (value.array.items) |item| if (item != .string or item.string.len == 0) return null;
        const list = try arena.alloc([]const u8, value.array.items.len);
        for (list, value.array.items) |*name, item| name.* = item.string;
        return .{ .tools = list };
    }

    /// The supplied arena owns the detached JSON payload.
    pub fn encode(item: SteerPayload, arena: Allocator) model.Error!model.Json {
        var fields: std.json.ObjectMap = .{};
        const kind = switch (item) {
            .message => "Message",
            .seat => "Seat",
            .thinking => "Thinking",
            .tools => "Tools",
        };
        try fields.put(arena, "kind", .{ .string = kind });
        switch (item) {
            .message => |text| try fields.put(arena, "body", .{ .string = try arena.dupe(u8, text) }),
            .seat => |seat| {
                if (seat.len == 0) return error.NotificationInvalid;
                try fields.put(arena, "seat", .{ .string = try arena.dupe(u8, seat) });
            },
            .thinking => |level| try fields.put(arena, "thinking", .{ .string = @tagName(level) }),
            .tools => |names| {
                if (names.len == 0) return error.NotificationInvalid;
                var list = try std.json.Array.initCapacity(arena, names.len);
                for (names) |name| {
                    if (name.len == 0) return error.NotificationInvalid;
                    list.appendAssumeCapacity(.{ .string = try arena.dupe(u8, name) });
                }
                try fields.put(arena, "toolNames", .{ .array = list });
            },
        }
        return .{ .object = fields };
    }
};
