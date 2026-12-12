//! Bounded text projection of the pinned model event fold.
const std = @import("std");
const route = @import("route.zig");

const Allocator = std.mem.Allocator;
const Event = route.ModelEvent;
const Settlement = @FieldType(Event, "settle");

pub const Capture = struct {
    arena: Allocator,
    max_bytes: usize,
    max_parts: usize = 1024,
    blocks: std.StringArrayHashMapUnmanaged(?std.ArrayList(u8)) = .empty,
    bytes: usize = 0,
    settlement: ?Settlement = null,
    saw_tool: bool = false,
    excess: bool = false,
    usage: route.Usage = .{},

    pub fn sink(capture: *Capture) route.EventSink {
        return .{ .context = capture, .receive = receive };
    }

    fn receive(pointer: ?*anyopaque, event: Event) anyerror!void {
        const capture: *Capture = @ptrCast(@alignCast(pointer.?));
        switch (event) {
            .@"text-start" => |part| _ = try capture.open(part.id, true),
            .@"text-delta" => |part| {
                const block = (try capture.open(part.id, true)) orelse return;
                if (block.*) |*present| {
                    if (part.text.len > capture.max_bytes - capture.bytes) {
                        capture.excess = true;
                        return;
                    }
                    try present.appendSlice(capture.arena, part.text);
                    capture.bytes += part.text.len;
                }
            },
            inline .@"thinking-start", .@"thinking-delta" => |part| _ = try capture.open(part.id, false),
            inline .@"tool-call-start", .@"tool-call-delta" => |part| {
                capture.saw_tool = true;
                _ = try capture.open(part.id, false);
            },
            .usage => |value| capture.usage = capture.usage.merge(value),
            .settle => |value| {
                if (capture.settlement != null) return;
                capture.settlement = .{
                    .stopReason = value.stopReason,
                    .responseId = try capture.copy(value.responseId),
                    .servedTier = try capture.copy(value.servedTier),
                };
            },
            else => {},
        }
    }

    fn copy(capture: *Capture, maybe: ?[]const u8) Allocator.Error!?[]const u8 {
        const value = maybe orelse return null;
        if (value.len > 4096) {
            capture.excess = true;
            return null;
        }
        return try capture.arena.dupe(u8, value);
    }

    fn open(capture: *Capture, id: []const u8, is_text: bool) Allocator.Error!?*?std.ArrayList(u8) {
        if (capture.excess) return null;
        if (capture.blocks.getPtr(id)) |known| return known;
        if (capture.blocks.count() >= capture.max_parts or id.len > 4096) {
            capture.excess = true;
            return null;
        }
        const entry = try capture.blocks.getOrPut(capture.arena, try capture.arena.dupe(u8, id));
        entry.value_ptr.* = if (is_text) .empty else null;
        return entry.value_ptr;
    }

    /// Joins text blocks in first-seen order even when deltas interleave.
    pub fn text(capture: *const Capture, separator: []const u8) Allocator.Error![]u8 {
        var joined: std.ArrayList(u8) = .empty;
        defer joined.deinit(capture.arena);
        var first = true;
        for (capture.blocks.values()) |maybe| {
            const block = maybe orelse continue;
            if (!first) try joined.appendSlice(capture.arena, separator);
            try joined.appendSlice(capture.arena, block.items);
            first = false;
        }
        return joined.toOwnedSlice(capture.arena);
    }
};
