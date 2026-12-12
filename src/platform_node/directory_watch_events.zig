//! Bounded admission for native Linux directory-change records.
const std = @import("std");
const builtin = @import("builtin");

const Allocator = std.mem.Allocator;
const linux = std.os.linux;
const header_bytes = @sizeOf(linux.inotify_event);
const order = builtin.cpu.arch.endian();
const change_flags: u32 = linux.IN.CREATE | linux.IN.DELETE | linux.IN.MOVE | linux.IN.MODIFY | linux.IN.ATTRIB | linux.IN.CLOSE_WRITE;
const loss_flags = linux.IN.DELETE_SELF | linux.IN.MOVE_SELF | linux.IN.UNMOUNT | linux.IN.IGNORED;

pub const Event = struct {
    pub const Kind = enum { create, update, remove };

    kind: Kind,
    path: []const u8,
};

pub const Loss = enum {
    overflow,
    invalidated,
    unsupported_name,
    malformed_batch,
    backend_failure,
    discarded_batch,
};

pub const Batch = struct {
    arena: std.heap.ArenaAllocator,
    events: []const Event,

    pub fn deinit(batch: *Batch) void {
        batch.arena.deinit();
        batch.* = undefined;
    }
};

pub const Result = union(enum) { pending, events: Batch, lost: Loss, closed };

pub fn decode(allocator: Allocator, data: []const u8, watch_id: i32) Allocator.Error!Result {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    var keep = false;
    defer if (!keep) arena.deinit();
    const scratch = arena.allocator();
    var events: std.ArrayList(Event) = .empty;
    var cursor: usize = 0;
    while (cursor < data.len) {
        const input = data[cursor..];
        if (input.len < header_bytes) return .{ .lost = .malformed_batch };
        const wd: i32 = @bitCast(std.mem.readInt(u32, input[0..4], order));
        const mask = std.mem.readInt(u32, input[4..8], order);
        const length = std.mem.readInt(u32, input[12..16], order);
        if (length > 256 or length > input.len - header_bytes or length % @alignOf(linux.inotify_event) != 0)
            return .{ .lost = .malformed_batch };
        cursor += header_bytes + length;
        if (mask & linux.IN.Q_OVERFLOW != 0) {
            if (wd != -1 or length != 0) return .{ .lost = .malformed_batch };
            return .{ .lost = .overflow };
        }
        if (wd != watch_id) return .{ .lost = .malformed_batch };
        if (mask & loss_flags != 0) return .{ .lost = .invalidated };
        if (mask & change_flags == 0 or mask & ~(change_flags | linux.IN.ISDIR) != 0) return .{ .lost = .malformed_batch };
        // A directory's own metadata may change without a relative path.
        if (length == 0) {
            if (mask & ~@as(u32, linux.IN.ATTRIB | linux.IN.ISDIR) != 0) return .{ .lost = .malformed_batch };
            continue;
        }
        const field = input[header_bytes..][0..length];
        const terminator = std.mem.findScalar(u8, field, 0) orelse return .{ .lost = .malformed_batch };
        if (!std.mem.allEqual(u8, field[terminator..], 0)) return .{ .lost = .malformed_batch };
        const name = field[0..terminator];
        if (name.len == 0 or std.mem.findScalar(u8, name, '/') != null or
            std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return .{ .lost = .malformed_batch };
        if (!std.unicode.utf8ValidateSlice(name)) return .{ .lost = .unsupported_name };
        const event: Event.Kind = if (mask & (linux.IN.DELETE | linux.IN.MOVED_FROM) != 0)
            .remove
        else if (mask & (linux.IN.CREATE | linux.IN.MOVED_TO) != 0)
            .create
        else
            .update;
        try events.append(scratch, .{ .kind = event, .path = try scratch.dupe(u8, name) });
    }
    if (events.items.len == 0) return .pending;
    keep = true;
    return .{ .events = .{ .arena = arena, .events = events.items } };
}
