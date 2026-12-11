//! Owns temporary buffers that can contain credentials or encoded echoes.
const std = @import("std");

pub const Buffers = struct {
    allocator: std.mem.Allocator,
    allocated: std.ArrayList([]u8) = .empty,

    pub fn init(allocator: std.mem.Allocator) Buffers {
        return .{ .allocator = allocator };
    }

    pub fn alloc(buffers: *Buffers, length: usize) std.mem.Allocator.Error![]u8 {
        const bytes = try buffers.allocator.alloc(u8, length);
        errdefer buffers.allocator.free(bytes);
        try buffers.allocated.append(buffers.allocator, bytes);
        return bytes;
    }

    pub fn dupe(buffers: *Buffers, text: []const u8) std.mem.Allocator.Error![]u8 {
        const bytes = try buffers.alloc(text.len);
        @memcpy(bytes, text);
        return bytes;
    }

    pub fn deinit(buffers: *Buffers) void {
        for (buffers.allocated.items) |bytes| {
            std.crypto.secureZero(u8, bytes);
            buffers.allocator.free(bytes);
        }
        buffers.allocated.deinit(buffers.allocator);
    }
};
