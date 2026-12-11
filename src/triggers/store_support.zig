//! Trigger storage errors and result lifetimes at the writer boundary.
const std = @import("std");
const common = @import("common.zig");
const Allocator = std.mem.Allocator;

pub fn mapError(err: anyerror) common.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        else => error.Store,
    };
}

pub fn State(comptime db: type) type {
    return struct {
        refusal: ?common.Error = null,
        const Self = @This();

        pub fn reject(state: *Self, err: common.Error) db.DatabaseError {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.Canceled => error.Canceled,
                else => blk: {
                    state.refusal = err;
                    break :blk error.Constraint;
                },
            };
        }

        pub fn write(state: *Self, writer: *db.DurableWriter, body: db.Body) common.Error!void {
            writer.write(body) catch |err| {
                if (err == error.Constraint) if (state.refusal) |refusal| return refusal;
                return mapError(err);
            };
        }
    };
}

pub fn makeArena(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

pub fn freeArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

pub fn validId(value: []const u8) bool {
    return value.len > 0 and std.unicode.utf8ValidateSlice(value);
}
