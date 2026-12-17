const std = @import("std");

const Allocator = std.mem.Allocator;

/// Additional advisory locks held by a partitioned transaction. The root
/// lock lives until COMMIT or ROLLBACK and is borrowed from the write options.
pub const Locks = struct {
    root: ?[]const u8 = null,
    schema_depth: ?u32 = null,
    joined: std.ArrayList(Partition) = .empty,

    const Partition = struct { name: []const u8, depth: u32 };

    pub fn covers(locks: *const Locks, scope: ?[]const u8) bool {
        const root = locks.root orelse return true;
        if (locks.schema_depth != null) return true;
        const name = scope orelse return false;
        if (std.mem.eql(u8, name, root)) return true;
        for (locks.joined.items) |lock| if (std.mem.eql(u8, name, lock.name)) return true;
        return false;
    }

    pub fn prepare(locks: *Locks, allocator: Allocator, scope: ?[]const u8) Allocator.Error!?[]const u8 {
        const name = scope orelse return null;
        try locks.joined.ensureUnusedCapacity(allocator, 1);
        return try allocator.dupe(u8, name);
    }

    /// Called after the driver acquires the new scope and releases its guard.
    /// The lock's name, if present, comes from prepare and transfers here.
    pub fn acquire(locks: *Locks, name: ?[]const u8, depth: u32) void {
        if (name) |owned| {
            locks.joined.appendAssumeCapacity(.{ .name = owned, .depth = depth });
        } else {
            locks.schema_depth = depth;
        }
    }

    pub fn release(locks: *Locks, depth: u32) void {
        if (locks.schema_depth == depth) locks.schema_depth = depth - 1;
        var index = locks.joined.items.len;
        while (index > 0 and locks.joined.items[index - 1].depth == depth) {
            index -= 1;
            locks.joined.items[index].depth -= 1;
        }
    }

    pub fn rollback(locks: *Locks, allocator: Allocator, depth: u32) void {
        if (locks.schema_depth == depth) locks.schema_depth = null;
        while (locks.joined.items.len > 0 and locks.joined.items[locks.joined.items.len - 1].depth == depth) {
            const lock = locks.joined.pop().?;
            allocator.free(lock.name);
        }
    }

    pub fn deinit(locks: *Locks, allocator: Allocator) void {
        for (locks.joined.items) |lock| allocator.free(lock.name);
        locks.joined.deinit(allocator);
    }
};
