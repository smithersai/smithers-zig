//! Bounded FIFO with a reservation before expensive log snapshotting.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Queue = struct {
    mutex: std.Io.Mutex = .init,
    slots: []Slot,
    head: usize = 0,
    tail: usize = 0,
    size: usize = 0,

    const Slot = union(enum) { empty, pending, skipped, ready: []u8 };

    pub fn init(allocator: Allocator, capacity: usize) Allocator.Error!Queue {
        const slots = try allocator.alloc(Slot, capacity);
        @memset(slots, .empty);
        return .{ .slots = slots };
    }

    /// No active producer or drainer may outlive the queue.
    pub fn deinit(queue: Queue, allocator: Allocator) usize {
        var discarded: usize = 0;
        for (queue.slots) |slot| {
            if (slot == .ready) {
                discarded += 1;
                allocator.free(slot.ready);
            }
        }
        allocator.free(queue.slots);
        return discarded;
    }

    pub fn reserve(queue: *Queue, io: std.Io) ?usize {
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (queue.size == queue.slots.len) return null;
        const slot = queue.tail;
        queue.slots[slot] = .pending;
        queue.advance(&queue.tail);
        queue.size += 1;
        return slot;
    }

    pub fn finish(queue: *Queue, io: std.Io, slot: usize, bytes: ?[]u8) void {
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        queue.slots[slot] = if (bytes) |ready| .{ .ready = ready } else .skipped;
    }

    pub const Item = union(enum) { vacant, skipped, ready: []u8 };

    pub fn pop(queue: *Queue, io: std.Io) Item {
        queue.mutex.lockUncancelable(io);
        defer queue.mutex.unlock(io);
        if (queue.size == 0) return .vacant;
        const result: Item = switch (queue.slots[queue.head]) {
            .empty, .pending => return .vacant,
            .skipped => .skipped,
            .ready => |bytes| .{ .ready = bytes },
        };
        queue.slots[queue.head] = .empty;
        queue.advance(&queue.head);
        queue.size -= 1;
        return result;
    }

    fn advance(queue: *const Queue, index: *usize) void {
        index.* = if (index.* + 1 == queue.slots.len) 0 else index.* + 1;
    }
};
