//! One ordinal sequence shared by the nested blocks of an Action.retry call.
const std = @import("std");
const identity = @import("step_identity.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_safe_integer = (1 << 53) - 1;
const Cursor = std.StringHashMapUnmanaged(usize);
const Pins = std.StringHashMapUnmanaged(std.ArrayList(u64));
pub const Error = identity.IdentityError;

/// A sequence owns pinned values until every retry block has closed.
/// Its counter is injected by the engine and must not reenter the sequence.
pub const Sequence = struct {
    allocator: Allocator,
    io: Io,
    counter: identity.Ordinals,
    mutex: Io.Mutex = .init,
    values: Pins = .empty,
    blocks: usize = 0,
    root_started: bool = false,

    pub fn init(allocator: Allocator, io: Io, counter: identity.Ordinals) Sequence {
        return .{ .allocator = allocator, .io = io, .counter = counter };
    }

    /// Join callers and finish all blocks before releasing the sequence.
    pub fn deinit(sequence: *Sequence) error{InvalidIdentity}!void {
        sequence.mutex.lockUncancelable(sequence.io);
        if (sequence.blocks != 0) {
            sequence.mutex.unlock(sequence.io);
            return error.InvalidIdentity;
        }
        var entries = sequence.values.iterator();
        while (entries.next()) |entry| {
            sequence.allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit(sequence.allocator);
        }
        sequence.values.deinit(sequence.allocator);
        sequence.mutex.unlock(sequence.io);
        sequence.* = undefined;
    }

    fn getPins(sequence: *Sequence, scope: []const u8) Allocator.Error!Pins.Entry {
        const allocator = sequence.allocator;
        if (sequence.values.getEntry(scope)) |entry| return entry;
        const owned = try allocator.dupe(u8, scope);
        errdefer allocator.free(owned);
        const entry = try sequence.values.getOrPut(allocator, owned);
        entry.value_ptr.* = .empty;
        return .{ .key_ptr = entry.key_ptr, .value_ptr = entry.value_ptr };
    }
};

/// Each block owns its entry snapshot and current cursor view. A child delays
/// its cursor changes until finish, while the pinned sequence is shared.
pub const OrdinalSlot = struct {
    sequence: *Sequence,
    parent: ?*OrdinalSlot,
    entry: Cursor = .empty,
    cursors: Cursor = .empty,
    children: usize = 0,
    attempt: u64 = 0,
    open: bool = true,

    /// Keep the slot address stable until all of its children finish.
    pub fn init(sequence: *Sequence, parent: ?*OrdinalSlot) Error!OrdinalSlot {
        sequence.mutex.lockUncancelable(sequence.io);
        defer sequence.mutex.unlock(sequence.io);
        if (sequence.blocks == std.math.maxInt(usize)) return error.InvalidIdentity;
        var slot: OrdinalSlot = .{ .sequence = sequence, .parent = parent };
        const allocator = sequence.allocator;
        errdefer slot.entry.deinit(allocator);
        errdefer slot.cursors.deinit(allocator);
        if (parent) |enclosing| {
            if (enclosing.sequence != sequence or !enclosing.open or enclosing.attempt == 0 or enclosing.children == std.math.maxInt(usize))
                return error.InvalidIdentity;
            var entries = enclosing.cursors.iterator();
            const length = enclosing.cursors.count();
            try slot.entry.ensureTotalCapacity(allocator, length);
            try slot.cursors.ensureTotalCapacity(allocator, length);
            while (entries.next()) |entry| slot.entry.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
            enclosing.children += 1;
        } else {
            if (sequence.root_started) return error.InvalidIdentity;
            sequence.root_started = true;
        }
        sequence.blocks += 1;
        return slot;
    }

    pub fn beginAttempt(slot: *OrdinalSlot) error{InvalidIdentity}!u64 {
        const sequence = slot.sequence;
        sequence.mutex.lockUncancelable(sequence.io);
        defer sequence.mutex.unlock(sequence.io);
        if (!slot.open or slot.children != 0 or slot.attempt == max_safe_integer) return error.InvalidIdentity;
        slot.cursors.clearRetainingCapacity();
        var entries = slot.entry.iterator();
        while (entries.next()) |entry| slot.cursors.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
        slot.attempt += 1;
        return slot.attempt;
    }

    /// Folds progress into the current enclosing view without rewinding a
    /// sibling that already finished. Capacity is reserved during allocation.
    pub fn finish(slot: *OrdinalSlot) error{InvalidIdentity}!void {
        const sequence = slot.sequence;
        sequence.mutex.lockUncancelable(sequence.io);
        defer sequence.mutex.unlock(sequence.io);
        if (!slot.open or slot.children != 0) return error.InvalidIdentity;
        if (slot.parent) |parent| {
            var entries = slot.cursors.iterator();
            while (entries.next()) |entry| {
                const at = parent.cursors.getPtr(entry.key_ptr.*) orelse return error.InvalidIdentity;
                at.* = @max(at.*, entry.value_ptr.*);
            }
            parent.children -= 1;
        }
        sequence.blocks -= 1;
        slot.entry.deinit(sequence.allocator);
        slot.cursors.deinit(sequence.allocator);
        slot.open = false;
    }

    pub fn ordinals(slot: *OrdinalSlot) identity.Ordinals {
        return .{ .context = slot, .next = next };
    }

    pub fn nextOrdinal(slot: *OrdinalSlot, allocator: Allocator, scope: []const u8) Error!u64 {
        const sequence = slot.sequence;
        sequence.mutex.lockUncancelable(sequence.io);
        defer sequence.mutex.unlock(sequence.io);
        if (!slot.open or slot.attempt == 0 or scope.len == 0) return error.InvalidIdentity;
        const pins = try sequence.getPins(scope);
        const name = pins.key_ptr.*;
        // Reserve every cursor position before invoking the external counter.
        // A zero cursor has the same meaning as an unrecorded scope.
        var current: ?*OrdinalSlot = slot;
        while (current) |block| : (current = block.parent) {
            const cursor = try block.cursors.getOrPut(sequence.allocator, name);
            if (!cursor.found_existing) cursor.value_ptr.* = 0;
        }
        const cursor = slot.cursors.getPtr(name) orelse return error.InvalidIdentity;
        const index = cursor.*;
        const values = pins.value_ptr;
        if (index > values.items.len) return error.InvalidIdentity;
        const ordinal = if (index < values.items.len) values.items[index] else opened: {
            try values.ensureUnusedCapacity(sequence.allocator, 1);
            const value = try sequence.counter.next(sequence.counter.context, allocator, name);
            if (value > max_safe_integer) return error.InvalidIdentity;
            values.appendAssumeCapacity(value);
            break :opened value;
        };
        cursor.* = index + 1;
        return ordinal;
    }

    fn next(pointer: ?*anyopaque, allocator: Allocator, scope: []const u8) Error!u64 {
        const slot: *OrdinalSlot = @ptrCast(@alignCast(pointer orelse return error.InvalidIdentity));
        return slot.nextOrdinal(allocator, scope);
    }
};

test {
    _ = @import("action_ordinals_conformance.zig");
}
