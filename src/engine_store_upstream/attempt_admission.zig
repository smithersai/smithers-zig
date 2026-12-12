//! Process-local admission for an exact run and step key.
const std = @import("std");
const keys = @import("../keys.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || Io.Cancelable || error{AttemptAdmissionBusy};

pub const Gate = struct {
    allocator: Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    released: Io.Condition = .init,
    active: std.StringHashMapUnmanaged(void) = .empty,
    waiting: u16 = 0,

    pub fn init(allocator: Allocator, io: Io) Gate {
        return .{ .allocator = allocator, .io = io };
    }

    /// The host stops new work and joins all admission callers first.
    pub fn deinit(gate: *Gate) Error!void {
        gate.mutex.lockUncancelable(gate.io);
        defer gate.mutex.unlock(gate.io);
        if (gate.active.count() != 0 or gate.waiting != 0) return error.AttemptAdmissionBusy;
        gate.active.deinit(gate.allocator);
    }

    pub fn acquire(gate: *Gate, allocator: Allocator, run: []const u8, key: keys.StoredKey) Error!Lease {
        const address = try encodeAddress(allocator, run, key);
        errdefer allocator.free(address);
        try gate.mutex.lock(gate.io);
        defer gate.mutex.unlock(gate.io);
        while (gate.active.contains(address)) {
            if (gate.waiting == std.math.maxInt(u16) - 1) return error.AttemptAdmissionBusy;
            gate.waiting += 1;
            defer gate.waiting -= 1;
            try gate.released.wait(gate.io, &gate.mutex);
        }
        try gate.io.checkCancel();
        try gate.active.put(gate.allocator, address, {});
        return .{ .gate = gate, .allocator = allocator, .address = address };
    }
};

pub const Lease = struct {
    gate: *Gate,
    allocator: Allocator,
    address: []const u8,
    active: bool = true,

    /// The caller borrows the live lease while its acquiring scope owns it.
    pub fn matches(lease: *const Lease, allocator: Allocator, gate: *Gate, run: []const u8, key: keys.StoredKey) (Allocator.Error || Io.Cancelable)!bool {
        if (!lease.active or lease.gate != gate) return false;
        const address = try encodeAddress(allocator, run, key);
        defer allocator.free(address);
        try gate.mutex.lock(gate.io);
        defer gate.mutex.unlock(gate.io);
        const held = gate.active.getKey(address) orelse return false;
        return held.ptr == lease.address.ptr and held.len == lease.address.len;
    }

    pub fn release(lease: *Lease) void {
        if (!lease.active) return;
        const gate = lease.gate;
        {
            gate.mutex.lockUncancelable(gate.io);
            defer gate.mutex.unlock(gate.io);
            _ = gate.active.remove(lease.address);
            gate.released.broadcast(gate.io);
        }
        lease.allocator.free(lease.address);
        lease.active = false;
    }
};

fn encodeAddress(allocator: Allocator, run: []const u8, key: keys.StoredKey) Allocator.Error![]u8 {
    const encoded = key.text();
    return std.json.Stringify.valueAlloc(allocator, .{ run, @as([]const u8, &encoded) }, .{});
}
