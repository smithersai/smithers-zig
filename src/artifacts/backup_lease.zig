//! The marker that keeps every sweep away from blobs that a running backup may
//! still copy. Publication stays free. TypeScript sweeps honor the same marker.
const std = @import("std");
const contract = @import("store.zig");
const file_lease = @import("file_lease.zig");
const locks = @import("locks.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;

pub const marker_name = ".backup-lease";
const gate_name = ".backup-lease-gate";
const heartbeat_every_ms = 10_000;
const stale_after_ms = 60_000;
const acquire_within_ms = 120_000;
const retry_every_ms = 25;
/// A holder stops trusting its marker before a sweep may judge it stale.
const protected_for_ms = 50_000;

pub const Error = Allocator.Error || file_lease.Error;

/// Waits up to two minutes for another backup to finish.
pub fn acquire(allocator: Allocator, runtime: contract.Runtime, objects: Dir, clock: file_lease.Clock) Error!*Held {
    const entered = clock.awake(runtime.io);
    while (true) {
        if (try tryAcquire(allocator, runtime, objects, clock)) |held| return held;
        const left = acquire_within_ms - (clock.awake(runtime.io) - entered);
        if (left <= 0) return error.LeaseTimeout;
        try clock.sleep(runtime.io, @min(left, retry_every_ms));
    }
}

/// Null means that another backup holds the marker. `objects` must stay open
/// until the lease is released.
pub fn tryAcquire(allocator: Allocator, runtime: contract.Runtime, objects: Dir, clock: file_lease.Clock) Error!?*Held {
    const io = runtime.io;
    const held = try allocator.create(Held);
    errdefer allocator.destroy(held);
    held.* = .{
        .allocator = allocator,
        .runtime = runtime,
        .objects = objects,
        .clock = clock,
        .owner = .mint(io, clock.wall(io)),
    };
    if (!try held.mark()) {
        allocator.destroy(held);
        return null;
    }
    // The caller's deadline bounds acquisition, not the upkeep of the lease.
    held.runtime.timeout = .none;
    errdefer held.unmark();
    // The marker ages while the gate is released, so check before promising anything.
    try held.check();
    try held.beating.concurrent(io, Held.heartbeat, .{held});
    return held;
}

/// Runs `function` under the lease, and cancels it once the protection ends.
pub fn withLease(
    allocator: Allocator,
    runtime: contract.Runtime,
    objects: Dir,
    clock: file_lease.Clock,
    function: anytype,
    args: std.meta.ArgsTuple(@TypeOf(function)),
) Result(@TypeOf(function), void) {
    const held = try acquire(allocator, runtime, objects, clock);
    defer held.release();
    try held.beating.concurrent(runtime.io, Held.watch, .{held});
    return held.protection.run(runtime.io, function, args);
}

/// Runs one deletion only while no backup lease is live. The marker check and
/// the deletion share the gate, so no backup can start between them. False means
/// that a backup deliberately fenced the deletion.
pub fn unlessActive(
    runtime: contract.Runtime,
    objects: Dir,
    clock: file_lease.Clock,
    function: anytype,
    args: std.meta.ArgsTuple(@TypeOf(function)),
) Result(@TypeOf(function), bool) {
    var gate: locks.Lock = undefined;
    try gate.acquire(runtime, objects, gate_name, clock);
    const ran = guarded(&gate, runtime, objects, clock, function, args);
    const released = gate.release();
    const result = try ran;
    try released;
    return result;
}

fn guarded(
    gate: *locks.Lock,
    runtime: contract.Runtime,
    objects: Dir,
    clock: file_lease.Clock,
    function: anytype,
    args: std.meta.ArgsTuple(@TypeOf(function)),
) Result(@TypeOf(function), bool) {
    if (try active(runtime, objects, clock)) return false;
    try gate.lease.protection.run(runtime.io, function, args);
    return true;
}

fn Result(comptime Function: type, comptime Payload: type) type {
    return (Error || @typeInfo(@typeInfo(Function).@"fn".return_type.?).error_union.error_set)!Payload;
}

/// Call this while holding the gate. A stale marker belongs to a crashed backup
/// and is removed here.
fn active(runtime: contract.Runtime, objects: Dir, clock: file_lease.Clock) Error!bool {
    const observer = locks.observe(&runtime);
    const modified = (file_lease.modifiedMs(runtime.io, objects, marker_name) catch |err|
        return file_lease.refusal(observer, err)) orelse return false;
    if (clock.wall(runtime.io) - modified <= stale_after_ms) return true;
    objects.deleteFile(runtime.io, marker_name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return file_lease.refusal(observer, err),
    };
    return false;
}

pub const Held = struct {
    allocator: Allocator,
    runtime: contract.Runtime,
    objects: Dir,
    clock: file_lease.Clock,
    owner: file_lease.Token,
    protected_until: std.atomic.Value(i64) = .init(0),
    protection: file_lease.Protection = .{},
    beating: Io.Group = .init,

    /// Fails once a sweep may have run. The holder must then discard its copy.
    pub fn check(held: *Held) file_lease.Loss!void {
        if (held.remaining() <= 0) held.expire();
        return held.protection.check();
    }

    pub fn release(held: *Held) void {
        const allocator = held.allocator;
        const io = held.runtime.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        held.beating.cancel(io);
        held.unmark();
        allocator.destroy(held);
    }

    fn remaining(held: *const Held) i64 {
        return held.protected_until.load(.acquire) - held.clock.wall(held.runtime.io);
    }

    fn expire(held: *Held) void {
        held.end(error.LeaseExpired);
    }

    fn end(held: *Held, loss: file_lease.Loss) void {
        if (held.protection.fail(held.runtime.io, loss)) held.runtime.report(.lease_lost, loss);
    }

    fn mark(held: *Held) Error!bool {
        const runtime = held.runtime;
        var gate: locks.Lock = undefined;
        try gate.acquire(runtime, held.objects, gate_name, held.clock);
        const marked = held.create();
        const released = gate.release();
        if (!try marked) {
            try released;
            return false;
        }
        released catch |err| {
            held.unmark();
            return err;
        };
        return true;
    }

    fn create(held: *Held) Error!bool {
        const io = held.runtime.io;
        if (try active(held.runtime, held.objects, held.clock)) return false;
        const started = held.clock.wall(io);
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const created = file_lease.createOwner(io, held.objects, marker_name, held.owner.text()) catch |err|
            return file_lease.refusal(locks.observe(&held.runtime), err);
        if (created) held.protected_until.store(started + protected_for_ms, .release);
        return created;
    }

    /// A lapsed marker was already removed by whoever noticed it. Any refusal
    /// leaves the marker to go stale and does not fail the finished backup.
    fn unmark(held: *Held) void {
        const io = held.runtime.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        held.remove() catch |err| held.runtime.report(.cleanup_failed, err);
    }

    fn remove(held: *Held) !void {
        var gate: locks.Lock = undefined;
        try gate.acquire(held.runtime, held.objects, gate_name, held.clock);
        const removed = held.removeOwned();
        const released = gate.release();
        try removed;
        try released;
    }

    fn removeOwned(held: *Held) !void {
        const io = held.runtime.io;
        const owned = try file_lease.holdsOwner(io, held.objects, marker_name, &held.owner) orelse return;
        if (owned) try held.objects.deleteFile(io, marker_name);
    }

    fn heartbeat(held: *Held) Io.Cancelable!void {
        while (true) {
            try held.clock.sleep(held.runtime.io, heartbeat_every_ms);
            held.beat() catch |err| {
                // A refusal means that further protection cannot be established.
                if (file_lease.refusal(locks.observe(&held.runtime), err) == error.Canceled) return error.Canceled;
                return held.end(error.LeaseLost);
            };
        }
    }

    fn beat(held: *Held) !void {
        var gate: locks.Lock = undefined;
        try gate.acquire(held.runtime, held.objects, gate_name, held.clock);
        const refreshed = held.refresh();
        // Stop the copy before waiting for the gate's own cleanup.
        refreshed catch |err| if (err != error.Canceled) held.end(error.LeaseLost);
        const released = gate.release();
        try refreshed;
        try released;
    }

    fn refresh(held: *Held) !void {
        const io = held.runtime.io;
        const owned = try file_lease.holdsOwner(io, held.objects, marker_name, &held.owner) orelse false;
        if (!owned) return error.LeaseLost;
        const file = try held.objects.openFile(io, marker_name, .{
            .mode = .read_write,
            .follow_symlinks = false,
            .allow_directory = false,
        });
        defer file.close(io);
        const now = held.clock.wall(io);
        try file_lease.stamp(io, file, now);
        held.protected_until.store(now + protected_for_ms, .release);
    }

    fn watch(held: *Held) Io.Cancelable!void {
        while (true) {
            const left = held.remaining();
            if (left <= 0) return held.expire();
            try held.clock.sleep(held.runtime.io, left);
        }
    }
};
