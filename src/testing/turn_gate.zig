//! Keyed, sticky model turn barriers from Smithers testing/TurnGate.ts.
const std = @import("std");
const model = @import("../model/route.zig");
const failure = @import("../model/failure.zig");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    TurnGateClosed,
    TurnKeyTooLong,
    TooManyHeldTurns,
    TooManyReleasedKeys,
};

const Waiter = struct {
    node: std.DoublyLinkedList.Node = .{},
    event: std.Io.Event = .unset,
    key: []const u8,
    state: enum { waiting, released, closed } = .waiting,
};

pub const HeldTurns = struct {
    allocator: Allocator,
    keys: []const []const u8,

    pub fn deinit(turns: *HeldTurns) void {
        for (turns.keys) |key| turns.allocator.free(key);
        turns.allocator.free(turns.keys);
        turns.* = undefined;
    }
};

/// Holds a turn until its key is released. The structure must remain at a
/// stable address while in use. Close and join callers before deinit.
pub const TurnGate = struct {
    allocator: Allocator,
    io: std.Io,
    limits: Limits,
    mutex: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    waiting: std.DoublyLinkedList = .{},
    held_count: usize = 0,
    released: std.StringHashMapUnmanaged(void) = .empty,
    closed: bool = false,

    pub const Limits = struct {
        max_key_bytes: usize = 4096,
        max_held: usize = 1024,
        max_released: u32 = 4096,
    };

    pub fn init(allocator: Allocator, io: std.Io, limits: Limits) TurnGate {
        return .{ .allocator = allocator, .io = io, .limits = limits };
    }

    pub fn hold(gate: *TurnGate, key: []const u8) Error!void {
        if (key.len > gate.limits.max_key_bytes) return error.TurnKeyTooLong;
        var waiter: Waiter = .{ .key = key };
        {
            try gate.mutex.lock(gate.io);
            defer gate.mutex.unlock(gate.io);
            if (gate.closed) return error.TurnGateClosed;
            if (gate.released.contains(key)) return;
            if (gate.held_count >= gate.limits.max_held) return error.TooManyHeldTurns;
            gate.waiting.append(&waiter.node);
            gate.held_count += 1;
            gate.changed.broadcast(gate.io);
        }
        defer {
            gate.mutex.lockUncancelable(gate.io);
            defer gate.mutex.unlock(gate.io);
            if (waiter.state == .waiting) {
                gate.unlink(&waiter);
                gate.changed.broadcast(gate.io);
            }
        }
        try waiter.event.wait(gate.io);
        if (waiter.state == .closed) return error.TurnGateClosed;
    }

    /// Releases all held turns on the key and admits arrivals on the key later.
    /// If allocating the sticky key fails, the waiters remain held.
    pub fn release(gate: *TurnGate, key: []const u8) Error!void {
        if (key.len > gate.limits.max_key_bytes) return error.TurnKeyTooLong;
        try gate.mutex.lock(gate.io);
        defer gate.mutex.unlock(gate.io);
        if (gate.closed) return error.TurnGateClosed;
        if (gate.released.contains(key)) return;
        if (gate.released.count() >= gate.limits.max_released) return error.TooManyReleasedKeys;
        const owned = try gate.allocator.dupe(u8, key);
        errdefer gate.allocator.free(owned);
        try gate.released.put(gate.allocator, owned, {});

        var cursor = gate.waiting.first;
        while (cursor) |node| {
            cursor = node.next;
            const waiter = fromNode(node);
            if (!std.mem.eql(u8, waiter.key, key)) continue;
            gate.unlink(waiter);
            waiter.state = .released;
            waiter.event.set(gate.io);
        }
        gate.changed.broadcast(gate.io);
    }

    /// Return an owned snapshot in arrival order, including duplicate keys.
    pub fn held(gate: *TurnGate, allocator: Allocator) Error!HeldTurns {
        try gate.mutex.lock(gate.io);
        defer gate.mutex.unlock(gate.io);
        const keys = try allocator.alloc([]const u8, gate.held_count);
        var count: usize = 0;
        errdefer {
            for (keys[0..count]) |key| allocator.free(key);
            allocator.free(keys);
        }
        var cursor = gate.waiting.first;
        while (cursor) |node| : (cursor = node.next) {
            keys[count] = try allocator.dupe(u8, fromNode(node).key);
            count += 1;
        }
        return .{ .allocator = allocator, .keys = keys };
    }

    pub fn waitForHeld(gate: *TurnGate, count: usize) Error!void {
        if (count > gate.limits.max_held) return error.TooManyHeldTurns;
        try gate.mutex.lock(gate.io);
        defer gate.mutex.unlock(gate.io);
        while (!gate.closed and gate.held_count < count) {
            try gate.changed.wait(gate.io, &gate.mutex);
        }
        if (gate.closed) return error.TurnGateClosed;
    }

    pub fn close(gate: *TurnGate) void {
        gate.mutex.lockUncancelable(gate.io);
        defer gate.mutex.unlock(gate.io);
        gate.closed = true;
        while (gate.waiting.first) |node| {
            const waiter = fromNode(node);
            gate.unlink(waiter);
            waiter.state = .closed;
            waiter.event.set(gate.io);
        }
        gate.changed.broadcast(gate.io);
    }

    pub fn deinit(gate: *TurnGate) void {
        gate.close();
        var keys = gate.released.keyIterator();
        while (keys.next()) |key| gate.allocator.free(key.*);
        gate.released.deinit(gate.allocator);
        gate.* = undefined;
    }

    fn unlink(gate: *TurnGate, waiter: *Waiter) void {
        gate.waiting.remove(&waiter.node);
        gate.held_count -= 1;
    }

    fn fromNode(node: *std.DoublyLinkedList.Node) *Waiter {
        return @fieldParentPtr("node", node);
    }
};

pub const KeySelector = struct {
    context: ?*anyopaque,
    /// The returned key remains valid for the lifetime of this stream call.
    key: *const fn (?*anyopaque, std.json.Value) ?[]const u8,
};

pub const GatedModel = struct {
    gate: *TurnGate,
    inner: model.Model,
    select: KeySelector,

    pub fn service(wrapper: *GatedModel) model.Model {
        return .{ .context = wrapper, .provider_name = wrapper.inner.provider_name, .stream = stream };
    }

    fn stream(context: ?*anyopaque, allocator: Allocator, io: std.Io, request: std.json.Value, sink: model.EventSink, liveness: ?model.Liveness) anyerror!?failure.ModelError {
        const wrapper: *GatedModel = @ptrCast(@alignCast(context.?));
        if (wrapper.select.key(wrapper.select.context, request)) |key| try wrapper.gate.hold(key);
        return wrapper.inner.stream(wrapper.inner.context, allocator, io, request, sink, liveness);
    }
};
