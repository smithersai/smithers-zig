//! Ordered worker steering with boundary replay and an injected answers port.
const std = @import("std");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;

pub const Answer = struct {
    context: ?*anyopaque = null,
    ask: *const fn (?*anyopaque, Allocator, std.Io, []const u8) Error![]const u8,
};

pub const Limits = struct {
    max_bytes: usize = 4 * 1024 * 1024,
    max_items: usize = 4096,
    max_boundaries: usize = 4096,
};

pub const Queue = struct {
    allocator: Allocator,
    memory: std.heap.ArenaAllocator,
    clock: model.Clock,
    answer: ?Answer,
    limits: Limits,
    gate: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    pending: std.ArrayList(Item) = .empty,
    receipts: std.StringHashMapUnmanaged([]const []const u8) = .empty,
    accepted_bytes: usize = 0,
    accepted_items: usize = 0,
    hijacked: bool = false,
    draining: bool = false,
    waiting: bool = false,
    permit: ?bool = null,
    ready: usize = 0,
    driven: bool = false,

    const Item = struct { text: []const u8, at: i64, followup: bool };

    pub fn init(allocator: Allocator, clock: model.Clock, answer: ?Answer, limits: Limits) Queue {
        return .{ .allocator = allocator, .memory = .init(allocator), .clock = clock, .answer = answer, .limits = limits };
    }

    /// All producers and the host's one boundary reader must be joined before deinit.
    pub fn deinit(queue: *Queue) void {
        queue.memory.deinit();
        queue.* = undefined;
    }

    pub fn source(queue: *Queue) model.BoundarySource {
        return .{ .context = queue, .drain_fn = drain };
    }

    pub fn steer(queue: *Queue, io: std.Io, text: []const u8) Error!void {
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        try queue.enqueue(io, text, false);
    }

    pub fn followup(queue: *Queue, io: std.Io, text: []const u8) Error!void {
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        try queue.enqueue(io, text, true);
    }

    pub fn hijack(queue: *Queue, io: std.Io) Error!void {
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        queue.hijacked = true;
        queue.ready = 0;
    }

    pub fn release(queue: *Queue, io: std.Io) Error!void {
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        queue.hijacked = false;
        queue.ready = 0;
        if (queue.waiting and queue.permit == null) {
            queue.permit = false;
            queue.changed.signal(io);
        }
    }

    pub fn drive(queue: *Queue, io: std.Io, text: []const u8) Error!bool {
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        const waiting = queue.waiting and queue.permit == null;
        const blank = std.mem.trim(u8, text, " \t\r\n").len == 0;
        if (blank and !waiting) return false;
        if (!blank) {
            try queue.enqueue(io, text, false);
            queue.driven = true;
        }
        if (waiting) {
            queue.permit = !blank;
            queue.changed.signal(io);
        } else {
            queue.ready +|= 1;
        }
        return true;
    }

    pub fn holding(queue: *Queue, io: std.Io) Error!bool {
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        return queue.waiting and queue.permit == null;
    }

    /// Moves undelivered messages to the caller's arena after the worker settles.
    pub fn take(queue: *Queue, arena: Allocator, io: std.Io) Error![]const []const u8 {
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        if (queue.draining) return error.InvalidBoundary;
        var rows: std.ArrayList([]const u8) = .empty;
        for (queue.pending.items) |item| {
            if (item.text.len > 0) try rows.append(arena, try arena.dupe(u8, item.text));
        }
        queue.pending.clearRetainingCapacity();
        queue.driven = false;
        return rows.items;
    }

    fn enqueue(queue: *Queue, io: std.Io, text: []const u8, followup_: bool) Error!void {
        if (!model.validText(text)) return error.InvalidEvent;
        if (queue.accepted_items >= queue.limits.max_items or text.len > queue.limits.max_bytes - queue.accepted_bytes)
            return error.RecordLimit;
        const arena = queue.memory.allocator();
        const message = try arena.dupe(u8, text);
        try queue.pending.append(arena, .{ .text = message, .at = queue.clock.millis(io), .followup = followup_ });
        queue.accepted_items += 1;
        queue.accepted_bytes += text.len;
    }

    fn hold(queue: *Queue, io: std.Io) Error!bool {
        if (!queue.hijacked) return false;
        if (queue.ready > 0) {
            queue.ready -= 1;
            return queue.driven;
        }
        queue.waiting = true;
        defer queue.waiting = false;
        defer queue.permit = null;
        while (queue.permit == null and queue.hijacked) try queue.changed.wait(io, &queue.gate);
        return queue.permit orelse false;
    }

    fn drain(context: ?*anyopaque, output: Allocator, io: std.Io, boundary: model.Boundary) Error!model.Delivery {
        const queue: *Queue = @ptrCast(@alignCast(context orelse return error.InvalidBoundary));
        if (!model.validIdentifier(boundary.id)) return error.InvalidBoundary;
        try queue.gate.lock(io);
        defer queue.gate.unlock(io);
        if (queue.receipts.get(boundary.id)) |known| return .{ .texts = try copyTexts(output, known), .duplicate = true };
        if (queue.draining) return error.InvalidBoundary;
        if (queue.receipts.count() >= queue.limits.max_boundaries) return error.RecordLimit;
        queue.draining = true;
        defer queue.draining = false;
        const answered = try queue.hold(io);
        if (boundary.park) |question| {
            if (!answered) {
                const service = queue.answer orelse return error.NoAnswer;
                var memory: std.heap.ArenaAllocator = .init(queue.allocator);
                defer memory.deinit();
                queue.gate.unlock(io);
                const reply = service.ask(service.context, memory.allocator(), io, question);
                queue.gate.lockUncancelable(io);
                const text = reply catch |err| switch (err) {
                    error.OutOfMemory, error.Canceled => return err,
                    else => return error.NoAnswer,
                };
                try queue.enqueue(io, text, false);
            }
        }
        const arena = queue.memory.allocator();
        const cutoff = queue.clock.millis(io);
        var accepted: std.ArrayList([]const u8) = .empty;
        for (queue.pending.items) |item| {
            if (eligible(item, boundary, cutoff)) try accepted.append(arena, item.text);
        }
        const id = try arena.dupe(u8, boundary.id);
        try queue.receipts.ensureUnusedCapacity(arena, 1);
        const result = try copyTexts(output, accepted.items);
        var kept: usize = 0;
        for (queue.pending.items) |item| {
            if (eligible(item, boundary, cutoff)) continue;
            queue.pending.items[kept] = item;
            kept += 1;
        }
        queue.pending.items.len = kept;
        queue.driven = false;
        queue.receipts.putAssumeCapacity(id, accepted.items);
        return .{ .texts = result, .duplicate = false };
    }
};

fn eligible(item: Queue.Item, boundary: model.Boundary, cutoff: i64) bool {
    return item.at <= cutoff and (!item.followup or boundary.would_idle);
}

fn copyTexts(arena: Allocator, texts: []const []const u8) Error![]const []const u8 {
    const detached = try arena.alloc([]const u8, texts.len);
    var count: usize = 0;
    errdefer {
        for (detached[0..count]) |text| arena.free(text);
        arena.free(detached);
    }
    for (texts, detached) |text, *destination| {
        destination.* = try arena.dupe(u8, text);
        count += 1;
    }
    return detached;
}
