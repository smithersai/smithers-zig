//! Bounded, injected observations for Smithers' durable write boundary.
const std = @import("std");

const Io = std.Io;

pub const Event = union(enum) {
    write_retry,
    writer_lock_wait: Io.Duration,
    writer_lock_timeout,
    connection_wait: Io.Duration,
    login_failure,

    pub fn name(event: Event) []const u8 {
        return switch (event) {
            .write_retry => "flows_db_write_retries",
            .writer_lock_wait => "flows_db_writer_lock_wait",
            .writer_lock_timeout => "flows_db_writer_lock_timeouts",
            .connection_wait => "flows_db_connection_wait",
            .login_failure => "flows_db_login_failures",
        };
    }
};

/// Receives synchronous observations without SQL text or identifiers. Keep
/// the callback bounded and independent of the connection it observes.
pub const Sink = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, Io, Event) void,

    pub fn emit(sink: ?Sink, io: Io, event: Event) void {
        if (sink) |service| service.record(service.context, io, event);
    }
};

/// Effect's default timer uses 34 finite boundaries and an overflow bucket.
pub const boundaries_ns = bounds: {
    var values: [34]u64 = undefined;
    for (&values, 0..) |*value, index| value.* = @as(u64, 500_000) << @as(u6, @intCast(index));
    break :bounds values;
};

pub const Histogram = struct {
    /// Each value includes every sample at or below its boundary.
    buckets: [boundaries_ns.len + 1]u64 = @splat(0),
    count: u64 = 0,
    sum_ns: u128 = 0,
    min_ns: ?u96 = null,
    max_ns: u96 = 0,

    fn add(histogram: *Histogram, elapsed: Io.Duration) void {
        const nanos: u96 = @intCast(@max(elapsed.nanoseconds, 0));
        var index: usize = 0;
        while (index < boundaries_ns.len and nanos > boundaries_ns[index]) index += 1;
        for (histogram.buckets[index..]) |*count| count.* +|= 1;
        histogram.count +|= 1;
        histogram.sum_ns +|= nanos;
        histogram.min_ns = @min(histogram.min_ns orelse nanos, nanos);
        histogram.max_ns = @max(histogram.max_ns, nanos);
    }
};

pub const Snapshot = struct {
    write_retries: u64 = 0,
    writer_lock_timeouts: u64 = 0,
    login_failures: u64 = 0,
    writer_lock_wait: Histogram = .{},
    connection_wait: Histogram = .{},
};

pub const Registry = struct {
    mutex: Io.Mutex = .init,
    totals: Snapshot = .{},

    pub fn sink(registry: *Registry) Sink {
        return .{ .context = registry, .record = record };
    }

    pub fn snapshot(registry: *Registry, io: Io) Snapshot {
        registry.mutex.lockUncancelable(io);
        defer registry.mutex.unlock(io);
        return registry.totals;
    }

    fn record(context: ?*anyopaque, io: Io, event: Event) void {
        const registry: *Registry = @ptrCast(@alignCast(context orelse return));
        registry.mutex.lockUncancelable(io);
        defer registry.mutex.unlock(io);
        switch (event) {
            .write_retry => registry.totals.write_retries +|= 1,
            .writer_lock_timeout => registry.totals.writer_lock_timeouts +|= 1,
            .login_failure => registry.totals.login_failures +|= 1,
            .writer_lock_wait => |wait| registry.totals.writer_lock_wait.add(wait),
            .connection_wait => |wait| registry.totals.connection_wait.add(wait),
        }
    }
};

pub const WriteTally = struct {
    transactions: u64 = 0,
    schema_wide: u64 = 0,
    lock_wait_ns: u128 = 0,
    max_lock_wait_ns: u96 = 0,
};

/// Pass the tally explicitly to a write or to tasks started by its caller.
/// A nested tally updates its parent's observations as well as its own.
pub const Tally = struct {
    parent: ?*Tally = null,
    mutex: Io.Mutex = .init,
    counts: WriteTally = .{},

    pub const Lock = enum { schema, partition, widen, join };

    pub fn snapshot(tally: *Tally, io: Io) WriteTally {
        tally.mutex.lockUncancelable(io);
        defer tally.mutex.unlock(io);
        return tally.counts;
    }

    pub fn record(tally: *Tally, io: Io, lock: Lock, elapsed: Io.Duration) void {
        const nanos: u96 = @intCast(@max(elapsed.nanoseconds, 0));
        var scope: ?*Tally = tally;
        while (scope) |current| : (scope = current.parent) {
            current.mutex.lockUncancelable(io);
            defer current.mutex.unlock(io);
            if (lock == .schema or lock == .partition) current.counts.transactions +|= 1;
            if (lock == .schema or lock == .widen) current.counts.schema_wide +|= 1;
            current.counts.lock_wait_ns +|= nanos;
            current.counts.max_lock_wait_ns = @max(current.counts.max_lock_wait_ns, nanos);
        }
    }
};

test "database timers preserve boundary counts, extrema and isolated registries" {
    const io = std.testing.io;
    var first: Registry = .{};
    var second: Registry = .{};
    const sink = first.sink();
    const overflow = boundaries_ns[boundaries_ns.len - 1] + 1;
    for ([_]i96{ 500_000, 500_001, overflow }) |value| {
        Sink.emit(sink, io, .{ .writer_lock_wait = .{ .nanoseconds = value } });
    }
    Sink.emit(sink, io, .write_retry);
    Sink.emit(second.sink(), io, .writer_lock_timeout);
    const one = first.snapshot(io);
    const two = second.snapshot(io);
    try std.testing.expectEqual(1, one.write_retries);
    try std.testing.expectEqual(0, two.write_retries);
    try std.testing.expectEqual(1, two.writer_lock_timeouts);
    try std.testing.expectEqual(3, one.writer_lock_wait.count);
    try std.testing.expectEqual(500_000, one.writer_lock_wait.min_ns.?);
    try std.testing.expectEqual(overflow, one.writer_lock_wait.max_ns);
    try std.testing.expectEqual(overflow + 1_000_001, one.writer_lock_wait.sum_ns);
    for ([_]usize{ 0, 1, boundaries_ns.len }, 1..) |index, count| try std.testing.expectEqual(count, one.writer_lock_wait.buckets[index]);
}
