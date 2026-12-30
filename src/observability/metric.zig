//! Isolated Smithers counters and gauges with a fixed set of label values.
const std = @import("std");
const common = @import("common.zig");

const Atomic = std.atomic.Value(u64);

pub const Counter = enum {
    run_throughput,
    quota_park,
    agent_structured_output_rejections,
    agent_structured_output_exhausted,
    observability_log_dropped,
    /// Discard events (typically a whole batch), matching Smithers diagnostics.
    observability_otlp_dropped,
    /// Individual records lost by direct exports and scoped queues.
    observability_otlp_records_dropped,
    /// Collector-reported counts use the OTLP unit of each signal.
    observability_otlp_rejected_spans,
    observability_otlp_rejected_log_records,
    observability_otlp_rejected_data_points,
    observability_otlp_unreadable_responses,

    pub fn name(comptime counter: Counter) []const u8 {
        return "flows_" ++ @tagName(counter);
    }
};

pub const RelayLoss = enum { not_allowed, over_limit };
pub const ExportLoss = enum { oversized, stalled, saturated, transform, refused, failed };

const counter_count = std.enums.values(Counter).len;
const signal_count = std.enums.values(common.Signal).len;
const cause_count = std.enums.values(RelayLoss).len;

pub const maximum_series = counter_count + 1 + signal_count + signal_count * cause_count;

pub const Point = struct {
    name: []const u8,
    kind: enum { counter, gauge },
    value: u64,
    signal: ?common.Signal = null,
    reason: ?RelayLoss = null,
};

pub const Registry = struct {
    counters: [counter_count]Atomic = @splat(.init(0)),
    seats: Atomic = .init(0),
    relayed: [signal_count]Atomic = @splat(.init(0)),
    relay_losses: [signal_count][cause_count]Atomic = @splat(@splat(.init(0))),

    pub fn add(registry: *Registry, counter: Counter, increment: u64) u64 {
        return addSaturating(&registry.counters[@backingInt(counter)], increment);
    }

    pub fn count(registry: *const Registry, counter: Counter) u64 {
        return registry.counters[@backingInt(counter)].load(.monotonic);
    }

    pub fn addRelayed(registry: *Registry, signal: common.Signal, increment: u64) void {
        _ = addSaturating(&registry.relayed[@backingInt(signal)], increment);
    }

    pub fn addRelayLoss(registry: *Registry, signal: common.Signal, reason: RelayLoss, increment: u64) void {
        _ = addSaturating(&registry.relay_losses[@backingInt(signal)][@backingInt(reason)], increment);
    }

    pub fn modifySeats(registry: *Registry, delta: i64) error{ SeatUnderflow, SeatOverflow }!u64 {
        var previous = registry.seats.load(.monotonic);
        while (true) {
            const next = if (delta >= 0)
                std.math.add(u64, previous, @abs(delta)) catch return error.SeatOverflow
            else
                std.math.sub(u64, previous, @abs(delta)) catch return error.SeatUnderflow;
            previous = registry.seats.cmpxchgWeak(previous, next, .monotonic, .monotonic) orelse return next;
        }
    }

    /// Snapshot includes all supported dimensions, whether or not they have been updated yet.
    /// No operation can create a series labeled by run IDs, paths, or user payloads.
    pub fn snapshot(registry: *const Registry) [maximum_series]Point {
        var points: [maximum_series]Point = undefined;
        var i: usize = 0;
        inline for (std.enums.values(Counter)) |counter| {
            points[i] = .{ .name = counter.name(), .kind = .counter, .value = registry.count(counter) };
            i += 1;
        }
        points[i] = .{ .name = "flows_seat_active", .kind = .gauge, .value = registry.seats.load(.monotonic) };
        i += 1;
        for (0..signal_count) |signal_index| {
            const signal: common.Signal = @fromBackingInt(@intCast(signal_index));
            points[i] = .{
                .name = "flows_observability_otlp_relayed",
                .kind = .counter,
                .value = registry.relayed[signal_index].load(.monotonic),
                .signal = signal,
            };
            i += 1;
            for (0..cause_count) |reason| {
                points[i] = .{
                    .name = "flows_observability_otlp_relay_dropped",
                    .kind = .counter,
                    .value = registry.relay_losses[signal_index][reason].load(.monotonic),
                    .signal = signal,
                    .reason = @fromBackingInt(@intCast(reason)),
                };
                i += 1;
            }
        }
        return points;
    }
};

fn addSaturating(counter: *Atomic, count: u64) u64 {
    var previous = counter.load(.monotonic);
    while (true) {
        const next = previous +| count;
        previous = counter.cmpxchgWeak(previous, next, .monotonic, .monotonic) orelse return next;
    }
}

test "metric instances isolate state and permit only bounded dimensions" {
    var first: Registry = .{};
    var second: Registry = .{};
    _ = first.add(.run_throughput, 3);
    _ = first.add(.quota_park, std.math.maxInt(u64));
    try std.testing.expectEqual(std.math.maxInt(u64), first.add(.quota_park, 1));
    try std.testing.expectEqual(@as(u64, 0), second.count(.run_throughput));
    first.addRelayLoss(.logs, .over_limit, 2);
    const points = first.snapshot();
    try std.testing.expectEqual(@as(u64, 3), points[0].value);
    try std.testing.expectEqual(@as(u64, 2), points[maximum_series - 1].value);
    try std.testing.expectEqual(@as(u64, 1), try second.modifySeats(1));
    try std.testing.expectEqual(@as(u64, 0), try second.modifySeats(-1));
    try std.testing.expectError(error.SeatUnderflow, second.modifySeats(-1));
}

test "seat updates leave the gauge unchanged on overflow and underflow" {
    var registry: Registry = .{};
    const max = std.math.maxInt(i64);
    const min = std.math.minInt(i64);
    _ = try registry.modifySeats(max);
    _ = try registry.modifySeats(max);
    try std.testing.expectEqual(std.math.maxInt(u64), try registry.modifySeats(1));
    try std.testing.expectError(error.SeatOverflow, registry.modifySeats(1));
    try std.testing.expectEqual(max, try registry.modifySeats(min));
    try std.testing.expectError(error.SeatUnderflow, registry.modifySeats(min));
    try std.testing.expectEqual(0, try registry.modifySeats(-max));
}
