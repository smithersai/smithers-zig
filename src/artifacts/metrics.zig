//! The pinned artifact counters, recorded through an injected sink. The local
//! stores count their own traffic without a tier label, so a combined read that
//! the shared tier answers counts the write-back put and no local get. The HTTP
//! host uses its store below that service, so its requests are not counted.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Transfer = enum { put, write_back };

pub const Event = union(enum) {
    /// A stored or deduplicated put.
    put,
    /// A verified read. Missing and corrupt reads are errors, not traffic.
    get,
    /// An opportunistic combined transfer that was refused or timed out.
    remote_failure: Transfer,
    /// A deduplicated put whose blob kept its old modification time.
    freshen_failure,
    immutable: ImmutableCall,
};

/// The namespace is a short validated label. Key parts are never recorded.
pub const ImmutableCall = struct {
    backend: []const u8,
    namespace: []const u8,
    operation: Operation,
    outcome: Outcome,
    bytes: u64 = 0,

    pub const Operation = enum { get, put };
    pub const Outcome = enum { hit, miss, stored, too_large, failed, interrupted };
};

/// Record must not block on the store it observes. Calls can be concurrent.
pub const Sink = struct {
    context: ?*anyopaque,
    record: *const fn (?*anyopaque, Io, Event) void,
};

pub const Label = struct { name: []const u8, value: []const u8 };

pub const Point = struct {
    name: []const u8,
    description: []const u8,
    /// Upstream registers only the immutable cache counters as incremental.
    incremental: bool = false,
    value: u64,
    label_storage: [4]Label = undefined,
    label_count: usize = 0,

    pub fn labels(point: *const Point) []const Label {
        return point.label_storage[0..point.label_count];
    }

    fn labeled(point: Point, values: []const Label) Point {
        var next = point;
        @memcpy(next.label_storage[0..values.len], values);
        next.label_count = values.len;
        return next;
    }
};

/// More namespaces than any composition declares. Further ones are only tallied.
pub const maximum_namespaces = 64;

pub const Registry = struct {
    allocator: Allocator,
    mutex: Io.Mutex = .init,
    puts: u64 = 0,
    gets: u64 = 0,
    remote_failures: [transfers.len]u64 = @splat(0),
    freshen_failures: u64 = 0,
    immutable: std.ArrayList(Series) = .empty,
    /// Immutable cache calls that no series could be kept for.
    dropped: u64 = 0,

    const transfers = std.enums.values(Transfer);
    const operations = std.enums.values(ImmutableCall.Operation);
    const outcomes = std.enums.values(ImmutableCall.Outcome);

    const Series = struct {
        backend: []u8,
        namespace: []u8,
        requests: [operations.len][outcomes.len]u64 = @splat(@splat(0)),
        bytes: [operations.len]?u64 = @splat(null),
    };

    pub fn init(allocator: Allocator) Registry {
        return .{ .allocator = allocator };
    }

    pub fn deinit(registry: *Registry) void {
        for (registry.immutable.items) |series| {
            registry.allocator.free(series.backend);
            registry.allocator.free(series.namespace);
        }
        registry.immutable.deinit(registry.allocator);
        registry.* = undefined;
    }

    pub fn sink(registry: *Registry) Sink {
        return .{ .context = registry, .record = record };
    }

    /// One point for each store counter, whether or not it has moved, then one
    /// for each immutable cache series seen so far. Labels borrow the registry.
    pub fn snapshot(registry: *Registry, allocator: Allocator, io: Io) Allocator.Error![]Point {
        registry.mutex.lockUncancelable(io);
        defer registry.mutex.unlock(io);
        var points: std.ArrayList(Point) = .empty;
        defer points.deinit(allocator);
        try points.appendSlice(allocator, &.{
            .{
                .name = "flows_artifact_puts",
                .description = "Successful artifact puts, including deduplicated ones",
                .value = registry.puts,
            },
            .{
                .name = "flows_artifact_gets",
                .description = "Successful artifact gets",
                .value = registry.gets,
            },
            .{
                .name = "flows_artifact_freshen_failures",
                .description = "Failed artifact modification-time freshens over retained blobs",
                .value = registry.freshen_failures,
            },
        });
        for (transfers, registry.remote_failures) |transfer, value| {
            const point: Point = .{
                .name = "flows_artifact_remote_failures",
                .description = "Dropped combined-artifact transfers by operation",
                .value = value,
            };
            try points.append(allocator, point.labeled(&.{.{ .name = "operation", .value = @tagName(transfer) }}));
        }
        for (registry.immutable.items) |series| {
            for (operations, series.requests, series.bytes) |operation, requests, bytes| {
                const labels = [_]Label{
                    .{ .name = "backend", .value = series.backend },
                    .{ .name = "namespace", .value = series.namespace },
                    .{ .name = "operation", .value = @tagName(operation) },
                };
                for (outcomes, requests) |outcome, value| {
                    if (value == 0) continue;
                    const point: Point = .{
                        .name = "immutable_cache_requests",
                        .description = "Immutable cache calls, by backend, namespace, operation and outcome",
                        .incremental = true,
                        .value = value,
                    };
                    try points.append(allocator, point.labeled(&(labels ++ .{
                        Label{ .name = "outcome", .value = @tagName(outcome) },
                    })));
                }
                const point: Point = .{
                    .name = "immutable_cache_bytes",
                    .description = "Immutable cache entry bytes served on a hit or stored, by backend, namespace and operation",
                    .incremental = true,
                    .value = bytes orelse continue,
                };
                try points.append(allocator, point.labeled(&labels));
            }
        }
        return points.toOwnedSlice(allocator);
    }

    fn record(context: ?*anyopaque, io: Io, event: Event) void {
        const registry: *Registry = @ptrCast(@alignCast(context.?));
        registry.mutex.lockUncancelable(io);
        defer registry.mutex.unlock(io);
        switch (event) {
            .put => registry.puts +|= 1,
            .get => registry.gets +|= 1,
            .remote_failure => |transfer| registry.remote_failures[@backingInt(transfer)] +|= 1,
            .freshen_failure => registry.freshen_failures +|= 1,
            .immutable => |call| {
                const series = registry.find(call) orelse {
                    registry.dropped +|= 1;
                    return;
                };
                const operation = @backingInt(call.operation);
                series.requests[operation][@backingInt(call.outcome)] +|= 1;
                series.bytes[operation] = (series.bytes[operation] orelse 0) +| call.bytes;
            },
        }
    }

    fn find(registry: *Registry, call: ImmutableCall) ?*Series {
        for (registry.immutable.items) |*series| {
            if (std.mem.eql(u8, series.backend, call.backend) and
                std.mem.eql(u8, series.namespace, call.namespace)) return series;
        }
        if (registry.immutable.items.len == maximum_namespaces) return null;
        return registry.add(call) catch null;
    }

    fn add(registry: *Registry, call: ImmutableCall) Allocator.Error!*Series {
        const allocator = registry.allocator;
        const backend = try allocator.dupe(u8, call.backend);
        errdefer allocator.free(backend);
        const namespace = try allocator.dupe(u8, call.namespace);
        errdefer allocator.free(namespace);
        const series = try registry.immutable.addOne(allocator);
        series.* = .{ .backend = backend, .namespace = namespace };
        return series;
    }
};
