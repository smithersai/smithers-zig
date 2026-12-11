const model = @import("model.zig");

pub const lookups = "flows_step_cache_lookups";
pub const puts = "flows_step_cache_puts";
pub const remote_failures = "flows_step_cache_remote_failures";

/// Delivery is synchronous and receives only fixed metric or attribute names.
pub const Metrics = struct {
    context: ?*anyopaque,
    increment_fn: *const fn (?*anyopaque, []const u8, []const u8, []const u8) void,

    pub fn lookup(metrics: ?Metrics, hit: bool) void {
        if (metrics) |sink| sink.increment_fn(sink.context, lookups, "outcome", if (hit) "hit" else "miss");
    }

    pub fn put(metrics: ?Metrics, outcome: model.PutResult) void {
        if (metrics) |sink| sink.increment_fn(sink.context, puts, "outcome", @tagName(outcome));
    }

    pub fn remoteFailure(metrics: ?Metrics, operation: enum { get, put }) void {
        if (metrics) |sink| sink.increment_fn(sink.context, remote_failures, "operation", @tagName(operation));
    }
};
