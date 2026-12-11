//! Informational duration estimates and CI check ordering.
const std = @import("std");
const model = @import("model.zig");
const kernel = @import("step.zig");
const Allocator = std.mem.Allocator;

pub const Estimates = struct {
    allocator: Allocator,
    fallback: model.Natural,
    durations: std.AutoHashMapUnmanaged(model.Id, std.ArrayList(model.Natural)) = .empty,

    pub fn init(allocator: Allocator, config: model.Config, history: []const model.Sample) Allocator.Error!Estimates {
        var estimates: Estimates = .{ .allocator = allocator, .fallback = config.default_duration };
        errdefer estimates.deinit();
        for (history) |sample| {
            const target = try estimates.durations.getOrPut(allocator, sample.check);
            if (!target.found_existing) target.value_ptr.* = .empty;
            try target.value_ptr.append(allocator, sample.duration);
        }
        var values = estimates.durations.valueIterator();
        while (values.next()) |bucket| {
            std.mem.sortUnstable(model.Natural, bucket.items, {}, std.sort.asc(model.Natural));
        }
        return estimates;
    }

    pub fn deinit(estimates: *Estimates) void {
        var values = estimates.durations.valueIterator();
        while (values.next()) |bucket| bucket.deinit(estimates.allocator);
        estimates.durations.deinit(estimates.allocator);
        estimates.* = undefined;
    }

    pub fn estimate(estimates: *const Estimates, check: model.Id) model.Natural {
        const bucket = estimates.durations.get(check) orelse return estimates.fallback;
        return bucket.items[bucket.items.len / 2];
    }

    /// Orders only unanswered checks, slowest first, retaining configured order on ties.
    pub fn remaining(
        estimates: *const Estimates,
        allocator: Allocator,
        config: model.Config,
        results: []const model.Result,
    ) Allocator.Error![]model.Id {
        var count: usize = 0;
        for (config.required) |check| count += @intFromBool(!kernel.answered(results, check));
        const checks = try allocator.alloc(model.Id, count);
        var index: usize = 0;
        for (config.required) |check| {
            if (kernel.answered(results, check)) continue;
            checks[index] = check;
            index += 1;
        }
        std.mem.sort(model.Id, checks, estimates, earlier);
        return checks;
    }

    pub fn eta(estimates: *const Estimates, config: model.Config, results: []const model.Result) model.Natural {
        var slowest: model.Natural = 0;
        for (config.required) |check| {
            if (!kernel.answered(results, check)) slowest = @max(slowest, estimates.estimate(check));
        }
        return slowest;
    }

    fn earlier(estimates: *const Estimates, first: model.Id, second: model.Id) bool {
        return estimates.estimate(first) > estimates.estimate(second);
    }
};
