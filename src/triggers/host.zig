//! Continuous host for the durable one-shot trigger scheduler.
const std = @import("std");
const common = @import("common.zig");
const scheduler = @import("scheduler.zig");

const Allocator = std.mem.Allocator;
const Error = common.Error;
pub const tag = "smithers/triggers/tick";
pub const default_poll_interval_ms = 60 * 1000;
pub const default_lease_ms = 30 * 1000;
pub const max_wait_slice_ms = 30 * 1000;

pub fn tickExecutionId(allocator: Allocator, host: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "{s}:{s}", .{ tag, host });
}

/// A generation belongs to one lease for one host. The store must serialize
/// mutations by host and reject a caller whose generation or lease expired.
pub const RoundStore = struct {
    context: ?*anyopaque,
    claim: *const fn (?*anyopaque, std.Io, []const u8, i64, u32) Error!Claim,
    renew: *const fn (?*anyopaque, std.Io, []const u8, u64, i64, u32) Error!i64,
    settle: *const fn (?*anyopaque, std.Io, []const u8, u64, i64, Checkpoint) Error!void,
};

pub const Checkpoint = struct {
    watermark: ?i64,
    wake_at_ms: i64,
    failures: u5 = 0,
};

pub const Claim = union(enum) {
    wait_until_ms: i64,
    owned: Lease,
};

pub const Lease = struct {
    generation: u64,
    until_ms: i64,
    watermark: ?i64,
    failures: u5,
};

pub const Wake = struct {
    context: ?*anyopaque = null,
    /// May return early to wake the host. The host confirms readiness through
    /// its clock and durable store. The timeout is always a positive duration.
    wait: *const fn (?*anyopaque, std.Io, Request) Error!void,

    pub const Request = struct {
        kind: enum { idle, retry, renew },
        max_wait_ms: u32,
    };

    pub const system: Wake = .{ .wait = sleep };

    fn sleep(_: ?*anyopaque, io: std.Io, request: Request) Error!void {
        try io.sleep(.fromMilliseconds(request.max_wait_ms), .awake);
    }
};

pub const Observer = struct {
    context: ?*anyopaque = null,
    failure: *const fn (?*anyopaque, Failure) void,

    pub const Failure = struct {
        stage: enum { admission, tick, renewal, checkpoint },
        host: []const u8,
        cause: Error,
    };

    pub const discard: Observer = .{ .failure = ignore };

    fn ignore(_: ?*anyopaque, _: Failure) void {}
};

pub const Options = struct {
    tick: scheduler.Options = .{},
    poll_interval_ms: u32 = default_poll_interval_ms,
    /// Optional exponential retry ceiling. The default polls at its normal cadence.
    failure_backoff_max_ms: ?u32 = null,
    lease_ms: u32 = default_lease_ms,
    /// Overrides the default staleness of one poll interval plus five minutes.
    stale_after_ms: ?i64 = null,

    fn checked(options: Options) Error!Options {
        var configured = options;
        if (options.poll_interval_ms == 0 or options.lease_ms < 3 or options.tick.since != null)
            return error.InvalidOptions;
        if (options.failure_backoff_max_ms) |maximum| {
            if (maximum < options.poll_interval_ms) return error.InvalidOptions;
        }
        const fallback = if (options.tick.stale_after_ms == scheduler.default_stale_after_ms)
            scheduler.default_stale_after_ms + @as(i64, options.poll_interval_ms)
        else
            options.tick.stale_after_ms;
        configured.tick.stale_after_ms = options.stale_after_ms orelse fallback;
        try configured.tick.validate();
        return configured;
    }

    fn delay(options: Options, failures: u5) u32 {
        const base = options.poll_interval_ms;
        const ceiling = options.failure_backoff_max_ms orelse base;
        const exponent: u6 = if (failures == 0) 0 else failures - 1;
        return @intCast(@min(ceiling, @as(u64, base) << exponent));
    }
};

/// Scheduler provides a clock and the synchronous, cancelable tick service.
/// Its runner and the store's dependencies must support concurrent I/O.
pub fn Host(comptime Scheduler: type) type {
    return struct {
        scheduler: Scheduler,
        rounds: RoundStore,
        wake: Wake,
        observer: Observer = .discard,

        const Self = @This();

        /// Runs until interrupted or a lease/checkpoint failure leaves the
        /// durable round uncertain. A later host joins by the same name.
        pub fn run(self: Self, allocator: Allocator, io: std.Io, supplied: Options) Error!void {
            const options = try supplied.checked();
            const host = options.tick.host;
            var failures: u5 = 0;
            while (true) {
                try io.checkCancel();
                const at = try self.now(io);
                const decision = self.rounds.claim(self.rounds.context, io, host, at, options.lease_ms) catch |err| {
                    if (err == error.Canceled or err == error.InvalidOptions) return err;
                    self.report(.admission, host, err);
                    failures +|= 1;
                    const failed_at = try self.now(io);
                    const retry_at = after(failed_at, options.delay(failures));
                    if (retry_at <= failed_at) return error.InvalidOptions;
                    while (try self.now(io) < retry_at) try self.pause(io, retry_at, .retry);
                    continue;
                };
                failures = 0;
                switch (decision) {
                    .wait_until_ms => |until| {
                        if (!validInstant(until) or until <= at) return error.Store;
                        try self.pause(io, until, .idle);
                    },
                    .owned => |lease| {
                        if (!validInstant(lease.until_ms) or lease.until_ms <= at or lease.generation == 0)
                            return error.Store;
                        if (lease.watermark) |watermark| if (!validInstant(watermark)) return error.Store;
                        try self.round(allocator, io, options, lease);
                    },
                }
            }
        }

        fn round(self: Self, allocator: Allocator, io: std.Io, options: Options, lease: Lease) Error!void {
            try io.checkCancel();
            const host = options.tick.host;
            if (try self.now(io) >= lease.until_ms) return error.StaleOwner;
            var tick_options = options.tick;
            tick_options.since = lease.watermark;

            var outcomes: [2]Outcome = undefined;
            var tasks: std.Io.Select(Outcome) = .init(io, &outcomes);
            defer tasks.cancelDiscard();
            tasks.concurrent(.renew, renew, .{ self, io, options, lease }) catch return error.RunnerUnavailable;
            tasks.concurrent(.tick, Scheduler.tick, .{ self.scheduler, allocator, io, tick_options }) catch return error.RunnerUnavailable;
            const finished = try tasks.await();
            tasks.cancelDiscard();

            var checkpoint: Checkpoint = .{ .watermark = lease.watermark, .wake_at_ms = 0, .failures = lease.failures };
            switch (finished) {
                .renew => |result| {
                    result catch |err| {
                        if (err != error.Canceled) self.report(.renewal, host, err);
                        return err;
                    };
                    return error.Store;
                },
                .tick => |result| {
                    const ticked = result catch |err| {
                        if (err == error.Canceled) return err;
                        self.report(.tick, host, err);
                        checkpoint.failures +|= 1;
                        return self.save(io, options, lease.generation, checkpoint);
                    };
                    if (ticked.watermark) |mark| {
                        if (!validInstant(mark)) return error.InvalidOptions;
                        checkpoint.watermark = @max(mark, lease.watermark orelse mark);
                    }
                    if (ticked.watermark == ticked.at) {
                        checkpoint.failures = 0;
                    } else {
                        checkpoint.failures +|= 1;
                    }
                },
            }
            return self.save(io, options, lease.generation, checkpoint);
        }

        fn save(self: Self, io: std.Io, options: Options, generation: u64, result: Checkpoint) Error!void {
            try io.checkCancel();
            const ended = try self.now(io);
            var checkpoint = result;
            checkpoint.wake_at_ms = after(ended, options.delay(result.failures));
            if (checkpoint.wake_at_ms <= ended) return error.InvalidOptions;
            const host = options.tick.host;
            self.rounds.settle(self.rounds.context, io, host, generation, ended, checkpoint) catch |err| {
                if (err != error.Canceled) self.report(.checkpoint, host, err);
                return err;
            };
        }

        fn renew(self: Self, io: std.Io, options: Options, lease: Lease) Error!void {
            const host = options.tick.host;
            var until = lease.until_ms;
            const margin = options.lease_ms - options.lease_ms / 3;
            while (true) {
                try io.checkCancel();
                const at = try self.now(io);
                if (at >= until) return error.StaleOwner;
                const due = until - margin;
                if (due > at) {
                    try self.pause(io, due, .renew);
                    continue;
                }
                const extended = try self.rounds.renew(self.rounds.context, io, host, lease.generation, at, options.lease_ms);
                if (!validInstant(extended) or extended <= until) return error.Store;
                until = extended;
            }
        }

        fn pause(self: Self, io: std.Io, until: i64, kind: @FieldType(Wake.Request, "kind")) Error!void {
            // Ready times are wall-clock data. Each wait uses a bounded
            // awake-clock duration and can be interrupted by the host.
            const now_at = try self.now(io);
            const remaining = until - now_at;
            if (remaining <= 0) return;
            try self.wake.wait(self.wake.context, io, .{
                .kind = kind,
                .max_wait_ms = @intCast(@min(remaining, max_wait_slice_ms)),
            });
        }

        fn now(self: Self, io: std.Io) Error!i64 {
            const clock = self.scheduler.clock;
            const value = clock.now(clock.context, io);
            if (!validInstant(value)) return error.InvalidOptions;
            return value;
        }

        fn report(self: Self, stage: @FieldType(Observer.Failure, "stage"), host: []const u8, err: Error) void {
            self.observer.failure(self.observer.context, .{ .stage = stage, .host = host, .cause = err });
        }

        const Outcome = union(enum) { tick: Error!scheduler.Ticked, renew: Error!void };
    };
}

pub fn validInstant(value: i64) bool {
    return value >= 0 and common.validDate(value);
}

pub fn after(at: i64, duration: u32) i64 {
    return @min(at + @as(i64, duration), common.max_epoch_millis);
}
