//! Scoped OTLP signal queues. Only the injected exporter may perform transport I/O.
const std = @import("std");
const common = @import("common.zig");
const otlp = @import("otlp.zig");

const Allocator = std.mem.Allocator;
const Captured = otlp.Exporter.Captured;
const Io = std.Io;
const Json = std.json.Value;
const Signal = common.Signal;
const signals = std.enums.values(Signal);

pub const maximum_batch_size = 1000;
pub const maximum_queue_bytes = 64 * 1024 * 1024;
const disable_ms = 60_000;

pub const MetricSource = struct {
    context: *anyopaque,
    /// Use the supplied arena for a fresh cumulative snapshot. The worker owns its lifetime.
    snapshot: *const fn (*anyopaque, Allocator, Io) (Allocator.Error || Io.Cancelable)![]const Json,
};

pub const Options = struct {
    batch_size: usize = maximum_batch_size,
    queue_bytes: usize = 4 * otlp.max_request_bytes,
    export_interval_ms: ?u32 = null,
    shutdown_timeout_ms: u32 = 3000,
    metrics: ?MetricSource = null,
};

pub const Offer = enum { queued, dropped, closed };
pub const Shutdown = enum { drained, timed_out, aborted };

pub const ScopedExporter = struct {
    io: Io,
    exporter: *otlp.Exporter,
    options: Options,
    slots: []Slot,
    staging: []Captured,
    channels: [signals.len]Channel,
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    workers: Io.Group = .init,
    live: usize = 0,
    phase: enum { idle, open, closing, aborting, closed } = .idle,
    deadline: ?Io.Clock.Timestamp = null,
    disposition: Shutdown = .aborted,

    pub const Error = Allocator.Error || error{InvalidOtlpOptions};
    pub const StartError = Io.ConcurrentError || error{AlreadyStarted};
    pub const FlushError = Io.Cancelable || Io.Timeout.Error || error{ExporterClosed};

    /// The allocator, exporter, privacy, transport and optional metric source must support concurrent calls.
    /// The runtime and exporter outlive the scope. Keep its address stable after `start`.
    pub fn init(io: Io, exporter: *otlp.Exporter, options: Options) Error!ScopedExporter {
        if (options.batch_size == 0 or options.batch_size > maximum_batch_size or
            options.queue_bytes == 0 or options.queue_bytes > maximum_queue_bytes) return error.InvalidOtlpOptions;
        if (options.export_interval_ms == 0) return error.InvalidOtlpOptions;
        const allocator = exporter.allocator;
        const slots = try allocator.alloc(Slot, options.batch_size * signals.len);
        errdefer allocator.free(slots);
        @memset(slots, .empty);
        const work = try allocator.alloc(Captured, slots.len);
        errdefer allocator.free(work);
        var channels: [signals.len]Channel = undefined;
        for (&channels, 0..) |*state, index| {
            const begin = index * options.batch_size;
            state.* = .{ .slots = slots[begin..][0..options.batch_size], .work = work[begin..][0..options.batch_size] };
        }
        return .{ .io = io, .exporter = exporter, .options = options, .slots = slots, .staging = work, .channels = channels };
    }

    pub fn start(scope: *ScopedExporter) StartError!void {
        const io = scope.io;
        scope.mutex.lockUncancelable(io);
        if (scope.phase != .idle) {
            scope.mutex.unlock(io);
            return error.AlreadyStarted;
        }
        scope.phase = .open;
        const now = scope.exporter.clock.monotonicMillis(io);
        for (signals) |signal| {
            scope.channel(signal).due = now +| scope.interval(signal);
            scope.workers.concurrent(io, runWorker, .{ scope, signal }) catch |err| {
                scope.phase = .aborting;
                scope.mutex.unlock(io);
                scope.stop(.aborted);
                return err;
            };
            scope.live += 1;
        }
        scope.mutex.unlock(io);
    }

    /// Stops immediately if shutdown was not called. Join caller-owned producers and flushers first.
    pub fn deinit(scope: *ScopedExporter) void {
        scope.mutex.lockUncancelable(scope.io);
        const closed = scope.phase == .closed;
        if (!closed) scope.phase = .aborting;
        scope.mutex.unlock(scope.io);
        if (!closed) scope.stop(.aborted);
        const allocator = scope.exporter.allocator;
        allocator.free(scope.staging);
        allocator.free(scope.slots);
        scope.* = undefined;
    }

    /// Reserve room before calling privacy policy. Transport never runs on the producer.
    pub fn offer(scope: *ScopedExporter, signal: Signal, record: Json) (Allocator.Error || Io.Cancelable)!Offer {
        switch (scope.reserve(signal)) {
            .closed => return .closed,
            .disabled => return .dropped,
            .full => {
                scope.exporter.loss(scope.io, .saturated, 0, null);
                return .dropped;
            },
            .reserved => |token| {
                const captured = scope.exporter.capture(scope.io, signal, record, token.budget) catch |err| {
                    if (scope.finish(signal, token, null) == .dropped) scope.exporter.loss(scope.io, .failed, 0, null);
                    return err;
                };
                return scope.finish(signal, token, captured);
            },
        }
    }

    /// Drain the staged prefix at the call boundary across all three signals.
    /// A caller timeout stops waiting. The scoped workers can still settle that prefix.
    pub fn flush(scope: *ScopedExporter, timeout: Io.Timeout) FlushError!void {
        const io = scope.io;
        const deadline = timeout.toDeadline(io);
        try scope.mutex.lock(io);
        defer scope.mutex.unlock(io);
        if (scope.phase != .open) return error.ExporterClosed;
        var targets: [signals.len]u64 = undefined;
        for (&scope.channels, &targets) |*channel_state, *target| {
            target.* = channel_state.admitted;
            channel_state.force = channel_state.admitted;
        }
        const metrics = scope.channel(.metrics);
        if (scope.options.metrics != null) metrics.sample_requested +|= 1;
        const sampled = metrics.sample_requested;
        scope.changed.broadcast(io);
        while (!scope.completed(targets) or metrics.sample_completed < sampled) {
            if (scope.phase == .aborting or scope.phase == .closed) return error.ExporterClosed;
            for (&scope.channels, targets) |*state, target| {
                if (state.stopped and (state.completed < target or (state == metrics and state.sample_completed < sampled)))
                    return error.ExporterClosed;
            }
            try scope.changed.waitTimeout(io, &scope.mutex, deadline);
        }
    }

    /// Signals workers after advancing a virtual monotonic clock.
    pub fn wake(scope: *ScopedExporter) void {
        scope.mutex.lockUncancelable(scope.io);
        defer scope.mutex.unlock(scope.io);
        scope.changed.broadcast(scope.io);
    }

    /// Stops admission, drains a final batch and metric sample, then cancels and joins any stalled workers.
    pub fn shutdown(scope: *ScopedExporter) Io.Cancelable!Shutdown {
        const io = scope.io;
        try scope.mutex.lock(io);
        switch (scope.phase) {
            .closing, .aborting => {
                defer scope.mutex.unlock(io);
                while (scope.phase != .closed) try scope.changed.wait(io, &scope.mutex);
                return scope.disposition;
            },
            .closed => {
                defer scope.mutex.unlock(io);
                return scope.disposition;
            },
            .idle, .open => {},
        }
        const deadline = timeoutAfter(scope.options.shutdown_timeout_ms).toDeadline(io);
        scope.deadline = deadline.deadline;
        scope.phase = .closing;
        scope.changed.broadcast(io);
        while (scope.live != 0) {
            scope.changed.waitTimeout(io, &scope.mutex, deadline) catch |err| {
                scope.phase = .aborting;
                scope.mutex.unlock(io);
                scope.stop(if (err == error.Timeout) .timed_out else .aborted);
                if (err == error.Canceled) return error.Canceled;
                return .timed_out;
            };
        }
        var disposition: Shutdown = .drained;
        for (&scope.channels) |*state| if (state.size != 0) {
            disposition = .aborted;
            break;
        };
        scope.phase = .aborting;
        scope.mutex.unlock(io);
        scope.stop(disposition);
        return disposition;
    }

    pub fn stats(scope: *ScopedExporter, signal: Signal) otlp.Exporter.Receipt {
        scope.mutex.lockUncancelable(scope.io);
        defer scope.mutex.unlock(scope.io);
        return scope.channel(signal).receipt;
    }

    fn stop(scope: *ScopedExporter, disposition: Shutdown) void {
        const io = scope.io;
        scope.workers.cancel(io);
        scope.mutex.lockUncancelable(io);
        var losses: [signals.len]usize = @splat(0);
        for (&scope.channels, &losses) |*state, *lost| {
            for (state.slots) |*slot| {
                switch (slot.*) {
                    .ready => |item| {
                        scope.exporter.allocator.free(item.bytes);
                        lost.* += 1;
                    },
                    .pending => lost.* += 1,
                    .skipped, .empty => {},
                }
                slot.* = .empty;
            }
            state.size = 0;
            state.charge = 0;
            state.receipt.drop(scope.exporter.registry, lost.*);
        }
        scope.mutex.unlock(io);
        for (losses) |lost| if (lost != 0) scope.exporter.loss(io, .stalled, 0, null);
        scope.mutex.lockUncancelable(io);
        scope.disposition = disposition;
        scope.phase = .closed;
        scope.changed.broadcast(io);
        scope.mutex.unlock(io);
    }

    fn reserve(scope: *ScopedExporter, signal: Signal) union(enum) { full, closed, disabled, reserved: Reservation } {
        const io = scope.io;
        scope.mutex.lockUncancelable(io);
        defer scope.mutex.unlock(io);
        const state = scope.channel(signal);
        if (scope.phase != .open or state.stopped) return .closed;
        if (state.disabled_until) |until| {
            if (scope.exporter.clock.monotonicMillis(io) < until) {
                state.receipt.drop(scope.exporter.registry, 1);
                return .disabled;
            }
        }
        const budget = @min(scope.options.queue_bytes - state.charge, scope.exporter.recordBudget(signal));
        if (state.size == state.slots.len or budget == 0 or state.admitted == std.math.maxInt(u64)) {
            state.receipt.drop(scope.exporter.registry, 1);
            return .full;
        }
        const index = (state.head + state.size) % state.slots.len;
        state.slots[index] = .pending;
        state.size += 1;
        state.admitted += 1;
        state.charge += budget;
        return .{ .reserved = .{ .index = index, .budget = budget } };
    }

    fn finish(scope: *ScopedExporter, signal: Signal, token: Reservation, captured: ?Captured) Offer {
        const io = scope.io;
        scope.mutex.lockUncancelable(io);
        defer scope.mutex.unlock(io);
        if (scope.phase == .aborting or scope.phase == .closed) {
            if (captured) |record| scope.exporter.allocator.free(record.bytes);
            return .closed;
        }
        const state = scope.channel(signal);
        state.charge -= token.budget;
        if (captured) |record| {
            state.slots[token.index] = .{ .ready = record };
            state.charge += record.bytes.len;
        } else {
            state.slots[token.index] = .skipped;
            state.receipt.drop(scope.exporter.registry, 1);
        }
        scope.changed.broadcast(io);
        return if (captured == null) .dropped else .queued;
    }

    fn runWorker(scope: *ScopedExporter, signal: Signal) Io.Cancelable!void {
        const io = scope.io;
        defer {
            scope.mutex.lockUncancelable(io);
            scope.channel(signal).stopped = true;
            scope.live -= 1;
            scope.changed.broadcast(io);
            scope.mutex.unlock(io);
        }
        while (try scope.take(signal)) |job| {
            var receipt: otlp.Exporter.Receipt = .{};
            const result = if (job.discard) blk: {
                receipt.drop(scope.exporter.registry, job.records.len);
                break :blk {};
            } else scope.exporter.exportCaptured(io, signal, job.records, job.deadline, &receipt);
            for (job.records) |record| scope.exporter.allocator.free(record.bytes);
            var canceled = false;
            if (result) |_| {} else |err| {
                canceled = err == error.Canceled;
                scope.exporter.loss(io, if (canceled) .stalled else .failed, 0, null);
            }
            if (!canceled and job.sample) canceled = scope.sampleMetrics(job.deadline, &receipt);
            scope.settle(signal, job, receipt);
            if (canceled) return error.Canceled;
        }
    }

    fn take(scope: *ScopedExporter, signal: Signal) Io.Cancelable!?Job {
        const io = scope.io;
        try scope.mutex.lock(io);
        defer scope.mutex.unlock(io);
        const state = scope.channel(signal);
        while (scope.phase == .open or scope.phase == .closing) {
            const closing = scope.phase == .closing;
            const now = scope.exporter.clock.monotonicMillis(io);
            const due = now >= state.due;
            if (state.disabled_until) |until| if (now >= until) {
                state.disabled_until = null;
            };
            const discard = state.completed < state.discard_through;
            if (state.disabled_until != null and state.sample_completed < state.sample_requested) {
                state.sample_completed = state.sample_requested;
                scope.changed.broadcast(io);
            }
            const sample = !discard and state.disabled_until == null and signal == .metrics and scope.options.metrics != null and (due or
                state.sample_requested != state.sample_completed or (closing and !state.closing_sampled));
            if (due) state.due = now +| scope.interval(signal);
            if (due or closing or discard or state.size == state.slots.len or state.completed < state.force or sample) {
                var consumed: usize = 0;
                var sent: usize = 0;
                while (state.size != 0) {
                    if (discard and state.completed + consumed == state.discard_through) break;
                    const slot = &state.slots[state.head];
                    switch (slot.*) {
                        .pending, .empty => break,
                        .skipped => {},
                        .ready => |record| {
                            state.work[sent] = record;
                            state.charge -= record.bytes.len;
                            sent += 1;
                        },
                    }
                    slot.* = .empty;
                    state.head = (state.head + 1) % state.slots.len;
                    state.size -= 1;
                    consumed += 1;
                }
                if (consumed != 0 or sample) {
                    if (closing and sample) state.closing_sampled = true;
                    return .{ .records = state.work[0..sent], .consumed = consumed, .discard = discard, .sample = sample, .sampled = state.sample_requested, .deadline = scope.deadline };
                }
                if (closing and state.size == 0) return null;
            }
            const timeout = if (closing) Io.Timeout.none else timeoutAfter(@intCast(@min(@max(1, state.due -| now), std.math.maxInt(u32))));
            scope.changed.waitTimeout(io, &scope.mutex, timeout) catch |err| switch (err) {
                error.Timeout => continue,
                error.Canceled => return error.Canceled,
            };
        }
        return null;
    }

    fn sampleMetrics(scope: *ScopedExporter, deadline: ?Io.Clock.Timestamp, receipt: *otlp.Exporter.Receipt) bool {
        const source = scope.options.metrics orelse return false;
        var scratch: std.heap.ArenaAllocator = .init(scope.exporter.allocator);
        defer scratch.deinit();
        const records = source.snapshot(source.context, scratch.allocator(), scope.io) catch |err| {
            scope.exporter.loss(scope.io, if (err == error.Canceled) .stalled else .failed, 0, null);
            return err == error.Canceled;
        };
        var sampled: otlp.Exporter.Receipt = .{};
        const result = scope.exporter.exportSnapshot(scope.io, .metrics, records, deadline, &sampled);
        if (result) |_| {} else |err| {
            scope.exporter.loss(scope.io, if (err == error.Canceled) .stalled else .failed, 0, null);
        }
        addReceipt(receipt, sampled);
        if (result) |_| return false else |err| return err == error.Canceled;
    }

    fn settle(scope: *ScopedExporter, signal: Signal, job: Job, receipt: otlp.Exporter.Receipt) void {
        scope.mutex.lockUncancelable(scope.io);
        defer scope.mutex.unlock(scope.io);
        const state = scope.channel(signal);
        state.completed += job.consumed;
        if (job.sample) state.sample_completed = job.sampled;
        if (receipt.transport_failure) {
            state.disabled_until = scope.exporter.clock.monotonicMillis(scope.io) +| disable_ms;
            state.discard_through = state.admitted;
        }
        addReceipt(&state.receipt, receipt);
        scope.changed.broadcast(scope.io);
    }

    fn channel(scope: *ScopedExporter, signal: Signal) *Channel {
        return &scope.channels[@backingInt(signal)];
    }

    fn completed(scope: *ScopedExporter, targets: [signals.len]u64) bool {
        for (&scope.channels, targets) |*state, target| if (state.completed < target) return false;
        return true;
    }

    fn interval(scope: *const ScopedExporter, signal: Signal) u32 {
        return scope.options.export_interval_ms orelse switch (signal) {
            .logs => 1000,
            .traces => 5000,
            .metrics => 10_000,
        };
    }
};

const Reservation = struct { index: usize, budget: usize };
const Slot = union(enum) { empty, pending, skipped, ready: Captured };
const Job = struct { records: []const Captured, consumed: usize, discard: bool, sample: bool, sampled: u64, deadline: ?Io.Clock.Timestamp };
const Channel = struct {
    slots: []Slot,
    work: []Captured,
    head: usize = 0,
    size: usize = 0,
    charge: usize = 0,
    due: i64 = 0,
    admitted: u64 = 0,
    completed: u64 = 0,
    force: u64 = 0,
    discard_through: u64 = 0,
    disabled_until: ?i64 = null,
    sample_requested: u64 = 0,
    sample_completed: u64 = 0,
    closing_sampled: bool = false,
    stopped: bool = false,
    receipt: otlp.Exporter.Receipt = .{},
};

fn timeoutAfter(milliseconds: u32) Io.Timeout {
    return .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(milliseconds) } };
}

fn addReceipt(total: *otlp.Exporter.Receipt, one: otlp.Exporter.Receipt) void {
    total.records_sent +|= one.records_sent;
    total.records_dropped +|= one.records_dropped;
    total.rejected_spans +|= one.rejected_spans;
    total.rejected_log_records +|= one.rejected_log_records;
    total.rejected_data_points +|= one.rejected_data_points;
    total.unreadable_responses +|= one.unreadable_responses;
    total.successful_requests +|= one.successful_requests;
    total.transport_failure = total.transport_failure or one.transport_failure;
}
