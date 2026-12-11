//! One durable trigger tick, scoped to a bounded set of cancelable dispatches.
const std = @import("std");
const common = @import("common.zig");
const calendar = @import("calendar.zig");
const schedule = @import("schedule.zig");
const claim = @import("claim.zig");
const storage = @import("store_support.zig");
const Allocator = std.mem.Allocator;
const Error = common.Error;

pub const default_host = "local";
pub const default_concurrency = 4;
pub const default_retention_ms = 30 * 24 * 60 * 60 * 1000;
pub const default_stale_after_ms = 5 * 60 * 1000;
const prune_interval_ms = 60 * 60 * 1000;

pub const RunState = enum { active, completed, failed, cancelled, missing };
pub const StartInput = struct { flow_id: []const u8, input: std.json.Value, idempotency_key: []const u8 };

/// Operations cooperate with std.Io cancellation and may run on parallel workers.
/// A successful start copies its run ID into the passed scratch allocator.
/// Starting twice with the same key must return the same durable run.
pub const Runner = struct {
    context: ?*anyopaque = null,
    start: *const fn (?*anyopaque, Allocator, std.Io, StartInput) Error![]const u8,
    inspect: *const fn (?*anyopaque, std.Io, []const u8) Error!RunState,
    cancel: *const fn (?*anyopaque, std.Io, []const u8) Error!void,
};

pub const Options = struct {
    since: ?i64 = null,
    host: []const u8 = default_host,
    concurrency: usize = default_concurrency,
    fire_retention_ms: i64 = default_retention_ms,
    stale_after_ms: i64 = default_stale_after_ms,
    start_timeout_ms: u32 = 4 * 60 * 1000,
    inspect_timeout_ms: u32 = 30 * 1000,
    cancel_timeout_ms: u32 = 30 * 1000,

    pub fn validate(options: Options) Error!void {
        if (!storage.validId(options.host) or options.concurrency == 0) return error.InvalidOptions;
        if (options.since) |since| if (@abs(since) > common.max_safe_integer) return error.InvalidOptions;
        if (options.fire_retention_ms <= 0 or options.fire_retention_ms > common.max_safe_integer or
            options.stale_after_ms <= 0 or options.stale_after_ms > common.max_safe_integer or
            options.start_timeout_ms == 0 or options.inspect_timeout_ms == 0 or options.cancel_timeout_ms == 0)
            return error.InvalidOptions;
    }
};

pub const Ticked = struct { at: i64, watermark: ?i64 };

pub const Observer = struct {
    context: ?*anyopaque = null,
    failure: *const fn (?*anyopaque, Event) void,

    pub const Event = struct {
        stage: enum { heartbeat, prune, worker_start, declaration, dispatch, launch, compensation, reconciliation },
        err: Error,
        trigger_id: ?[]const u8 = null,
        occurrence: ?i64 = null,
    };

    pub const discard: Observer = .{ .failure = ignore };

    fn ignore(_: ?*anyopaque, _: Event) void {}
};

pub fn idempotencyKey(allocator: Allocator, trigger_id: []const u8, occurrence: i64) Error![]u8 {
    const iso = try calendar.iso(allocator, occurrence);
    defer allocator.free(iso);
    return std.fmt.allocPrint(allocator, "{s}:{s}", .{ trigger_id, iso });
}

/// The injected store type provides the synchronous operations of SqlStore.
/// Backing allocator, runner, clock and observer must support worker concurrency.
pub fn Service(comptime Store: type) type {
    return struct {
        store: Store,
        clock: common.Clock,
        runner: Runner,
        observer: Observer,

        const Self = @This();

        /// Returns after every launch is recorded or compensated. A later tick inspects durable runs.
        pub fn tick(service: Self, allocator: Allocator, io: std.Io, options: Options) Error!Ticked {
            try options.validate();
            try io.checkCancel();
            const at = service.now(io);
            if (!common.validDate(at)) return error.InvalidOptions;
            service.store.heartbeat(options.host, at) catch |err| {
                if (err == error.Canceled) return err;
                service.report(.{ .stage = .heartbeat, .err = err });
            };
            if (options.since == null or @divFloor(options.since.?, prune_interval_ms) != @divFloor(at, prune_interval_ms)) {
                const cutoff = @max(at - options.fire_retention_ms, -common.max_safe_integer);
                _ = service.store.pruneFires(cutoff) catch |err| blk: {
                    if (err == error.Canceled) return err;
                    service.report(.{ .stage = .prune, .err = err });
                    break :blk 0;
                };
            }
            var listing = try service.store.list(allocator);
            defer listing.deinit();
            const count = @min(options.concurrency, listing.items.len);
            if (count == 0) return .{ .at = at, .watermark = at };
            var work: Worker = .{ .service = service, .allocator = allocator, .io = io, .options = options, .rows = listing.items };
            var group: std.Io.Group = .init;
            defer group.cancel(io);
            // Reserve the worker slots before a worker can claim an occurrence.
            // Group.async can run inline and block before its peers are started.
            for (1..count) |_| {
                group.concurrent(io, Worker.run, .{&work}) catch {
                    service.report(.{ .stage = .worker_start, .err = error.RunnerUnavailable });
                    return error.RunnerUnavailable;
                };
            }
            work.ready.set(io);
            try work.run();
            try group.await(io);
            if (work.canceled.load(.acquire)) return error.Canceled;
            return .{ .at = at, .watermark = if (work.clean.load(.acquire)) at else options.since };
        }

        const Worker = struct {
            service: Self,
            allocator: Allocator,
            io: std.Io,
            options: Options,
            rows: []const Store.Listed,
            ready: std.Io.Event = .unset,
            index: std.atomic.Value(usize) = .init(0),
            clean: std.atomic.Value(bool) = .init(true),
            canceled: std.atomic.Value(bool) = .init(false),

            fn run(work: *Worker) std.Io.Cancelable!void {
                try work.ready.wait(work.io);
                while (true) {
                    work.io.checkCancel() catch |err| {
                        work.canceled.store(true, .release);
                        return err;
                    };
                    const index = work.index.fetchAdd(1, .monotonic);
                    if (index >= work.rows.len) return;
                    const row = work.rows[index];
                    const entry = row.entry catch |err| {
                        work.service.report(.{ .stage = .declaration, .err = err, .trigger_id = row.id });
                        continue;
                    };
                    var arena: std.heap.ArenaAllocator = .init(work.allocator);
                    defer arena.deinit();
                    work.service.process(arena.allocator(), work.io, work.options, entry, null, false) catch |err| {
                        if (err == error.Canceled) {
                            work.canceled.store(true, .release);
                            return error.Canceled;
                        }
                        work.clean.store(false, .release);
                        work.service.report(.{ .stage = .dispatch, .err = err, .trigger_id = row.id });
                    };
                }
            }
        };

        fn process(
            service: Self,
            allocator: Allocator,
            io: std.Io,
            options: Options,
            entry: Store.Entry,
            observed: ?i64,
            refreshed: bool,
        ) Error!void {
            const at = service.now(io);
            const trigger = entry.trigger;
            const running = try service.recover(allocator, io, options, entry);
            if (!trigger.enabled) return;
            const resumed = if ((entry.pending_at != null or entry.active_run_id != null) and
                (!running or trigger.schedule.overlap == .supersede))
                try service.resumePending(allocator, io, options, entry)
            else
                null;

            const since = observed orelse if (options.since) |seed|
                @max(seed, entry.last_fired_at orelse entry.registered_at orelse seed)
            else
                null;
            const due = try schedule.due(allocator, entry.schedule(), at, since, options.stale_after_ms);
            defer due.deinit(allocator);
            if (due.abandoned_backlog) service.report(.{
                .stage = .dispatch,
                .err = error.CatchUpBoundExceeded,
                .trigger_id = trigger.id,
            });
            var dispatched = since;
            var failure: ?Error = null;
            for (due.occurrences) |occurrence| {
                if (resumed == occurrence) continue;
                service.dispatchOnce(allocator, io, options, entry, occurrence) catch |err| {
                    if (err == error.Canceled) return err;
                    if (err == error.RevisionMismatch) {
                        if (refreshed or failure != null) return err;
                        var current = (try service.store.get(allocator, trigger.id)) orelse return err;
                        defer current.deinit();
                        if (current.revision == entry.revision) return err;
                        try service.process(allocator, io, options, current, dispatched, true);
                        return err;
                    }
                    service.report(.{ .stage = .dispatch, .err = err, .trigger_id = trigger.id, .occurrence = occurrence });
                    if (failure == null) failure = err;
                    continue;
                };
                if (failure == null) dispatched = occurrence;
            }
            if (failure) |err| return err;
        }

        fn recover(service: Self, allocator: Allocator, io: std.Io, options: Options, entry: Store.Entry) Error!bool {
            if (entry.active_run_id == null) return false;
            const trigger = entry.trigger.id;
            var active = (try service.store.activeRun(allocator, trigger)) orelse return false;
            defer active.deinit();
            if (claim.isReservation(active.run_id)) return true;
            const state = try deadline(io, options.inspect_timeout_ms, service.runner.inspect, .{ service.runner.context, io, active.run_id });
            if (state == .active) return true;
            if (try service.store.activeOccurrence(allocator, trigger, active.run_id)) |occurrence| {
                const detail = switch (state) {
                    .completed => null,
                    .active => return true,
                    .failed => try std.fmt.allocPrint(allocator, "Run {s} failed", .{active.run_id}),
                    .cancelled => try std.fmt.allocPrint(allocator, "Run {s} was cancelled", .{active.run_id}),
                    .missing => try std.fmt.allocPrint(allocator, "Run {s} is unknown to the runner", .{active.run_id}),
                };
                defer if (detail) |bytes| allocator.free(bytes);
                try service.store.recordResult(.{ .trigger_id = trigger, .result = .{
                    .occurrence = occurrence,
                    .outcome = if (state == .completed) .completed else .failed,
                    .run_id = active.run_id,
                }, .detail = detail });
            } else try service.store.clearActive(trigger, active.run_id);
            return false;
        }

        fn resumePending(service: Self, allocator: Allocator, io: std.Io, options: Options, entry: Store.Entry) Error!?i64 {
            var receipt = (service.store.claimPending(allocator, .{
                .trigger_id = entry.trigger.id,
                .expected_revision = entry.revision,
            }) catch |err| {
                if (err != error.RevisionMismatch) return err;
                var current = (try service.store.get(allocator, entry.trigger.id)) orelse return err;
                defer current.deinit();
                if (current.revision == entry.revision) return err;
                var updated = (try service.store.claimPending(allocator, .{
                    .trigger_id = current.trigger.id,
                    .expected_revision = current.revision,
                })) orelse return null;
                defer updated.deinit();
                try service.dispatch(allocator, io, options, current, updated.occurrence, updated.claim);
                return updated.occurrence;
            }) orelse return null;
            defer receipt.deinit();
            try service.dispatch(allocator, io, options, entry, receipt.occurrence, receipt.claim);
            return receipt.occurrence;
        }

        fn dispatchOnce(
            service: Self,
            allocator: Allocator,
            io: std.Io,
            options: Options,
            entry: Store.Entry,
            occurrence: i64,
        ) Error!void {
            var receipt = try service.store.claimFire(allocator, .{
                .trigger_id = entry.trigger.id,
                .occurrence = occurrence,
                .expected_revision = entry.revision,
            });
            defer receipt.deinit();
            return service.dispatch(allocator, io, options, entry, occurrence, receipt.claim);
        }

        fn dispatch(
            service: Self,
            allocator: Allocator,
            io: std.Io,
            options: Options,
            entry: Store.Entry,
            occurrence: i64,
            decision: claim.Claim,
        ) Error!void {
            const reservation = switch (decision) {
                .unclaimed, .skip, .buffer => return,
                .fire, .supersede => |reservation| reservation,
            };
            const restore = Store.Restore{
                .trigger_id = entry.trigger.id,
                .occurrence = occurrence,
                .reservation_id = reservation.reservation_id,
            };
            if (decision == .supersede) {
                if (reservation.active_run_id) |prior| {
                    if (!claim.isReservation(prior)) service.supersede(allocator, io, options, entry.trigger.id, prior) catch |err| {
                        if (err == error.Canceled) return err;
                        try service.compensate(restore);
                        return err;
                    };
                }
            }
            return service.launch(allocator, io, options, entry, restore);
        }

        fn supersede(service: Self, allocator: Allocator, io: std.Io, options: Options, trigger: []const u8, run: []const u8) Error!void {
            const occurrence = try service.store.activeOccurrence(allocator, trigger, run);
            try deadline(io, options.cancel_timeout_ms, service.runner.cancel, .{ service.runner.context, io, run });
            if (occurrence) |instant| try service.store.recordResult(.{ .trigger_id = trigger, .result = .{
                .occurrence = instant,
                .outcome = .superseded,
                .run_id = run,
            } });
        }

        fn launch(service: Self, allocator: Allocator, io: std.Io, options: Options, entry: Store.Entry, restore: Store.Restore) Error!void {
            const trigger = entry.trigger;
            const key = idempotencyKey(allocator, trigger.id, restore.occurrence) catch |err| {
                try service.compensate(restore);
                return err;
            };
            defer allocator.free(key);
            const started = deadline(io, options.start_timeout_ms, service.runner.start, .{ service.runner.context, allocator, io, StartInput{
                .flow_id = trigger.flow_id,
                .input = trigger.input,
                .idempotency_key = key,
            } }) catch |err| {
                if (err == error.Canceled) return err;
                service.report(.{ .stage = .launch, .err = err, .trigger_id = trigger.id, .occurrence = restore.occurrence });
                switch (err) {
                    error.RunnerUnavailable, error.RunnerTimeout, error.OutOfMemory => try service.compensate(restore),
                    else => try service.failed(restore, err),
                }
                return;
            };
            if (!storage.validId(started) or std.mem.trim(u8, started, " \t\r\n").len == 0 or claim.isReservation(started)) {
                service.report(.{ .stage = .launch, .err = error.Runner, .trigger_id = trigger.id, .occurrence = restore.occurrence });
                return service.failed(restore, error.Runner);
            }
            service.store.recordResult(.{ .trigger_id = trigger.id, .result = .{
                .occurrence = restore.occurrence,
                .outcome = .launched,
                .run_id = started,
                .reservation_id = restore.reservation_id,
            } }) catch |err| switch (err) {
                error.Canceled => return err,
                error.StaleOwner => {
                    service.report(.{ .stage = .reconciliation, .err = err, .trigger_id = trigger.id, .occurrence = restore.occurrence });
                    try service.reconcile(allocator, io, options, restore, started);
                },
                else => {
                    service.report(.{ .stage = .launch, .err = err, .trigger_id = trigger.id, .occurrence = restore.occurrence });
                    try service.compensate(restore);
                },
            };
        }

        fn failed(service: Self, restore: Store.Restore, err: Error) Error!void {
            return service.store.recordResult(.{ .trigger_id = restore.trigger_id, .result = .{
                .occurrence = restore.occurrence,
                .outcome = .failed,
                .reservation_id = restore.reservation_id,
            }, .detail = @errorName(err) });
        }

        fn compensate(service: Self, restore: Store.Restore) Error!void {
            service.store.restorePending(restore) catch |err| {
                if (err == error.Canceled) return err;
                service.report(.{ .stage = .compensation, .err = err, .trigger_id = restore.trigger_id, .occurrence = restore.occurrence });
                if (err != error.StaleOwner) return err;
            };
        }

        fn reconcile(service: Self, allocator: Allocator, io: std.Io, options: Options, restore: Store.Restore, started: []const u8) Error!void {
            const held = try service.store.inspectActive(allocator, restore.trigger_id);
            defer if (held) |id| allocator.free(id);
            if (held) |id| {
                if (std.mem.eql(u8, id, started) or claim.reservationOccurrence(id) == restore.occurrence) return;
            }
            return deadline(io, options.cancel_timeout_ms, service.runner.cancel, .{ service.runner.context, io, started });
        }

        fn now(service: Self, io: std.Io) i64 {
            return service.clock.now(service.clock.context, io);
        }

        fn report(service: Self, event: Observer.Event) void {
            service.observer.failure(service.observer.context, event);
        }
    };
}

fn deadline(io: std.Io, milliseconds: u32, callback: anytype, args: anytype) @typeInfo(@typeInfo(@TypeOf(callback)).pointer.child).@"fn".return_type.? {
    const Callback = @TypeOf(callback);
    const Answer = @typeInfo(@typeInfo(Callback).pointer.child).@"fn".return_type.?;
    const Args = @TypeOf(args);
    const Invocation = struct {
        fn run(call: Callback, arguments: Args) Answer {
            return @call(.auto, call, arguments);
        }
    };
    const Completion = union(enum) {
        answer: Answer,
        timer: std.Io.Cancelable!void,
    };
    var slots: [2]Completion = undefined;
    var choice: std.Io.Select(Completion) = .init(io, &slots);
    defer choice.cancelDiscard();
    choice.concurrent(.timer, std.Io.sleep, .{ io, .fromMilliseconds(milliseconds), .awake }) catch return error.RunnerUnavailable;
    choice.concurrent(.answer, Invocation.run, .{ callback, args }) catch return error.RunnerUnavailable;
    return switch (try choice.await()) {
        .answer => |answer| answer,
        .timer => |timer| blk: {
            try timer;
            break :blk error.RunnerTimeout;
        },
    };
}
