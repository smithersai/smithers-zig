//! Keeps a claimed run alive while a slow protocol works on it.
const std = @import("std");
const run_store = @import("../run_store_upstream.zig");
const ownership = @import("../ownership.zig");
const travel = @import("../time_travel.zig");
const run_port = @import("runs.zig");

const Error = travel.TimeTravelError;
const Operation = travel.Operation;

pub const Clock = struct {
    context: ?*anyopaque = null,
    now_fn: *const fn (?*anyopaque, std.Io) i64 = wallMillis,

    pub fn now(clock: Clock, io: std.Io) i64 {
        return clock.now_fn(clock.context, io);
    }

    fn wallMillis(_: ?*anyopaque, io: std.Io) i64 {
        const nanoseconds = std.Io.Clock.real.now(io).nanoseconds;
        return std.math.cast(i64, @divFloor(nanoseconds, std.time.ns_per_ms)) orelse std.math.maxInt(i64);
    }
};

pub const Timing = struct {
    interval_ms: u32 = ownership.heartbeat_interval_ms,
    /// How long writes may go unconfirmed before ownership is checked again.
    tolerance_ms: u32 = ownership.heartbeat_write_tolerance_ms,
};

/// A claim stamps one heartbeat and nothing else renews it, so a compensation
/// slower than the steal cutoff would lose the run without this. The value must
/// not move between `start` and `stop`.
pub const Lease = struct {
    io: std.Io,
    runs: run_port.Runs,
    clock: Clock,
    timing: Timing,
    run_id: []const u8,
    owner: ownership.OwnerId,
    lost: std.Io.Event = .unset,
    released: std.atomic.Value(bool) = .init(false),
    task: ?std.Io.Future(void) = null,

    pub fn start(lease: *Lease, op: *Operation) Error!void {
        lease.task = lease.io.concurrent(supervise, .{lease}) catch
            return op.refuse(error.Unknown, "the host cannot renew the lease on run {s} while it works", .{lease.run_id});
    }

    pub fn stop(lease: *Lease) void {
        if (lease.task) |*task| task.cancel(lease.io);
        lease.task = null;
    }

    /// Marks the next loss as intended. The transition that gives the run back
    /// ends its heartbeat.
    pub fn releasing(lease: *Lease) void {
        lease.released.store(true, .release);
    }

    /// Runs `body` until it returns or the run is lost, whichever is first. The
    /// body has always stopped by the time this returns.
    pub fn guard(lease: *Lease, op: *Operation, comptime body: anytype, args: anytype) @typeInfo(@TypeOf(body)).@"fn".return_type.? {
        const Response = @typeInfo(@TypeOf(body)).@"fn".return_type.?;
        const Completion = union(enum) { body: Response, lapse: std.Io.Cancelable!void };
        if (lease.lost.isSet()) return lease.fenceLost(op);
        var queue: [2]Completion = undefined;
        var choice = std.Io.Select(Completion).init(lease.io, &queue);
        defer choice.cancelDiscard();
        choice.concurrent(.lapse, std.Io.Event.wait, .{ &lease.lost, lease.io }) catch return lease.unguarded(op);
        choice.concurrent(.body, body, args) catch return lease.unguarded(op);
        while (true) {
            const first = choice.await() catch {
                while (choice.cancel()) |late| if (late == .body) {
                    const done = late.body catch |err| return err;
                    lease.io.recancel();
                    return done;
                };
                return error.Canceled;
            };
            switch (first) {
                .body => |result| return result,
                .lapse => {
                    if (lease.released.load(.acquire)) continue;
                    while (choice.cancel()) |_| {}
                    return lease.fenceLost(op);
                },
            }
        }
    }

    fn fenceLost(lease: *Lease, op: *Operation) Error {
        return op.refuse(error.FenceLost, "run {s} lost its ownership lease", .{lease.run_id});
    }

    fn unguarded(lease: *Lease, op: *Operation) Error {
        return op.refuse(error.Unknown, "the host cannot guard work on run {s}", .{lease.run_id});
    }

    fn supervise(lease: *Lease) void {
        var confirmed = lease.clock.now(lease.io);
        while (true) {
            const remaining = lease.timing.tolerance_ms -| lease.unconfirmed(confirmed);
            if (remaining > 0) sleep(lease.io, @min(remaining, lease.timing.interval_ms)) catch return;
            lease.pulse(&confirmed) catch |err| switch (err) {
                error.Canceled => return,
                error.Lapsed => return lease.lost.set(lease.io),
            };
        }
    }

    fn unconfirmed(lease: *Lease, confirmed: i64) u64 {
        return @intCast(@max(lease.clock.now(lease.io) -| confirmed, 0));
    }

    /// A refused renewal proves the loss at once. A failed write does not,
    /// because nobody can take the run while its last heartbeat is fresh. Once
    /// that budget is spent, one interval remains to prove ownership again.
    fn pulse(lease: *Lease, confirmed: *i64) (std.Io.Cancelable || error{Lapsed})!void {
        const age = lease.unconfirmed(confirmed.*);
        const expired = age >= lease.timing.tolerance_ms;
        const now_ms = lease.clock.now(lease.io);
        const renewal: run_store.Renewal = .{ .owner = lease.owner, .now_ms = now_ms };
        const command: run_port.Command = if (expired) .{ .reconfirm = renewal } else .{ .heartbeat = renewal };
        const outcome = lease.renew(command, if (expired) lease.timing.interval_ms else lease.timing.tolerance_ms - age) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            return if (expired) error.Lapsed;
        };
        const renewed = switch (outcome) {
            .heartbeat, .reconfirm => |result| result == .updated,
            else => false,
        };
        if (!renewed) return error.Lapsed;
        confirmed.* = @max(confirmed.*, now_ms);
    }

    fn renew(lease: *Lease, command: run_port.Command, budget_ms: u64) (run_store.RunStoreError || error{Unconfirmed})!run_port.Outcome {
        const Completion = union(enum) { write: run_store.RunStoreError!run_port.Outcome, deadline: std.Io.Cancelable!void };
        var queue: [2]Completion = undefined;
        var choice = std.Io.Select(Completion).init(lease.io, &queue);
        defer choice.cancelDiscard();
        choice.concurrent(.deadline, sleep, .{ lease.io, budget_ms }) catch return error.Unconfirmed;
        choice.concurrent(.write, write, .{ lease, command }) catch return error.Unconfirmed;
        return switch (try choice.await()) {
            .write => |result| result,
            .deadline => error.Unconfirmed,
        };
    }
};

fn write(lease: *Lease, command: run_port.Command) run_store.RunStoreError!run_port.Outcome {
    return lease.runs.apply_fn(lease.runs.context, lease.io, lease.run_id, command);
}

fn sleep(io: std.Io, delay_ms: u64) std.Io.Cancelable!void {
    return io.sleep(.fromMilliseconds(@intCast(delay_ms)), .awake);
}
