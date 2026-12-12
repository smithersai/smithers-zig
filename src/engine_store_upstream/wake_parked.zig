//! Heartbeat-driven repair of actionable parked rows in the durable ledger.
const std = @import("std");
const runs = @import("../run_store_upstream.zig");
const waits = @import("waits.zig");
const waiting = @import("wake_parked_sql.zig");
const wake = @import("wake_bus.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = waiting.Error || runs.RunStoreError || waits.Error || error{ InvalidWakeClock, WakeDeliveryFailed };
pub const Lane = enum { released, cancel_requested, timer };
pub const Request = struct {
    run_id: []const u8,
    mode: enum { resumed, immediate },
    lane: Lane,
};

pub const Host = struct {
    context: ?*anyopaque,
    /// Each request re-enters the normal claim, ownership, and cancellation path.
    /// Returning an error leaves this page eligible for re-delivery.
    schedule: *const fn (?*anyopaque, Io, Request) Error!void,
    registered: *const fn (?*anyopaque, Io, []const u8) Error!bool,
    /// Commit due clock/deferred writes before publishing a corresponding wake.
    fire_due_clocks: ?*const fn (?*anyopaque, Allocator, Io, []const u8, []const u8) Error!void = null,
};

pub const Observer = struct {
    context: ?*anyopaque = null,
    report: *const fn (?*anyopaque, Diagnostic) void = ignore,

    pub const Diagnostic = struct {
        lane: Lane,
        issue: union(enum) { malformed_rows: usize, unreadable_run: []const u8, failed_page: Error },
    };

    fn ignore(_: ?*anyopaque, _: Diagnostic) void {}
};

pub const Sleeper = struct {
    context: ?*anyopaque = null,
    wait: *const fn (?*anyopaque, Io, u32) Io.Cancelable!void = sleep,

    fn sleep(_: ?*anyopaque, io: Io, interval_ms: u32) Io.Cancelable!void {
        try io.sleep(.fromMilliseconds(interval_ms), .awake);
    }
};

pub const default_interval_ms = @import("../ownership.zig").heartbeat_interval_ms;

pub const Sweeper = struct {
    allocator: Allocator,
    parked: waiting.Store,
    runs: runs.Store,
    waits: waits.Store,
    clock: runs.Clock,
    host: Host,
    observer: Observer = .{},
    limit: usize = waiting.default_limit,
    cursors: [@typeInfo(Lane).@"enum".field_names.len]?[]u8 = @splat(null),

    /// Only one caller advances this driver's lane cursors at a time.
    pub fn deinit(sweeper: *Sweeper) void {
        for (&sweeper.cursors) |*cursor| {
            if (cursor.*) |bytes| sweeper.allocator.free(bytes);
            cursor.* = null;
        }
    }

    pub fn turn(sweeper: *Sweeper, io: Io, lane: Lane) Error!void {
        try io.checkCancel();
        const filter: waiting.Filter = switch (lane) {
            .released => .{ .reason = "released" },
            .cancel_requested => .{ .cancel_requested = true },
            .timer => .{ .reason = "timer", .due_before_ms = try sweeper.now(io) },
        };
        const cursor = &sweeper.cursors[@backingInt(lane)];
        var result = try sweeper.parked.page(sweeper.allocator, filter, .{
            .limit = sweeper.limit,
            .after_run_id = cursor.*,
            .include_request = false,
        });
        defer result.deinit();
        if (result.skipped != 0) sweeper.diagnose(lane, .{ .malformed_rows = result.skipped });
        for (result.rows) |row| {
            try io.checkCancel();
            try sweeper.visit(io, lane, row);
        }
        const next = if (result.next_after_run_id) |key| try sweeper.allocator.dupe(u8, key) else null;
        if (cursor.*) |previous| sweeper.allocator.free(previous);
        cursor.* = next;
    }

    /// Keep other lanes available when a temporary read or host failure
    /// delays one page. Cancellation terminates the loop and preserves cursors.
    pub fn tick(sweeper: *Sweeper, io: Io) Io.Cancelable!void {
        try io.checkCancel();
        for ([_]Lane{ .released, .cancel_requested, .timer }) |lane| {
            sweeper.turn(io, lane) catch |err| {
                if (err == error.Canceled) return error.Canceled;
                sweeper.diagnose(lane, .{ .failed_page = err });
            };
        }
    }

    pub fn run(sweeper: *Sweeper, io: Io, sleeper: Sleeper, interval_ms: u32) Error!void {
        if (interval_ms == 0) return error.InvalidWakeClock;
        while (true) {
            try io.checkCancel();
            try sleeper.wait(sleeper.context, io, interval_ms);
            try sweeper.tick(io);
        }
    }

    fn now(sweeper: *Sweeper, io: Io) Error!i64 {
        const time = try sweeper.clock.now_ms(sweeper.clock.context, io);
        if (!@import("../run_store_upstream/model.zig").validTime(time)) return error.InvalidWakeClock;
        return time;
    }

    fn visit(sweeper: *Sweeper, io: Io, lane: Lane, wait: waiting.Row) Error!void {
        var saved = sweeper.runs.get(sweeper.allocator, wait.run_id) catch |err| switch (err) {
            error.NotFoundRow => return,
            error.DecodeFailed => {
                sweeper.diagnose(lane, .{ .unreadable_run = wait.run_id });
                return;
            },
            else => return err,
        };
        defer saved.deinit();
        const row = saved.row;
        if (row.snapshot.status != .suspended) return;
        const cancelled = row.cancel_requested_at_ms != null;
        if (lane != .timer) {
            if (!cancelled and lane != .released) return;
            return sweeper.host.schedule(sweeper.host.context, io, .{
                .run_id = row.run_id,
                .mode = if (cancelled) .immediate else .resumed,
                .lane = lane,
            });
        }

        const state = flowName(sweeper.allocator, row.state_json) catch |err| switch (err) {
            error.DecodeFailed => {
                sweeper.diagnose(lane, .{ .unreadable_run = row.run_id });
                return;
            },
            else => return err,
        };
        defer state.deinit();
        const flow = state.value.flowName;
        if (!try sweeper.host.registered(sweeper.host.context, io, flow)) return;
        var ready = try sweeper.waits.completedDeferreds(sweeper.allocator, .{ .flow_name = flow, .execution_id = row.run_id });
        defer ready.deinit();
        if (ready.value.rows.len != 0) return sweeper.host.schedule(sweeper.host.context, io, .{
            .run_id = row.run_id,
            .mode = .resumed,
            .lane = .timer,
        });
        if (sweeper.host.fire_due_clocks) |fire| try fire(sweeper.host.context, sweeper.allocator, io, flow, row.run_id);
    }

    fn diagnose(sweeper: *Sweeper, lane: Lane, issue: @FieldType(Observer.Diagnostic, "issue")) void {
        sweeper.observer.report(sweeper.observer.context, .{ .lane = lane, .issue = issue });
    }
};

const FlowHeader = struct { flowName: []const u8 };

fn flowName(allocator: Allocator, bytes: []const u8) (Allocator.Error || error{DecodeFailed})!std.json.Parsed(FlowHeader) {
    const parsed = std.json.parseFromSlice(FlowHeader, allocator, bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    errdefer parsed.deinit();
    if (!wake.validId(parsed.value.flowName)) return error.DecodeFailed;
    return parsed;
}

pub const testing = @import("wake_parked_conformance.zig");
