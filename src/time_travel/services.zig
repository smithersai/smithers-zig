//! The ports that fork, rewind, and startup recovery share.
const std = @import("std");
const ownership = @import("../ownership.zig");
const travel = @import("../time_travel.zig");
const handlers = @import("compensation_handlers.zig");
const lease = @import("lease.zig");
const run_port = @import("runs.zig");

const Error = travel.TimeTravelError;
const Operation = travel.Operation;

pub const Services = struct {
    runs: run_port.Runs,
    history: travel.RunHistory,
    store: travel.HistoryStore,
    cache: travel.CacheReader,
    registry: handlers.Registry = .{},
    workspace: travel.Workspace,
    /// Decides whether the recorded owner of a run still works on it.
    liveness: ownership.LivenessCheck = .lease,
    clock: lease.Clock = .{},
    timing: lease.Timing = .{},

    pub fn now(services: Services, op: *Operation) i64 {
        return services.clock.now(op.io);
    }

    /// Returns null while the owner is alive or when nobody owns the run.
    pub fn evidence(services: Services, op: *Operation, row: run_port.Row, claimant: ownership.OwnerId, now_ms: i64) Error!?ownership.LivenessEvidence {
        const owner = row.snapshot.owner orelse return null;
        const check = services.liveness;
        const alive = try check.probe(check.context, op.io, owner, .{
            .claimant = claimant,
            .heartbeat_at_ms = row.snapshot.heartbeatAtMs,
            .now_ms = now_ms,
        });
        return if (alive) null else .{ .expected_owner = owner, .checked_at_ms = now_ms, .kind = .@"lease-expired" };
    }

    pub fn leaseOn(services: Services, op: *Operation, run_id: []const u8, owner: ownership.OwnerId) lease.Lease {
        return .{ .io = op.io, .runs = services.runs, .clock = services.clock, .timing = services.timing, .run_id = run_id, .owner = owner };
    }
};

/// Runs before each named step, so that a host can fail one on purpose.
pub fn Hook(comptime Step: type) type {
    return struct {
        context: ?*anyopaque,
        before_fn: *const fn (?*anyopaque, std.Io, Step) anyerror!void,

        pub fn run(hook: ?@This(), op: *Operation, comptime verb: []const u8, step: Step) Error!void {
            // A step boundary is where a canceled operation stops for certain.
            try op.io.checkCancel();
            const port = hook orelse return;
            port.before_fn(port.context, op.io, step) catch |err|
                return op.wrap(err, error.Unknown, verb ++ " failed at {s}", .{step.name()});
        }
    };
}
