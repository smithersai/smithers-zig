//! The composed time-travel service: replay, fork, rewind, and recovery.
const std = @import("std");
const journal = @import("../journal.zig");
const ownership = @import("../ownership.zig");
const travel = @import("../time_travel.zig");
const compensation = @import("compensation.zig");
const forks = @import("fork.zig");
const handlers = @import("compensation_handlers.zig");
const history_store = @import("history_store.zig");
const recoveries = @import("recovery.zig");
const rewinds = @import("rewind.zig");
const services_port = @import("services.zig");

const Allocator = std.mem.Allocator;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const Position = travel.Position;

pub const Options = struct {
    /// Bounds each handler or repository call.
    compensation_timeout_ms: u64 = compensation.default_timeout_ms,
    /// Bounds the whole startup recovery. Defaults to ten times the bound on
    /// one call.
    recovery_timeout_ms: ?u64 = null,
    max_history_entries: usize = travel.default_max_history_entries,
    rate_limit: ?rewinds.RateLimit = null,
    /// Borrowed until the service closes.
    handlers: []const handlers.Handler = &.{},
};

pub const ForkOptions = struct {
    workspace_root: []const u8 = forks.default_workspace_root,
    page_size: usize = travel.default_page_size,
    max_history_entries: ?usize = null,
    retain_workspace: bool = false,
    override: ?history_store.StepOverride = null,
    rebind: ?forks.Rebind = null,
};

pub const RewindOptions = struct {
    detached_children: rewinds.ChildPolicy = .block,
    page_size: usize = travel.default_page_size,
    max_history_entries: ?usize = null,
    whole_repository: bool = false,
};

/// The service borrows its ports. Results and refusals live in the arena of
/// the operation passed to each call. Calls may overlap when the ports allow.
pub const TimeTravel = struct {
    io: std.Io,
    allocator: Allocator,
    services: services_port.Services,
    options: Options,
    owner: ownership.OwnerId,
    gate: std.Io.Mutex = .init,
    lanes: std.ArrayList(Lane) = .empty,
    /// Forks that hold room for their lane.
    forking: usize = 0,

    pub const Opened = struct {
        service: TimeTravel,
        /// What startup recovery did with every audit it found open.
        recovered: []const recoveries.Outcome,
    };

    /// Settles interrupted rewinds and forgets abandoned fork lanes before the
    /// service takes new work. Release the result with `close`.
    pub fn open(op: *Operation, allocator: Allocator, services: services_port.Services, options: Options) Error!Opened {
        if (!validTimeout(options.compensation_timeout_ms))
            return op.refuse(error.Invalid, "compensationTimeout must be a finite positive duration", .{});
        const recovery_ms = options.recovery_timeout_ms orelse @min(options.compensation_timeout_ms *| 10, travel.max_safe_integer);
        if (!validTimeout(recovery_ms)) return op.refuse(error.Invalid, "recoveryTimeout must be a finite positive duration", .{});
        _ = try resolveLimit(op, options.max_history_entries, options.max_history_entries);
        const identity = try mintIdentity(op.io, allocator, services.now(op));
        errdefer allocator.free(identity);
        var service: TimeTravel = .{
            .io = op.io,
            .allocator = allocator,
            .services = services,
            .options = options,
            .owner = .{ .host_id = identity, .pid = 0, .nonce = identity },
        };
        service.services.registry = try .init(op, options.handlers);
        const recovered = try service.recover(op, recovery_ms);
        for (recovered) |outcome| switch (outcome.result) {
            .completed, .rolled_back => {},
            .busy => |refused| std.log.warn("startup recovery deferred rewind audit {s}: {s}", .{ outcome.audit_id, refused.message }),
            .failed => |refused| std.log.warn("startup recovery closed rewind audit {s} as failed: {s}", .{ outcome.audit_id, refused.message }),
        };
        try service.reclaimLanes(op);
        return .{ .service = service, .recovered = recovered };
    }

    /// Forgets the lanes of this service's forks, newest first.
    pub fn close(service: *TimeTravel) void {
        const io = service.io;
        const caller = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(caller);
        while (service.lanes.pop()) |lane| forks.forgetLane(io, service.services.workspace, lane.name());
        service.lanes.deinit(service.allocator);
        service.allocator.free(service.owner.nonce);
        service.* = undefined;
    }

    pub fn readOnly(service: *const TimeTravel) travel.ReadOnlyTimeTravel {
        return .{
            .io = service.io,
            .journal_reader = service.services.history.reader,
            .cache_reader = service.services.cache,
            .max_history_entries = service.options.max_history_entries,
        };
    }

    /// Creates a child at the frame. It never reverts an effect, so the result
    /// lists what the child may repeat.
    pub fn fork(service: *TimeTravel, op: *Operation, parent: Position, options: ForkOptions) Error!forks.Result {
        try validatePosition(op, parent);
        try rewinds.validatePageSize(op, "fork", options.page_size);
        // The lane path starts with the root, so an empty one would put the
        // lane at the filesystem root.
        if (options.workspace_root.len == 0) return op.refuse(error.Invalid, "fork workspaceRoot must be a non-empty path", .{});
        if (options.override) |override| if (override.step_key_digest.len == 0)
            return op.refuse(error.Invalid, "fork override must name a step key digest and a JSON result", .{});
        const limit = try resolveLimit(op, options.max_history_entries, service.options.max_history_entries);
        const tracked = !options.retain_workspace;
        // Room comes first, because a committed fork cannot be refused.
        if (tracked) try service.reserveLane(op.io);
        errdefer if (tracked) service.settleLane(op.io, null);
        const result = try forks.fork(op, service.services, .{
            .parent = parent,
            .workspace_root = options.workspace_root,
            .override = options.override,
            .rebind = options.rebind,
            .page_size = options.page_size,
            .max_entries = limit,
        });
        if (tracked) service.settleLane(op.io, result.workspace_name);
        return result;
    }

    /// Moves the run back to the frame and leaves it suspended there.
    pub fn rewind(service: *TimeTravel, op: *Operation, position: Position, options: RewindOptions) Error!rewinds.Result {
        try validatePosition(op, position);
        const services = service.services;
        const limit = try resolveLimit(op, options.max_history_entries, service.options.max_history_entries);
        const observed = try rewinds.validate(op, services.history, position, options.page_size, limit);
        _ = try travel.snapshot_projector.project(op, services.history, services.store, position.run_id, .{
            .up_to = position.frame.seq,
            .max_entries = limit,
        });
        return rewinds.rewind(op, services, .{
            .position = position,
            .owner = service.owner,
            .expected = observed,
            .page_size = options.page_size,
            .max_entries = limit,
            .detached_children = options.detached_children,
            .whole_repository = options.whole_repository,
            .rate_limit = service.options.rate_limit,
            .compensation_timeout_ms = service.options.compensation_timeout_ms,
        });
    }

    fn reserveLane(service: *TimeTravel, io: std.Io) Error!void {
        try service.gate.lock(io);
        defer service.gate.unlock(io);
        try service.lanes.ensureUnusedCapacity(service.allocator, service.forking + 1);
        service.forking += 1;
    }

    fn settleLane(service: *TimeTravel, io: std.Io, name: ?[]const u8) void {
        service.gate.lockUncancelable(io);
        defer service.gate.unlock(io);
        service.forking -= 1;
        const present = name orelse return;
        var lane: Lane = .{ .length = @intCast(present.len) };
        @memcpy(lane.bytes[0..present.len], present);
        service.lanes.appendAssumeCapacity(lane);
    }

    /// The deadline cancels recovery between two audits, never inside one.
    fn recover(service: *TimeTravel, op: *Operation, timeout_ms: u64) Error![]const recoveries.Outcome {
        const Completion = union(enum) { recovery: Error![]const recoveries.Outcome, deadline: std.Io.Cancelable!void };
        var queue: [2]Completion = undefined;
        var choice = std.Io.Select(Completion).init(op.io, &queue);
        defer choice.cancelDiscard();
        const options: recoveries.Options = .{ .owner = service.owner, .compensation_timeout_ms = service.options.compensation_timeout_ms };
        choice.concurrent(.deadline, sleep, .{ op.io, timeout_ms }) catch return unsupervised(op);
        choice.concurrent(.recovery, recoveries.recover, .{ op, service.services, options }) catch return unsupervised(op);
        switch (try choice.await()) {
            .recovery => |outcomes| return outcomes,
            .deadline => {
                while (choice.cancel()) |late| if (late == .recovery) return late.recovery catch break;
                return op.refuse(error.CompensationFailed, "startup recovery exceeded its deadline", .{});
            },
        }
    }

    /// A lane that cannot be forgotten keeps its reservation, so the next
    /// startup tries again.
    fn reclaimLanes(service: *TimeTravel, op: *Operation) Error!void {
        const services = service.services;
        const stale_before: u64 = @intCast(@max(services.now(op) -| forks.intent_stale_after_ms, 0));
        for (try services.store.abandonForkIntents(op, stale_before)) |intent| {
            const name = try forks.workspaceName(op.arena, intent.child_run_id);
            const workspace = services.workspace;
            workspace.vtable.forget(workspace.context, op.io, name) catch |err| {
                if (err == error.Canceled) return error.Canceled;
                std.log.warn("time travel could not forget the abandoned fork workspace {s}: {t}", .{ name, err });
                continue;
            };
            services.store.forgetForkIntent(op, intent.child_run_id, intent.reclaimed_at_ms) catch |err| {
                if (err == error.Canceled) return error.Canceled;
                std.log.warn("time travel could not forget an abandoned fork reservation: {t}", .{err});
            };
        }
    }
};

const Lane = struct {
    bytes: [forks.max_workspace_name]u8 = undefined,
    length: u8,

    fn name(lane: *const Lane) []const u8 {
        return lane.bytes[0..lane.length];
    }
};

fn sleep(io: std.Io, timeout_ms: u64) std.Io.Cancelable!void {
    return io.sleep(.fromMilliseconds(@intCast(timeout_ms)), .awake);
}

fn unsupervised(op: *Operation) Error {
    return op.refuse(error.CompensationFailed, "the host cannot run startup recovery under a deadline", .{});
}

fn validTimeout(timeout_ms: u64) bool {
    return timeout_ms != 0 and timeout_ms <= travel.max_safe_integer;
}

fn validatePosition(op: *Operation, position: Position) Error!void {
    const frame = position.frame;
    const valid = position.run_id.len != 0 and frame.lineage_id.len != 0 and frame.seq <= travel.max_safe_integer and
        std.unicode.wtf8ValidateSlice(position.run_id) and std.unicode.wtf8ValidateSlice(frame.lineage_id);
    if (!valid) return op.refuse(error.Invalid, "invalid history position", .{});
}

fn resolveLimit(op: *Operation, chosen: ?usize, fallback: usize) Error!usize {
    const limit = chosen orelse fallback;
    if (limit != 0 and limit <= travel.max_safe_integer) return limit;
    return op.refuse(error.Invalid, "maxHistoryEntries must be a positive integer, not {d}", .{limit});
}

/// The ordinal separates services of one process even when the clock and the
/// entropy repeat.
var ordinal: std.atomic.Value(u64) = .init(0);

fn mintIdentity(io: std.Io, allocator: Allocator, now_ms: i64) Allocator.Error![]u8 {
    var entropy: u64 = undefined;
    io.random(std.mem.asBytes(&entropy));
    return std.fmt.allocPrint(allocator, "time-travel:{d}:{x}:{d}", .{ now_ms, entropy, ordinal.fetchAdd(1, .monotonic) + 1 });
}
