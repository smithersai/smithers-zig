//! Publishes a wake only after the caller has established its durable ledger receipt.
const std = @import("std");
const wake = @import("wake_bus.zig");

const Io = std.Io;
pub const Error = Io.Cancelable || error{ InvalidExecutionId, WakeDeliveryFailed };
pub const EngineReason = enum { deferred, clock, parent };
pub const Reason = union(enum) { engine: EngineReason, operator, delegated };

pub const Host = struct {
    context: ?*anyopaque,
    request: *const fn (?*anyopaque, Io, []const u8, EngineReason) Error!void,
};

pub const Coordinator = struct {
    context: ?*anyopaque,
    request: *const fn (?*anyopaque, Io, []const u8, Mode) Error!void,

    pub const Mode = enum { local, active_only };
};

pub const Publisher = struct {
    bus: wake.Service,
    coordinator: Coordinator,
    host: ?Host = null,
    hosted: bool = false,

    /// The caller supplies the park state observed with the durable wake.
    /// Hosted mode may notify an active round and leaves idle admission to
    /// the host. A failed handoff leaves the committed result for polling.
    pub fn committed(publisher: Publisher, io: Io, execution: []const u8, reason: Reason, parked: bool) Error!void {
        if (!wake.validId(execution)) return error.InvalidExecutionId;
        try io.checkCancel();
        if (parked and reason == .engine) {
            if (publisher.host) |host| try host.request(host.context, io, execution, reason.engine);
        }
        const coordinator = publisher.coordinator;
        try coordinator.request(coordinator.context, io, execution, if (publisher.hosted) .active_only else .local);
        publisher.bus.wake(io, execution);
    }
};
