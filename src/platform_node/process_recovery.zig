//! Reconciles persisted child receipts using explicit direct-child custody.
const std = @import("std");
const ledger = @import("process_ledger.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Liveness = enum { alive, dead, unknown };
pub const Cleanup = enum { reaped, gone };

pub const OwnedChild = struct {
    context: *anyopaque,
    /// Operates on an already verified handle. A process-number signal cannot
    /// fulfill this contract after the owner has restarted.
    reap: *const fn (*anyopaque, Io) error{CleanupFailed}!Cleanup,
    close: *const fn (*anyopaque, Io) void,
};

pub const Observation = union(enum) {
    gone,
    mismatch,
    unavailable,
    owned: OwnedChild,
};

pub const Port = struct {
    context: ?*anyopaque,
    owner: *const fn (?*anyopaque, Io, ledger.Record) Io.Cancelable!Liveness,
    /// The provider may return custody only for the same persisted birth
    /// identity and a proven child of the named owner incarnation. Its
    /// handle must keep this identity pinned through cleanup.
    observe: *const fn (?*anyopaque, Allocator, Io, ledger.Record) Io.Cancelable!Observation,
};

pub const Decision = struct {
    record: ledger.Record,
    outcome: union(enum) { reaped, refused: ledger.Refusal },
    receipt_error: ?ledger.Error = null,
};

pub const Report = struct {
    records: ledger.Records,
    decisions: []const Decision,

    pub fn deinit(report: *Report) void {
        report.records.deinit();
        report.* = undefined;
    }
};

pub fn recover(service: ledger.Ledger, allocator: Allocator, io: Io, port: Port) ledger.ReplayError!Report {
    var inherited = try service.orphans(allocator, io);
    errdefer inherited.deinit();
    const decisions = try inherited.arena.allocator().alloc(Decision, inherited.items.len);
    for (inherited.items, decisions) |record, *decision| {
        try io.checkCancel();
        decision.* = .{ .record = record, .outcome = .{ .refused = .@"identity-unverified" } };
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        const transition = try decide(service, allocator, io, port, decision);
        if (transition) |receipt| {
            service.append(allocator, io, record, receipt) catch |err| {
                decision.receipt_error = err;
            };
        }
    }
    return .{ .records = inherited, .decisions = decisions };
}

fn decide(service: ledger.Ledger, allocator: Allocator, io: Io, port: Port, decision: *Decision) Io.Cancelable!?ledger.Transition {
    const record = decision.record;
    if (record.pid == service.options.owner_pid or record.pgid == service.options.owner_pid) return refuse(decision, .@"own-group", true);
    if (record.birth == null) {
        return if (record.pgid == null)
            refuse(decision, .@"no-group", true)
        else
            refuse(decision, .@"identity-unverified", false);
    }
    if (record.owner_pid != service.options.owner_pid and
        try port.owner(port.context, io, record) != .dead) return refuse(decision, .@"owner-alive", false);
    const observed = try port.observe(port.context, allocator, io, record);
    switch (observed) {
        .gone => return refuse(decision, .@"process-gone", true),
        .mismatch => return refuse(decision, .@"identity-mismatch", true),
        .unavailable => return refuse(decision, .@"identity-unverified", false),
        .owned => |child| {
            defer child.close(child.context, io);
            const result = child.reap(child.context, io) catch return refuse(decision, .@"kill-failed", false);
            if (result == .gone) return refuse(decision, .@"process-gone", true);
            decision.outcome = .reaped;
            return .reaped;
        },
    }
}

fn refuse(decision: *Decision, reason: ledger.Refusal, terminal: bool) ?ledger.Transition {
    decision.outcome = .{ .refused = reason };
    return if (terminal) .{ .skipped = reason } else null;
}
