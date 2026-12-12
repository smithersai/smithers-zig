//! Owned durable wait rows and native projections of the Effect Exit wire.
const std = @import("std");
const deferred = @import("../durable_deferred.zig");
const effect = @import("../effect_exit.zig");

const Allocator = std.mem.Allocator;

pub const DeferredAddress = deferred.Address;

pub const ClockAddress = struct {
    flow_name: []const u8,
    execution_id: []const u8,
    clock_name: []const u8,
};

pub const DeferredRow = struct {
    address: DeferredAddress,
    exit_json: []const u8,
    metadata_json: ?[]const u8 = null,
    completed_at_ms: i64,
    consumed_at_ms: ?i64 = null,

    /// Produces a typed view without changing the stored bytes or their digest.
    pub fn decodeExit(row: DeferredRow, allocator: Allocator) ExitError!OwnedExit {
        return OwnedExit.parse(allocator, row.exit_json);
    }
};

pub const DeferredInput = struct {
    address: DeferredAddress,
    exit_json: []const u8,
    metadata_json: ?[]const u8 = null,
    completed_at_ms: i64,
};

pub const DeferredDigest = struct { exit: [64]u8, metadata: ?[64]u8 };
pub const Completion = struct { row: DeferredRow, digest: DeferredDigest };
pub const CompleteDeferredOutcome = union(enum) { completed: Completion, existing: Completion, not_found };

pub const ClockRow = struct {
    address: ClockAddress,
    deferred_name: []const u8,
    due_at_ms: i64,
    completed_at_ms: ?i64 = null,
};
pub const ScheduleClockOutcome = union(enum) { scheduled: ClockRow, existing: ClockRow };
pub const CompleteClockOutcome = union(enum) { completed: ClockRow, already_completed: ClockRow, not_found };

pub const Scope = struct { flow_name: ?[]const u8 = null, execution_id: ?[]const u8 = null };
pub const FireOutcome = union(enum) {
    not_found,
    not_due,
    fired: struct { ready: CompleteDeferredOutcome, clock: CompleteClockOutcome },
};

pub fn Owned(comptime Data: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: Data,

        pub fn deinit(owned: *@This()) void {
            owned.arena.deinit();
            owned.* = undefined;
        }
    };
}

pub fn Sweep(comptime T: type) type {
    return struct { rows: []const T, skipped: usize };
}

pub const ExitError = effect.ExitError;
pub const CauseReason = effect.CauseReason;
pub const Exit = effect.Exit;
pub const OwnedExit = effect.OwnedExit;
