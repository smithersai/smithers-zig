//! Revision-fenced persistence for a queue position.
const std = @import("std");
const model = @import("model.zig");
const wire = @import("wire.zig");
const kernel = @import("step.zig");
const policy = @import("policy.zig");
const Allocator = std.mem.Allocator;

pub const Position = struct {
    revision: u64,
    snapshot: wire.Snapshot,

    pub fn deinit(position: *Position) void {
        position.snapshot.deinit();
        position.* = undefined;
    }
};

pub fn Queue(comptime storage: type) type {
    return struct {
        allocator: Allocator,
        io: std.Io,
        store: storage.Store,
        id: []const u8,
        config: model.Config,
        const Self = @This();

        pub fn load(queue: Self) model.Error!?Position {
            const entry = queue.store.load(queue.allocator, queue.io, queue.id) catch |err| return map(err);
            var bytes = entry orelse return null;
            defer bytes.deinit(queue.allocator);
            const snapshot = try wire.decode(queue.allocator, bytes.bytes);
            return .{ .revision = bytes.revision, .snapshot = snapshot };
        }

        pub fn save(queue: Self, expected: ?u64, state: model.State) model.Error!u64 {
            const bytes = try wire.encode(queue.allocator, state);
            defer queue.allocator.free(bytes);
            return queue.store.commit(queue.allocator, queue.io, queue.id, expected, bytes) catch |err| return map(err);
        }

        /// Applies a bounded policy round under the supplied storage revision.
        pub fn apply(queue: Self, expected: ?u64, events: []const model.Event, fuel: usize) model.Error!u64 {
            if (!wire.validConfig(queue.config)) return error.InvalidConfig;
            var current = try queue.load();
            defer if (current) |*position| position.deinit();
            const revision = if (current) |position| position.revision else null;
            if (revision != expected) return error.RevisionConflict;
            var arena = std.heap.ArenaAllocator.init(queue.allocator);
            defer arena.deinit();
            const initial = if (current) |position| position.snapshot.state else model.State.empty;
            const applied = try kernel.applyAll(arena.allocator(), queue.config, initial, events);
            const next = try policy.settle(arena.allocator(), queue.config, applied, @min(fuel, policy.settle_fuel));
            return queue.save(expected, next);
        }
    };
}

fn map(err: anyerror) model.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.RevisionConflict => error.RevisionConflict,
        error.CommitUncertain => error.CommitUncertain,
        error.RevisionOverflow => error.CounterOverflow,
        error.InvalidExecutionId, error.IntegrityMismatch, error.StateTooLarge => error.InvalidState,
        else => error.Unavailable,
    };
}
