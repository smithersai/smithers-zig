//! Bounded last-access retention against an injected deletion transaction.
const std = @import("std");

const Allocator = std.mem.Allocator;
const Text = []const u8;

pub const batch_rows = 500;
pub const budget_ms = 60_000;
pub const days = 30;

pub const Error = Allocator.Error || std.Io.Cancelable || error{ DependencyFailed, InvalidConfiguration };
pub const Result = struct { removed: usize, backlog: bool };

pub const Clock = struct {
    context: ?*anyopaque,
    millis: *const fn (?*anyopaque, std.Io) std.Io.Cancelable!u64,
};

pub const DeleteBatch = struct {
    context: ?*anyopaque,
    /// Atomically delete up to limit rows whose last access precedes cutoff.
    remove: *const fn (?*anyopaque, Allocator, std.Io, Text, usize) Error!usize,
};

pub const Options = struct { millis: u64 = budget_ms, max_batches: usize = 1024 };

pub fn sweep(
    allocator: Allocator,
    io: std.Io,
    repository: DeleteBatch,
    clock: Clock,
    cutoff: Text,
    options: Options,
) Error!Result {
    if (options.max_batches == 0 or cutoff.len == 0 or cutoff.len > 64) return error.InvalidConfiguration;
    const started = try clock.millis(clock.context, io);
    const deadline = started +| options.millis;
    var removed: usize = 0;
    for (0..options.max_batches) |_| {
        try io.checkCancel();
        const count = try repository.remove(repository.context, allocator, io, cutoff, batch_rows);
        if (count > batch_rows) return error.DependencyFailed;
        removed = std.math.add(usize, removed, count) catch return error.DependencyFailed;
        if (count < batch_rows) return .{ .removed = removed, .backlog = false };
        const now = try clock.millis(clock.context, io);
        if (now >= deadline or now < started) break;
    }
    return .{ .removed = removed, .backlog = true };
}
