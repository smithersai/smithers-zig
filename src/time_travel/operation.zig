//! Scratch storage and refusal detail shared by one time-travel operation.
const std = @import("std");
const journal = @import("../journal.zig");
const travel = @import("../time_travel.zig");

const Allocator = std.mem.Allocator;
const Error = travel.TimeTravelError;

/// Identity and verdict of one crossed effect that stopped a rewind. Effect
/// input and output stay out because a refusal can reach a log.
pub const BlockedEffect = struct {
    id: []const u8,
    kind: []const u8,
    tier: travel.effect_boundary.EffectTier,
    seq: journal.Seq,
    reason: []const u8,
};

/// Explains the error an operation returned. Strings live in its arena.
pub const Refusal = struct {
    message: []const u8 = "",
    /// Set when compaction already deleted the history the operation needed.
    checkpoint_seq: ?journal.Seq = null,
    blocked: []const BlockedEffect = &.{},
};

/// Results and recorded evidence live in `arena` until the caller resets it.
pub const Operation = struct {
    io: std.Io,
    arena: Allocator,
    refusal: Refusal = .{},

    pub fn text(op: *Operation, comptime format: []const u8, args: anytype) Allocator.Error![]const u8 {
        return std.fmt.allocPrint(op.arena, format, args);
    }

    pub fn refuse(op: *Operation, err: Error, comptime format: []const u8, args: anytype) Error {
        op.refusal = .{ .message = try op.text(format, args) };
        return err;
    }

    /// Wraps a dependency failure. Cancellation and exhaustion keep their code.
    pub fn wrap(op: *Operation, cause: anyerror, err: Error, comptime format: []const u8, args: anytype) Error {
        return switch (cause) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => op.refuse(err, format, args),
        };
    }

    /// The text an audit records for `err`. A port may fail without detail.
    pub fn describe(op: *const Operation, err: Error) []const u8 {
        return switch (err) {
            error.OutOfMemory => "the host ran out of memory",
            error.Canceled => "the operation was canceled",
            else => if (op.refusal.message.len != 0) op.refusal.message else @errorName(err),
        };
    }

    pub fn exceeded(op: *Operation, comptime name: []const u8, run_id: []const u8, limit: usize) Error {
        return op.refuse(
            error.LimitExceeded,
            name ++ " of {s} would read more than {d} journal entries; raise maxHistoryEntries to allow it",
            .{ run_id, limit },
        );
    }
};
