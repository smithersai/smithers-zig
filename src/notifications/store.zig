//! An atomic journal session used by the durable notification queue.
const std = @import("std");
const journal = @import("../journal.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Error = model.Error;

pub const History = struct {
    generation: u64 = 0,
    compacted: ?journal.Seq = null,

    pub fn eql(a: History, b: History) bool {
        return a.generation == b.generation and a.compacted == b.compacted;
    }
};

pub const Session = struct {
    context: *anyopaque,
    entries: *const fn (*anyopaque, Allocator, journal.EntriesOptions) Error!journal.EntriesPage,
    emit_unfenced: *const fn (*anyopaque, Allocator, journal.Input) Error!journal.DurableReceipt,
    history: ?*const fn (*anyopaque, []const u8) Error!History = null,
};

pub const Store = struct {
    context: *const anyopaque,
    transact: *const fn (*const anyopaque, Body) Error!void,
    commits_outermost: bool = false,

    /// The adapter may run a body again against newer state after rollback.
    /// A successful body must commit before transact returns success.
    pub const Body = struct {
        context: *anyopaque,
        run: *const fn (*anyopaque, Session) Error!void,
    };
};
