//! Interruptible, width-bounded indexed effects over an injected I/O runtime.
const std = @import("std");
const common = @import("common.zig");
const Allocator = common.Allocator;
pub const Error = Allocator.Error || std.Io.ConcurrentError;

const Finished = struct { index: usize, result: Allocator.Error!common.Exit };
const Event = union(enum) { finished: Finished };

/// The collector runs in the calling task. Its workers share a concurrency-safe arena.
/// The injected I/O must provide the declared worker concurrency when width exceeds one.
pub fn collect(
    comptime Context: type,
    context: Context,
    arena: Allocator,
    io: std.Io,
    count: usize,
    width: usize,
) Error!?common.Exit {
    if (width > 1) return detached(Context, context, arena, io, count, width);
    for (0..count) |index| {
        if (try context.collect(arena, index, try context.run(arena, io, index))) |exit| return exit;
    }
    return null;
}

/// `collect` with every worker in its own task, so an interruption a member reports for itself
/// stays distinct from the cancellation of the caller even at width one.
pub fn detached(
    comptime Context: type,
    context: Context,
    arena: Allocator,
    io: std.Io,
    count: usize,
    width: usize,
) Error!?common.Exit {
    const Worker = struct {
        fn run(ctx: Context, allocator: Allocator, dep: std.Io, index: usize) Finished {
            return .{ .index = index, .result = ctx.run(allocator, dep, index) };
        }
    };
    const events = try arena.alloc(Event, width);
    defer arena.free(events);
    var select: std.Io.Select(Event) = .init(io, events);
    defer select.cancelDiscard();
    for (0..width) |index| try select.concurrent(.finished, Worker.run, .{ context, arena, io, index });
    for (0..count) |done| {
        const event = (select.await() catch return .interrupted).finished;
        if (try context.collect(arena, event.index, try event.result)) |exit| return exit;
        if (done < count - width) try select.concurrent(.finished, Worker.run, .{ context, arena, io, width + done });
    }
    return null;
}

/// One pending call and the input it will receive.
pub fn Call(comptime Input: type) type {
    return struct { effect: common.Member(Input), input: Input };
}

/// `settle` keeps a typed failure beside the successes. A defect or interruption ends either join.
pub const Policy = enum { halt, settle };

/// Runs the calls at most `concurrency` at a time. Without an early exit, `exits` holds
/// every outcome in call order however the calls finished.
pub fn join(
    comptime Input: type,
    arena: Allocator,
    io: std.Io,
    calls: []const Call(Input),
    concurrency: usize,
    policy: Policy,
    exits: []common.Exit,
) Error!?common.Exit {
    const Join = struct {
        calls: []const Call(Input),
        exits: []common.Exit,
        policy: Policy,

        fn run(ctx: @This(), allocator: Allocator, dep: std.Io, index: usize) Allocator.Error!common.Exit {
            return ctx.calls[index].effect.call(allocator, dep, ctx.calls[index].input);
        }

        fn collect(ctx: @This(), _: Allocator, index: usize, exit: common.Exit) Allocator.Error!?common.Exit {
            switch (exit) {
                .success => {},
                .failure, .pattern_error, .schema_error => if (ctx.policy == .halt) return exit,
                .defect, .interrupted => return exit,
            }
            ctx.exits[index] = exit;
            return null;
        }
    };
    if (calls.len == 0) return null;
    const ctx: Join = .{ .calls = calls, .exits = exits, .policy = policy };
    return collect(Join, ctx, arena, io, calls.len, @min(calls.len, concurrency));
}
