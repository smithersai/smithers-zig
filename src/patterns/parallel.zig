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
    const Worker = struct {
        fn run(ctx: Context, allocator: Allocator, dep: std.Io, index: usize) Finished {
            return .{ .index = index, .result = ctx.run(allocator, dep, index) };
        }
    };
    if (width == 1) {
        for (0..count) |index| {
            if (try context.collect(arena, index, try context.run(arena, io, index))) |exit| return exit;
        }
        return null;
    }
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
