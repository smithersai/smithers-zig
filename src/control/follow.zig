//! Multiplexes followed Control RPCs onto one borrowed HTTP response.
const std = @import("std");
const gateway = @import("../gateway.zig");
const wire = @import("../rpc/wire.zig");
const run_store = @import("../run_store.zig");
const watch = @import("watch.zig");

const Io = std.Io;
const max_watches = 16;

pub const Watch = struct {
    stream: watch.Stream,
    allocator: std.mem.Allocator,
    clock: run_store.Clock,
    id: wire.Id,
    discard: bool,
    cursor: ?watch.Cursor,
    max_frame: usize,

    fn produce(follow: *Watch, io: Io, millis: u64, sink: gateway.ChunkSink) !void {
        const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(@intCast(millis)) } };
        while (true) {
            const next = try follow.stream.next(timeout);
            var frame: Io.Writer.Allocating = .init(follow.allocator);
            defer frame.deinit();
            switch (next) {
                .event => |event| {
                    follow.cursor = event.cursor;
                    if (follow.discard) continue;
                    try watch.writeEvent(follow.allocator, &frame.writer, follow.id, event);
                },
                .timeout => {
                    if (follow.discard) continue;
                    const stamp = follow.clock.now_ms(follow.clock.context, io);
                    const partition = if (follow.stream.run_id.len != 0) follow.stream.run_id else null;
                    try watch.writeHeartbeat(follow.allocator, &frame.writer, follow.id, partition, follow.cursor, @intCast(@max(0, stamp)));
                },
                .done => try watch.writeExit(follow.allocator, &frame.writer, follow.id, null),
                .fail => |fault| try watch.writeExit(follow.allocator, &frame.writer, follow.id, fault),
            }
            if (frame.written().len > follow.max_frame) {
                frame.clearRetainingCapacity();
                try watch.writeExit(follow.allocator, &frame.writer, follow.id, .{ .Unavailable = "watch response limit" });
                return sink.write(sink.context, io, frame.written());
            }
            try sink.write(sink.context, io, frame.written());
            if (next == .done or next == .fail) return;
        }
    }
};

pub const Batch = struct {
    millis: u64,
    initial: []const u8 = "",
    watches: [max_watches]Watch = undefined,
    count: usize = 0,

    pub fn deinit(batch: *Batch) void {
        for (batch.watches[0..batch.count]) |*active| active.stream.deinit();
        batch.* = undefined;
    }

    pub fn has(batch: *const Batch, id: wire.Id) bool {
        for (batch.watches[0..batch.count]) |active| if (active.id.eql(id)) return true;
        return false;
    }

    pub fn add(batch: *Batch, active: Watch) error{TooManyWatches}!void {
        if (batch.count == max_watches) return error.TooManyWatches;
        batch.watches[batch.count] = active;
        batch.count += 1;
    }

    pub fn interrupt(batch: *Batch, id: wire.Id) bool {
        for (batch.watches[0..batch.count], 0..) |*active, index| {
            if (!active.id.eql(id)) continue;
            active.stream.deinit();
            batch.count -= 1;
            if (index != batch.count) active.* = batch.watches[batch.count];
            return true;
        }
        return false;
    }

    pub fn producer(batch: *Batch) gateway.Producer {
        return .{ .context = batch, .produce = produce };
    }

    fn produce(context: ?*anyopaque, io: Io, sink: gateway.ChunkSink) !void {
        const batch: *Batch = @ptrCast(@alignCast(context orelse return error.StreamingUnavailable));
        if (batch.initial.len != 0) try sink.write(sink.context, io, batch.initial);
        const watches = batch.watches[0..batch.count];
        if (watches.len == 1) return watches[0].produce(io, batch.millis, sink);
        var completions: [max_watches]?anyerror = undefined;
        var done: Io.Queue(?anyerror) = .init(completions[0..watches.len]);
        var shared: SharedSink = .{ .sink = sink };
        var workers: Io.Group = .init;
        defer workers.cancel(io);
        var started: usize = 0;
        for (watches) |*active| {
            workers.concurrent(io, runWatch, .{ active, io, batch.millis, shared.service(), &done }) catch {
                var frame: Io.Writer.Allocating = .init(active.allocator);
                defer frame.deinit();
                try watch.writeExit(active.allocator, &frame.writer, active.id, .{ .Unavailable = "concurrent watch" });
                try SharedSink.write(&shared, io, frame.written());
                continue;
            };
            started += 1;
        }
        for (0..started) |_| {
            if (try done.getOne(io)) |err| return err;
        }
        try workers.await(io);
    }

    fn runWatch(watch_state: *Watch, io: Io, millis: u64, sink: gateway.ChunkSink, done: *Io.Queue(?anyerror)) Io.Cancelable!void {
        const failure: ?anyerror = state: {
            watch_state.produce(io, millis, sink) catch |err| break :state err;
            break :state null;
        };
        // Each worker owns one slot, including during transport cancellation.
        done.putOneUncancelable(io, failure) catch |err| switch (err) {
            error.Closed => return,
        };
    }
};

const SharedSink = struct {
    sink: gateway.ChunkSink,
    mutex: Io.Mutex = .init,

    fn service(shared: *SharedSink) gateway.ChunkSink {
        return .{ .context = shared, .write = write };
    }

    fn write(context: ?*anyopaque, io: Io, bytes: []const u8) !void {
        const shared: *SharedSink = @ptrCast(@alignCast(context orelse return error.StreamingUnavailable));
        try shared.mutex.lock(io);
        defer shared.mutex.unlock(io);
        try shared.sink.write(shared.sink.context, io, bytes);
    }
};
