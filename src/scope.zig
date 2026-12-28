//! Explicit resource lifetimes modeled on Effect Scope.close and addFinalizerExit.
const std = @import("std");

/// The exit evidence supplied to a finalizer. Payload ownership stays with the
/// operation closing the scope.
pub const Exit = union(enum) {
    success,
    failure: anyerror,
    defect: anyerror,
    interrupted: ?u64,
};

pub const Finalizer = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, std.Io, Exit) anyerror!void,
};

const Entry = struct {
    finalizer: Finalizer,
    failure: ?anyerror = null,

    fn cleanup(entry: *Entry, io: std.Io, exit: Exit) void {
        runProtected(entry.finalizer, io, exit) catch |err| {
            entry.failure = err;
        };
    }
};

/// Owns the drained finalizer storage. The results follow reverse registration
/// order, including when parallel finalizers finish in a different order.
pub const CloseReport = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(Entry),
    wait_failure: ?std.Io.Cancelable = null,

    pub fn deinit(report: *CloseReport) void {
        report.entries.deinit(report.allocator);
    }

    pub fn nextFailure(report: *const CloseReport, cursor: *usize) ?anyerror {
        while (cursor.* < report.entries.items.len) {
            const entry = &report.entries.items[cursor.*];
            cursor.* += 1;
            if (entry.failure) |failure| return failure;
        }
        if (cursor.* == report.entries.items.len) {
            cursor.* += 1;
            if (report.wait_failure) |failure| return failure;
        }
        return null;
    }
};

/// Close exactly once before the owning storage is released. Registered
/// contexts stay live until their finalizers return. Concurrent registration
/// and close are serialized, and callbacks run outside the state lock.
pub const Scope = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    strategy: Strategy,
    mutex: std.Io.Mutex = .init,
    entries: std.ArrayList(Entry) = .empty,
    closed_exit: ?Exit = null,

    pub const Strategy = enum {
        sequential,
        /// The injected I/O runtime schedules the group. Finalizers are independent.
        parallel,
    };

    pub fn init(allocator: std.mem.Allocator, io: std.Io, strategy: Strategy) Scope {
        return .{ .allocator = allocator, .io = io, .strategy = strategy };
    }

    /// Adding to a closed scope runs the finalizer immediately with the stored exit.
    pub fn addFinalizerExit(scope: *Scope, finalizer: Finalizer) anyerror!void {
        const exit = blk: {
            scope.mutex.lockUncancelable(scope.io);
            defer scope.mutex.unlock(scope.io);
            if (scope.closed_exit) |exit| break :blk exit;
            return scope.entries.append(scope.allocator, .{ .finalizer = finalizer });
        };
        return runProtected(finalizer, scope.io, exit);
    }

    /// Attaches a finalizer only if its owner can still publish the resource.
    /// Unlike addFinalizerExit, an already-closed scope leaves ownership with the caller.
    pub fn addOpenFinalizer(scope: *Scope, finalizer: Finalizer) (std.mem.Allocator.Error || error{ScopeClosed})!void {
        scope.mutex.lockUncancelable(scope.io);
        defer scope.mutex.unlock(scope.io);
        if (scope.closed_exit != null) return error.ScopeClosed;
        try scope.entries.append(scope.allocator, .{ .finalizer = finalizer });
    }

    /// Registered finalizers run with I/O cancellation blocked. After cleanup,
    /// the caller retains its previous protection and any pending cancellation.
    /// The closer that transitions the scope owns the finalizer report. Later
    /// close calls return an empty report even when cleanup is still underway.
    pub fn close(scope: *Scope, exit: Exit) CloseReport {
        var report: CloseReport = .{ .allocator = scope.allocator, .entries = scope.beginClose(exit) };
        std.mem.reverse(Entry, report.entries.items);
        switch (scope.strategy) {
            .sequential => for (report.entries.items) |*entry| entry.cleanup(scope.io, exit),
            .parallel => report.wait_failure = cleanupParallel(scope.io, report.entries.items, exit),
        }
        return report;
    }

    fn beginClose(scope: *Scope, exit: Exit) std.ArrayList(Entry) {
        scope.mutex.lockUncancelable(scope.io);
        defer scope.mutex.unlock(scope.io);
        if (scope.closed_exit != null) return .empty;
        scope.closed_exit = exit;
        const entries = scope.entries;
        scope.entries = .empty;
        return entries;
    }

    fn cleanupParallel(io: std.Io, entries: []Entry, exit: Exit) ?std.Io.Cancelable {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        var group: std.Io.Group = .init;
        for (entries) |*entry| group.async(io, Entry.cleanup, .{ entry, io, exit });
        group.await(io) catch |err| return err;
        return null;
    }
};

fn runProtected(finalizer: Finalizer, io: std.Io, exit: Exit) anyerror!void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    return finalizer.run(finalizer.context, io, exit);
}

test "close runs each finalizer in reverse registration order and keeps every failure" {
    const Recorder = struct {
        events: *std.ArrayList(u8),
        id: u8,
        failure: ?anyerror = null,

        fn run(ptr: ?*anyopaque, _: std.Io, exit: Exit) anyerror!void {
            const rec: *@This() = @ptrCast(@alignCast(ptr orelse return error.MissingContext));
            try std.testing.expectEqual(error.BodyFailed, exit.failure);
            try rec.events.append(std.testing.allocator, rec.id);
            if (rec.failure) |failure| return failure;
        }
    };
    var events: std.ArrayList(u8) = .empty;
    defer events.deinit(std.testing.allocator);
    var first: Recorder = .{ .events = &events, .id = 'a', .failure = error.First };
    var second: Recorder = .{ .events = &events, .id = 'b' };
    var third: Recorder = .{ .events = &events, .id = 'c', .failure = error.Third };
    var scope = Scope.init(std.testing.allocator, std.testing.io, .sequential);
    try scope.addFinalizerExit(.{ .context = &first, .run = Recorder.run });
    try scope.addFinalizerExit(.{ .context = &second, .run = Recorder.run });
    try scope.addFinalizerExit(.{ .context = &third, .run = Recorder.run });

    var report = scope.close(.{ .failure = error.BodyFailed });
    defer report.deinit();
    var cursor: usize = 0;
    try std.testing.expectEqual(@as(?anyerror, error.Third), report.nextFailure(&cursor));
    try std.testing.expectEqual(@as(?anyerror, error.First), report.nextFailure(&cursor));
    try std.testing.expectEqual(null, report.nextFailure(&cursor));
    try std.testing.expectEqualStrings("cba", events.items);

    var repeated = scope.close(.success);
    defer repeated.deinit();
    cursor = 0;
    try std.testing.expectEqual(null, repeated.nextFailure(&cursor));
    try scope.addFinalizerExit(.{ .context = &second, .run = Recorder.run });
    try std.testing.expectEqualStrings("cbab", events.items);
}

test "parallel and reentrant registration preserve the original exit" {
    const Context = struct {
        scope: *Scope,
        value: std.atomic.Value(u32) = .init(0),

        fn mark(ptr: ?*anyopaque, _: std.Io, exit: Exit) anyerror!void {
            const ctx: *@This() = @ptrCast(@alignCast(ptr orelse return error.MissingContext));
            try std.testing.expectEqual(@as(?u64, 7), exit.interrupted);
            _ = ctx.value.fetchAdd(1, .monotonic);
        }

        fn register(ptr: ?*anyopaque, _: std.Io, exit: Exit) anyerror!void {
            const ctx: *@This() = @ptrCast(@alignCast(ptr orelse return error.MissingContext));
            try std.testing.expectEqual(@as(?u64, 7), exit.interrupted);
            try ctx.scope.addFinalizerExit(.{ .context = ctx, .run = mark });
        }
    };
    var scope = Scope.init(std.testing.allocator, std.testing.io, .parallel);
    var ctx: Context = .{ .scope = &scope };
    try scope.addFinalizerExit(.{ .context = &ctx, .run = Context.mark });
    try scope.addFinalizerExit(.{ .context = &ctx, .run = Context.register });
    var report = scope.close(.{ .interrupted = 7 });
    defer report.deinit();
    var cursor: usize = 0;
    try std.testing.expectEqual(null, report.nextFailure(&cursor));
    try std.testing.expectEqual(@as(u32, 2), ctx.value.load(.monotonic));
}

test "allocation failure leaves registration with the caller and late finalization allocates nothing" {
    const Cleanup = struct {
        fn run(_: ?*anyopaque, _: std.Io, _: Exit) anyerror!void {
            return error.FinalizerRan;
        }
    };
    var scope = Scope.init(std.testing.failing_allocator, std.testing.io, .sequential);
    try std.testing.expectError(error.OutOfMemory, scope.addFinalizerExit(.{ .context = null, .run = Cleanup.run }));
    var report = scope.close(.success);
    defer report.deinit();
    var cursor: usize = 0;
    try std.testing.expectEqual(null, report.nextFailure(&cursor));
    try std.testing.expectError(error.FinalizerRan, scope.addFinalizerExit(.{ .context = null, .run = Cleanup.run }));
}

test "scope close protects finalizers and restores pending cancellation" {
    const Worker = struct {
        started: std.Io.Event = .unset,
        idle: std.Io.Event = .unset,
        hits: std.atomic.Value(u32) = .init(0),

        fn release(ptr: ?*anyopaque, io: std.Io, exit: Exit) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            try std.testing.expectEqual(@as(?u64, 42), exit.interrupted);
            try io.checkCancel();
            _ = self.hits.fetchAdd(1, .monotonic);
        }

        fn work(self: *@This(), scope: *Scope) anyerror!void {
            const io = scope.io;
            self.started.set(io);
            self.idle.wait(io) catch |err| {
                try std.testing.expectEqual(error.Canceled, err);
                // Keep the cancellation pending while the finalizers run.
                io.recancel();
                var report = scope.close(.{ .interrupted = 42 });
                defer report.deinit();
                var cursor: usize = 0;
                if (report.nextFailure(&cursor)) |failure| return failure;
                try std.testing.expectEqual(@as(u32, 2), self.hits.load(.monotonic));
                try std.testing.expectError(error.Canceled, io.checkCancel());
                return;
            };
            return error.ExpectedCancellation;
        }
    };
    const io = std.testing.io;
    for ([_]Scope.Strategy{ .sequential, .parallel }) |strategy| {
        var worker: Worker = .{};
        var scope = Scope.init(std.testing.allocator, io, strategy);
        defer {
            var remaining = scope.close(.{ .interrupted = 42 });
            remaining.deinit();
        }
        try scope.addFinalizerExit(.{ .context = &worker, .run = Worker.release });
        try scope.addFinalizerExit(.{ .context = &worker, .run = Worker.release });
        var future = try io.concurrent(Worker.work, .{ &worker, &scope });
        worker.started.waitUncancelable(io);
        try future.cancel(io);
    }
}
