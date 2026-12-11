//! Scoped target execution over the native dependency plan.
const std = @import("std");
const targets = @import("../targets.zig");
const scope = @import("../scope.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Key = [64]u8;
pub const Status = enum { hit, ran, failed, skipped, cancelled };
pub const Report = struct {
    label: []const u8,
    target: []const u8,
    status: Status = .cancelled,
    durationMs: u64 = 0,
    key: ?Key = null,
    failure: ?anyerror = null,
    blocking: bool = true,
    blockedBy: ?[]const u8 = null,

    fn green(report: Report) bool {
        return report.status == .hit or report.status == .ran;
    }
};

pub const Dependency = struct {
    kind: targets.EdgeKind,
    target: *const targets.IndexedTarget,
    /// Key-only edges participate in measurement. They do not await execution.
    report: ?*const Report,
};

pub const Invocation = struct { target: *const targets.IndexedTarget, dependencies: []const Dependency };

pub const Decision = union(enum) {
    hit: Key,
    ran: ?Key,
    ran_deferred: struct { key: ?Key, publication: Publication },
    failed: struct { cause: anyerror, key: ?Key = null, blocking: bool = true },
    skipped: anyerror,
};

pub const Publication = struct {
    context: ?*anyopaque,
    /// Called only after successful finalization. The callback's borrowed
    /// request allocations stay live until it returns.
    publish: *const fn (?*anyopaque, Allocator, Io) anyerror!void,
};

pub const Driver = struct {
    context: ?*anyopaque,
    /// A target verdict is a Decision. Scheduler defects use the error channel.
    /// The scope closes before the verdict becomes visible to dependents.
    run: *const fn (?*anyopaque, Allocator, Io, *scope.Scope, Invocation) anyerror!Decision,
};

pub const Clock = struct {
    context: ?*anyopaque,
    now_ms: *const fn (?*anyopaque, Io) i64,

    pub const monotonic: Clock = .{ .context = null, .now_ms = system };

    fn system(_: ?*anyopaque, io: Io) i64 {
        return Io.Clock.awake.now(io).toMilliseconds();
    }

    fn elapsed(clock: Clock, io: Io, started: i64) u64 {
        return @intCast(@max(0, clock.now_ms(clock.context, io) -| started));
    }
};

pub const Observer = struct {
    context: ?*anyopaque,
    settled: *const fn (?*anyopaque, Io, Report) void,
    cleanup_failed: *const fn (?*anyopaque, Io, []const u8, anyerror) void,
};

pub const Options = struct { jobs: usize = 1, keep_going: bool = true };
pub const Counts = struct { hit: usize = 0, ran: usize = 0, failed: usize = 0, skipped: usize = 0, cancelled: usize = 0 };
pub const Summary = struct {
    arena: std.heap.ArenaAllocator,
    results: []const Report,
    counts: Counts,
    durationMs: u64,
    ok: bool,

    pub fn deinit(summary: *Summary) void {
        summary.arena.deinit();
        summary.* = undefined;
    }
};

pub const Executor = struct {
    driver: Driver,
    clock: Clock,
    observer: ?Observer = null,

    pub fn execute(executor: Executor, allocator: Allocator, io: Io, plan: targets.Plan, options: Options) !Summary {
        if (options.jobs == 0) return error.InvalidConcurrency;
        const started = executor.clock.now_ms(executor.clock.context, io);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        var working: std.heap.ArenaAllocator = .init(allocator);
        defer working.deinit();
        var graph = try Graph.prepare(arena.allocator(), working.allocator(), plan);
        const capacity = @min(options.jobs, graph.reports.len);
        if (capacity > 0) {
            const mailbox = try working.allocator().alloc(Completed, capacity);
            var tasks = Io.Select(Completed).init(io, mailbox);
            defer tasks.cancelDiscard();
            try executor.schedule(allocator, io, options, &graph, &tasks);
        }
        return .{
            .arena = arena,
            .results = graph.reports,
            .counts = graph.counts,
            .durationMs = executor.clock.elapsed(io, started),
            .ok = graph.counts.failed == 0 and graph.counts.cancelled == 0,
        };
    }

    fn schedule(executor: Executor, allocator: Allocator, io: Io, options: Options, graph: *Graph, tasks: *Io.Select(Completed)) !void {
        var active: usize = 0;
        var exclusive = false;
        while (graph.finished < graph.reports.len) {
            try io.checkCancel();
            while (!exclusive and active < options.jobs) {
                const index = graph.next(active) orelse break;
                const node = &graph.work[index];
                const invocation: Invocation = .{ .target = node.target, .dependencies = node.dependencies };
                const base = graph.reports[node.report_index];
                const args = .{ executor, allocator, io, index, invocation, base };
                if (options.jobs == 1) {
                    tasks.async(.worker, runOne, args);
                } else {
                    try tasks.concurrent(.worker, runOne, args);
                }
                active += 1;
                exclusive = node.target.exclusive;
            }
            if (active == 0) return error.InvalidWorkList;
            const completed = (try tasks.await()).worker;
            active -= 1;
            if (graph.work[completed.index].target.exclusive) exclusive = false;
            const result = try completed.result;
            executor.settle(io, graph, completed.index, result, true);
            if (!options.keep_going and result.status == .failed and result.blocking) {
                while (tasks.cancel()) |other| {
                    const stopped = other.worker;
                    const verdict = try stopped.result;
                    executor.settle(io, graph, stopped.index, verdict, false);
                }
                for (graph.work, 0..) |node, index| {
                    if (node.finished or !node.scheduled) continue;
                    executor.settle(io, graph, index, graph.reports[node.report_index], false);
                }
                return;
            }
        }
    }

    fn runOne(executor: Executor, allocator: Allocator, io: Io, index: usize, invocation: Invocation, initial: Report) Stopped {
        return .{ .index = index, .result = executor.evaluate(allocator, io, invocation, initial) };
    }

    fn evaluate(executor: Executor, allocator: Allocator, io: Io, invocation: Invocation, initial: Report) !Report {
        var report = initial;
        if (invocation.target.refused) return failedReport(report, error.TargetRefused, null);
        if (!std.mem.eql(u8, invocation.target.rule, "Suite")) {
            // Gates refuse the consumer even when a separate data edge failed.
            for (invocation.dependencies) |dep| {
                const value = dep.report orelse continue;
                if (dep.kind == .gates and !value.green()) return failedReport(report, error.GateNotGreen, value.label);
            }
            for (invocation.dependencies) |dep| {
                const value = dep.report orelse continue;
                if (value.green()) continue;
                if (value.status == .skipped and value.blockedBy == null) return failedReport(report, error.DependencySkipped, value.label);
                report.status = .skipped;
                report.blockedBy = value.label;
                return report;
            }
        }

        const start = executor.clock.now_ms(executor.clock.context, io);
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        var lifetime = scope.Scope.init(allocator, io, .sequential);
        const resolved = executor.driver.run(executor.driver.context, scratch.allocator(), io, &lifetime, invocation);
        const exit: scope.Exit = if (resolved) |decision| switch (decision) {
            .hit, .ran, .ran_deferred => .success,
            .failed => |fault| .{ .failure = fault.cause },
            .skipped => |cause| .{ .failure = cause },
        } else |err| if (err == error.Canceled) .{ .interrupted = null } else .{ .defect = err };
        var cleanup = lifetime.close(exit);
        defer cleanup.deinit();
        var cursor: usize = 0;
        var cleanup_failed = false;
        while (cleanup.nextFailure(&cursor)) |cause| {
            if (executor.observer) |observer| observer.cleanup_failed(observer.context, io, report.label, cause);
            cleanup_failed = true;
        }
        if (cleanup_failed) return error.TargetCleanupFailed;
        report.durationMs = executor.clock.elapsed(io, start);
        const decision = resolved catch |err| switch (err) {
            error.Canceled => return report,
            else => return err,
        };
        switch (decision) {
            .hit => |key| {
                report.status = .hit;
                report.key = key;
            },
            .ran => |key| {
                report.status = .ran;
                report.key = key;
            },
            .ran_deferred => |pending| {
                io.checkCancel() catch return report;
                pending.publication.publish(pending.publication.context, scratch.allocator(), io) catch |err| switch (err) {
                    error.Canceled => return report,
                    else => return err,
                };
                report.status = .ran;
                report.key = pending.key;
                report.durationMs = executor.clock.elapsed(io, start);
            },
            .failed => |fault| {
                report.status = .failed;
                report.failure = fault.cause;
                report.key = fault.key;
                report.blocking = fault.blocking;
            },
            .skipped => |cause| {
                report.status = .skipped;
                report.failure = cause;
                report.durationMs = 0;
            },
        }
        return report;
    }

    fn settle(executor: Executor, io: Io, graph: *Graph, index: usize, report: Report, release: bool) void {
        const node = &graph.work[index];
        node.finished = true;
        graph.reports[node.report_index] = report;
        graph.finished += 1;
        switch (report.status) {
            inline else => |tag| @field(graph.counts, @tagName(tag)) += 1,
        }
        if (executor.observer) |observer| observer.settled(observer.context, io, report);
        if (!release) return;
        for (node.dependents.items) |next| {
            const dependent = &graph.work[next];
            dependent.remaining -= 1;
            if (dependent.remaining == 0) graph.enqueue(next);
        }
    }
};

const Stopped = struct { index: usize, result: anyerror!Report };
const Completed = union(enum) { worker: Stopped };

const Work = struct {
    target: *const targets.IndexedTarget,
    scheduled: bool,
    report_index: usize = 0,
    dependencies: []const Dependency = &.{},
    dependents: std.ArrayList(usize) = .empty,
    remaining: usize = 0,
    finished: bool = false,
};

const Queue = struct {
    items: std.ArrayList(usize),
    head: usize = 0,

    fn take(queue: *Queue) ?usize {
        if (queue.head == queue.items.items.len) return null;
        const index = queue.items.items[queue.head];
        queue.head += 1;
        return index;
    }
};

const Graph = struct {
    work: []Work,
    reports: []Report,
    ordinary: Queue,
    exclusive: Queue,
    counts: Counts = .{},
    finished: usize = 0,

    fn prepare(result: Allocator, scratch: Allocator, plan: targets.Plan) !Graph {
        var labels: std.StringHashMapUnmanaged(usize) = .empty;
        const work = try scratch.alloc(Work, plan.nodes.len);
        var count: usize = 0;
        for (plan.nodes, work, 0..) |node, *item, index| {
            const entry = try labels.getOrPut(scratch, node.target.label);
            if (entry.found_existing) return error.InvalidWorkList;
            entry.value_ptr.* = index;
            item.* = .{ .target = node.target, .scheduled = node.scheduled, .report_index = count };
            if (node.scheduled) count += 1;
        }
        var graph: Graph = .{
            .work = work,
            .reports = try result.alloc(Report, count),
            .ordinary = .{ .items = try std.ArrayList(usize).initCapacity(scratch, count) },
            .exclusive = .{ .items = try std.ArrayList(usize).initCapacity(scratch, count) },
        };
        for (plan.roots) |root| {
            const index = labels.get(root.label) orelse return error.InvalidWorkList;
            if (!work[index].scheduled or work[index].target != root) return error.InvalidWorkList;
        }
        var seen: std.AutoHashMapUnmanaged(struct { index: usize, kind: targets.EdgeKind }, void) = .empty;
        for (plan.nodes, work, 0..) |node, *item, index| {
            seen.clearRetainingCapacity();
            const dependencies: []Dependency = if (item.scheduled) try scratch.alloc(Dependency, node.edges.len) else &.{};
            if (item.scheduled) graph.reports[item.report_index] = .{
                .label = try result.dupe(u8, node.target.label),
                .target = try result.dupe(u8, node.target.rule),
            };
            for (node.edges, 0..) |edge, position| {
                const earlier = labels.get(edge.target.label) orelse return error.InvalidWorkList;
                if (earlier >= index or work[earlier].target != edge.target) return error.InvalidWorkList;
                if ((try seen.getOrPut(scratch, .{ .index = earlier, .kind = edge.kind })).found_existing) return error.InvalidWorkList;
                if (!item.scheduled) continue;
                const ordered = edge.kind != .key_only and !node.target.refused;
                if (ordered and !work[earlier].scheduled) return error.InvalidWorkList;
                dependencies[position] = .{
                    .kind = edge.kind,
                    .target = edge.target,
                    .report = if (ordered) &graph.reports[work[earlier].report_index] else null,
                };
                if (!ordered) continue;
                try work[earlier].dependents.append(scratch, index);
                item.remaining += 1;
            }
            item.dependencies = dependencies;
            if (item.scheduled and item.remaining == 0) graph.enqueue(index);
        }
        return graph;
    }

    fn enqueue(graph: *Graph, index: usize) void {
        const queue = if (graph.work[index].target.exclusive) &graph.exclusive else &graph.ordinary;
        queue.items.appendAssumeCapacity(index);
    }

    fn next(graph: *Graph, active: usize) ?usize {
        if (graph.ordinary.take()) |index| return index;
        if (active == 0) return graph.exclusive.take();
        return null;
    }
};

fn failedReport(initial: Report, failure: anyerror, blocked: ?[]const u8) Report {
    var report = initial;
    report.status = .failed;
    report.failure = failure;
    report.blockedBy = blocked;
    return report;
}
