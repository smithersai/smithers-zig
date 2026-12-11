//! Ordered and bounded concurrent dispatch of admitted native plugin hooks.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const config = @import("config.zig");
const hooks = @import("hooks.zig");
const faults = @import("error.zig");
const resolve = @import("resolve.zig");

pub const Observer = struct {
    context: ?*anyopaque = null,
    record: *const fn (?*anyopaque, std.Io, hooks.Record, Status) void,
    pub const Status = enum { success, failed, timed_out, interrupted };
};

pub const Merger = struct {
    context: ?*anyopaque = null,
    merge: *const fn (?*anyopaque, *std.heap.ArenaAllocator, std.Io, hooks.Json, hooks.Json) faults.HostError!faults.Outcome(hooks.Json),
};

pub const Dispatcher = struct {
    resolved: *const resolve.Resolved,
    observer: ?Observer = null,

    pub fn sequential(dispatcher: Dispatcher, output: *std.heap.ArenaAllocator, io: std.Io, name: []const u8, args: []const hooks.Json) faults.HostError!faults.Outcome([]const hooks.Return) {
        const allocator = output.allocator();
        const handler_records = dispatcher.resolved.records(name);
        if (try dispatcher.kindMismatch(allocator, name, .sequential)) |fault| return .{ .fail = fault };
        const results = try allocator.alloc(hooks.Return, handler_records.len);
        for (handler_records, results) |record, *result| {
            var call: std.heap.ArenaAllocator = .init(output.child_allocator);
            defer call.deinit();
            const value = switch (try dispatcher.run(&call, io, record, args)) {
                .ok => |value| value,
                .fail => |fault| return .{ .fail = fault },
            };
            result.* = try cloneReturn(output, value) orelse return .{ .fail = invalidResult(record) };
        }
        return .{ .ok = results };
    }

    pub fn first(dispatcher: Dispatcher, output: *std.heap.ArenaAllocator, io: std.Io, name: []const u8, args: []const hooks.Json) faults.HostError!faults.Outcome(?hooks.Json) {
        if (try dispatcher.kindMismatch(output.allocator(), name, .first)) |fault| return .{ .fail = fault };
        for (dispatcher.resolved.records(name)) |record| {
            var call: std.heap.ArenaAllocator = .init(output.child_allocator);
            defer call.deinit();
            const result = switch (try dispatcher.run(&call, io, record, args)) {
                .ok => |value| value,
                .fail => |fault| return .{ .fail = fault },
            };
            if (result != .option) return .{ .fail = .{
                .code = .invalid_hook_result,
                .message = "first hook did not return an Option",
                .plugin = record.plugin,
                .hook = record.hook,
            } };
            if (result.option) |value| {
                const copy = try clone(output, value) orelse return .{ .fail = invalidResult(record) };
                return .{ .ok = copy };
            }
        }
        return .{ .ok = null };
    }

    pub fn waterfall(dispatcher: Dispatcher, output: *std.heap.ArenaAllocator, io: std.Io, name: []const u8, initial: hooks.Json, merger: Merger) faults.HostError!faults.Outcome(hooks.Json) {
        if (try dispatcher.kindMismatch(output.allocator(), name, .waterfall)) |fault| return .{ .fail = fault };
        var stages: [2]std.heap.ArenaAllocator = @splat(.init(output.child_allocator));
        defer for (&stages) |*stage| stage.deinit();
        var active: u1 = 0;
        var value = try clone(&stages[active], initial) orelse return .{ .fail = .{
            .code = .config_invalid,
            .message = "waterfall input exceeds the JSON admission boundary",
            .hook = try output.allocator().dupe(u8, name),
        } };
        for (dispatcher.resolved.records(name)) |record| {
            var call: std.heap.ArenaAllocator = .init(output.child_allocator);
            defer call.deinit();
            const patch = switch (try dispatcher.run(&call, io, record, &.{value})) {
                .ok => |result| switch (result) {
                    .none => continue,
                    .value => |patch| patch,
                    .option => return .{ .fail = invalidResult(record) },
                },
                .fail => |fault| return .{ .fail = fault },
            };
            const merged = switch (try merger.merge(merger.context, &call, io, value, patch)) {
                .ok => |merged| merged,
                .fail => |fault| return .{ .fail = try cloneDiagnostic(output.allocator(), fault.withContext(record.plugin, record.hook)) },
            };
            const next = active ^ 1;
            const accepted = try clone(&stages[next], merged) orelse return .{ .fail = invalidResult(record) };
            _ = stages[active].reset(.free_all);
            active = next;
            value = accepted;
        }
        return .{ .ok = (try clone(output, value)) orelse return .{ .fail = .{
            .code = .config_invalid,
            .message = "waterfall output exceeds the JSON admission boundary",
            .hook = try output.allocator().dupe(u8, name),
        } } };
    }

    /// The arena's backing allocator, injected handler services and observer
    /// must support calls from the selected I/O runtime's parallel workers.
    /// Plugin failures are collected in admitted order and do not fail siblings.
    pub fn parallel(dispatcher: Dispatcher, output: *std.heap.ArenaAllocator, io: std.Io, name: []const u8, args: []const hooks.Json) (faults.HostError || std.Io.ConcurrentError)![]const faults.PluginError {
        const allocator = output.allocator();
        if (try dispatcher.kindMismatch(allocator, name, .parallel)) |fault| return try allocator.dupe(faults.PluginError, &.{fault});
        const records = dispatcher.resolved.records(name);
        if (records.len == 0) return &.{};
        const outcomes = try allocator.alloc(ParallelOutcome, records.len);
        @memset(outcomes, null);
        var work: ParallelWork = .{ .dispatcher = dispatcher, .allocator = output.child_allocator, .io = io, .records = records, .args = args, .outcomes = outcomes };
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        const workers = @min(records.len, dispatcher.resolved.parallel_concurrency);
        for (0..workers -| 1) |_| try group.concurrent(io, ParallelWork.run, .{&work});
        work.begin.set(io);
        try work.run();
        try group.await(io);
        var failures: std.ArrayList(faults.PluginError) = .empty;
        for (outcomes) |outcome| if (outcome) |item| switch (item) {
            .host => |err| return err,
            .plugin => |fault| try failures.append(allocator, fault),
        };
        return failures.toOwnedSlice(allocator);
    }

    fn kindMismatch(dispatcher: Dispatcher, allocator: std.mem.Allocator, name: []const u8, expected: hooks.Kind) std.mem.Allocator.Error!?faults.PluginError {
        const declared = dispatcher.resolved.hookKind(name);
        if (declared == expected or (declared == null and dispatcher.resolved.records(name).len == 0)) return null;
        return .{
            .code = .hook_kind_mismatch,
            .message = "hook dispatch does not match the host catalog",
            .hook = try allocator.dupe(u8, name),
        };
    }

    fn run(dispatcher: Dispatcher, call: *std.heap.ArenaAllocator, io: std.Io, record: hooks.Record, args: []const hooks.Json) faults.HostError!faults.Outcome(hooks.Return) {
        try io.checkCancel();
        const allocator = call.allocator();
        const input = try allocator.alloc(hooks.Json, args.len);
        for (input, args) |*value, arg| value.* = try clone(call, arg) orelse return .{ .fail = .{
            .code = .config_invalid,
            .message = "hook input exceeds the JSON admission boundary",
            .plugin = record.plugin,
            .hook = record.hook,
        } };
        const completed = timedCall(allocator, io, record.handler, input, dispatcher.resolved.handler_timeout_ms) catch |err| {
            dispatcher.observe(io, record, .interrupted);
            return err;
        };
        switch (completed) {
            .returned => |returned| {
                const value = returned catch |err| {
                    if (err == error.OutOfMemory) return error.OutOfMemory;
                    dispatcher.observe(io, record, .failed);
                    return hookFailed(record, "plugin hook failed");
                };
                dispatcher.observe(io, record, .success);
                return .{ .ok = value };
            },
            .timeout => {
                dispatcher.observe(io, record, .timed_out);
                return hookFailed(record, "plugin hook did not finish within its deadline");
            },
            .unscheduled => {
                dispatcher.observe(io, record, .failed);
                return hookFailed(record, "plugin hook deadline could not be scheduled");
            },
        }
    }

    fn observe(dispatcher: Dispatcher, io: std.Io, record: hooks.Record, status: Observer.Status) void {
        if (dispatcher.observer) |observer| observer.record(observer.context, io, record, status);
    }
};

const ParallelOutcome = ?union(enum) { host: faults.HostError, plugin: faults.PluginError };
const ParallelWork = struct {
    dispatcher: Dispatcher,
    allocator: std.mem.Allocator,
    io: std.Io,
    records: []const hooks.Record,
    args: []const hooks.Json,
    outcomes: []ParallelOutcome,
    next: std.atomic.Value(usize) = .init(0),
    begin: std.Io.Event = .unset,

    fn run(work: *ParallelWork) std.Io.Cancelable!void {
        try work.begin.wait(work.io);
        while (true) {
            const index = work.next.fetchAdd(1, .monotonic);
            if (index >= work.records.len) return;
            var call: std.heap.ArenaAllocator = .init(work.allocator);
            defer call.deinit();
            const result = work.dispatcher.run(&call, work.io, work.records[index], work.args) catch |err| {
                work.outcomes[index] = .{ .host = err };
                if (err == error.Canceled) return error.Canceled;
                continue;
            };
            if (result == .fail) work.outcomes[index] = .{ .plugin = result.fail };
        }
    }
};

const Timed = union(enum) { returned: anyerror!hooks.Return, timeout, unscheduled };

fn timedCall(allocator: std.mem.Allocator, io: std.Io, handler: hooks.Handler, args: []const hooks.Json, timeout_ms: u32) std.Io.Cancelable!Timed {
    const Invocation = struct {
        fn run(callback: hooks.Handler, scratch: std.mem.Allocator, runtime: std.Io, input: []const hooks.Json) anyerror!hooks.Return {
            try runtime.checkCancel();
            return callback.run(callback.context, scratch, runtime, input);
        }
    };
    const Completion = union(enum) { hook: anyerror!hooks.Return, timer: std.Io.Cancelable!void };
    var queue: [2]Completion = undefined;
    var choice: std.Io.Select(Completion) = .init(io, &queue);
    defer choice.cancelDiscard();
    choice.concurrent(.timer, std.Io.sleep, .{ io, .fromMilliseconds(timeout_ms), .awake }) catch return .unscheduled;
    choice.concurrent(.hook, Invocation.run, .{ handler, allocator, io, args }) catch return .unscheduled;
    switch (try choice.await()) {
        .hook => |result| return .{ .returned = result },
        .timer => |result| {
            try result;
            return .timeout;
        },
    }
}

fn hookFailed(record: hooks.Record, message: []const u8) faults.Outcome(hooks.Return) {
    return .{ .fail = .{ .code = .hook_failed, .message = message, .plugin = record.plugin, .hook = record.hook } };
}

fn clone(output: *std.heap.ArenaAllocator, value: hooks.Json) std.mem.Allocator.Error!?hooks.Json {
    const admitted = try bounded.admitStrict(output.allocator(), value, config.limits, .{ .bounded_text = true });
    return if (admitted == .ok) admitted.ok.value else null;
}
fn cloneReturn(output: *std.heap.ArenaAllocator, value: hooks.Return) std.mem.Allocator.Error!?hooks.Return {
    return switch (value) {
        .none => .none,
        .value => |item| .{ .value = (try clone(output, item)) orelse return null },
        .option => |maybe| .{ .option = if (maybe) |item| (try clone(output, item)) orelse return null else null },
    };
}
fn invalidResult(record: hooks.Record) faults.PluginError {
    return .{
        .code = .invalid_hook_result,
        .message = "hook returned a value outside its declared contract",
        .plugin = record.plugin,
        .hook = record.hook,
    };
}
fn cloneDiagnostic(allocator: std.mem.Allocator, fault: faults.PluginError) std.mem.Allocator.Error!faults.PluginError {
    var copy = fault;
    copy.message = try allocator.dupe(u8, fault.message);
    if (fault.path) |path| copy.path = try allocator.dupe(u8, path);
    return copy;
}
