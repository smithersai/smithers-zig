//! Shape-only spans and outcomes for the native MemoryStore service.
const std = @import("std");
const namespace = @import("namespace.zig");

const Io = std.Io;
pub const operations_metric = "smithers_memory_operations";

pub const Operation = enum {
    putFact,
    getFact,
    deleteFact,
    listFacts,
    listAllFacts,
    createThread,
    getThread,
    listThreads,
    deleteThread,
    appendMessage,
    appendMessageOnce,
    listMessages,
    countMessages,
    messageStats,
    putNote,
    getNote,
    setNoteStatus,
    supersede,
    listNotes,
    enableFts,
    searchFts,
    searchRows,
    deleteExpiredFacts,
    listThreadRefs,
    deleteMessages,
    compactMessages,
};

pub const Attributes = struct {
    namespace_kind: ?namespace.Kind = null,
    limit: ?usize = null,

    pub fn input(value: ?namespace.Input, limit: ?usize) Attributes {
        const kind: ?namespace.Kind = if (value) |requested| switch (requested) {
            .bank => null,
            .namespace => |resolved| resolved.kind,
        } else null;
        return .{ .namespace_kind = kind, .limit = limit };
    }
};

pub const Result = union(enum) { none, rows: usize, count: u64 };
pub const Outcome = enum { success, failure };

pub const Observer = struct {
    context: ?*anyopaque,
    start: *const fn (?*anyopaque, Io, []const u8, Attributes) u64,
    finish: *const fn (?*anyopaque, Io, u64, Operation, Outcome, Result) void,
};

pub const Metrics = struct {
    const Counter = std.atomic.Value(u64);
    const method_count = std.enums.values(Operation).len;
    counters: [method_count][2]Counter = @splat(@splat(.init(0))),
    spans: ?Observer = null,

    pub fn observer(metrics: *Metrics) Observer {
        return .{ .context = metrics, .start = start, .finish = finish };
    }

    pub fn count(metrics: *const Metrics, method: Operation, outcome: Outcome) u64 {
        return metrics.counters[@backingInt(method)][@backingInt(outcome)].load(.monotonic);
    }

    fn start(context: ?*anyopaque, io: Io, name: []const u8, attributes: Attributes) u64 {
        const metrics: *Metrics = @ptrCast(@alignCast(context.?));
        const spans = metrics.spans orelse return 0;
        return spans.start(spans.context, io, name, attributes);
    }

    fn finish(context: ?*anyopaque, io: Io, span: u64, method: Operation, outcome: Outcome, result: Result) void {
        const metrics: *Metrics = @ptrCast(@alignCast(context.?));
        const counter = &metrics.counters[@backingInt(method)][@backingInt(outcome)];
        var prior = counter.load(.monotonic);
        while (prior != std.math.maxInt(u64))
            prior = counter.cmpxchgWeak(prior, prior + 1, .monotonic, .monotonic) orelse break;
        if (metrics.spans) |spans| spans.finish(spans.context, io, span, method, outcome, result);
    }
};

/// The observation port receives only operation, scope kind and sizes.
pub fn invoke(observer: ?Observer, io: Io, comptime operation: Operation, attributes: Attributes, comptime function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) @typeInfo(@TypeOf(function)).@"fn".return_type.? {
    const port = observer orelse return @call(.auto, function, args);
    const span = port.start(port.context, io, "MemoryStore." ++ @tagName(operation), attributes);
    const value = @call(.auto, function, args) catch |err| {
        port.finish(port.context, io, span, operation, .failure, .none);
        return err;
    };
    port.finish(port.context, io, span, operation, .success, attributesFor(value));
    return value;
}

fn attributesFor(value: anytype) Result {
    const T = @TypeOf(value);
    switch (@typeInfo(T)) {
        .int => return .{ .count = @intCast(value) },
        .@"struct" => {
            if (@hasField(T, "value")) switch (@typeInfo(@TypeOf(value.value))) {
                .pointer => |pointer| if (pointer.size == .slice) return .{ .rows = value.value.len },
                else => {},
            };
        },
        else => {},
    }
    return .none;
}

test "memory instrumentation preserves typed refusal and reports only scoped shape data" {
    const Fixture = struct {
        span: []const u8 = "",
        attributes: Attributes = .{},
        count: usize = 0,
        result: Result = .none,
        last: Outcome = .success,

        fn start(context: ?*anyopaque, _: Io, name: []const u8, attributes: Attributes) u64 {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            fixture.span = name;
            fixture.attributes = attributes;
            return 17;
        }

        fn finish(context: ?*anyopaque, _: Io, span: u64, method: Operation, outcome: Outcome, result: Result) void {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            if (span != 17 or method != .listThreads) return;
            fixture.count += 1;
            fixture.last = outcome;
            fixture.result = result;
        }

        const Rows = struct { value: []const []const u8 };
        fn query(fail: bool) error{Denied}!Rows {
            if (fail) return error.Denied;
            return .{ .value = &.{ "private-thread", "second-private-thread" } };
        }
    };
    var fixture: Fixture = .{};
    var metrics: Metrics = .{ .spans = .{ .context = &fixture, .start = Fixture.start, .finish = Fixture.finish } };
    const observer = metrics.observer();
    const attributes = Attributes.input(.{ .namespace = .{ .kind = .agent, .id = "private-scope" } }, 4);
    _ = try invoke(observer, std.testing.io, .listThreads, attributes, Fixture.query, .{false});
    try std.testing.expectEqualStrings("MemoryStore.listThreads", fixture.span);
    try std.testing.expectEqual(Attributes{ .namespace_kind = .agent, .limit = 4 }, fixture.attributes);
    try std.testing.expectEqual(@as(usize, 2), fixture.result.rows);
    try std.testing.expectError(error.Denied, invoke(observer, std.testing.io, .listThreads, .{}, Fixture.query, .{true}));
    try std.testing.expectEqual(@as(usize, 2), fixture.count);
    try std.testing.expectEqual(.failure, fixture.last);
    try std.testing.expectEqual(.none, std.meta.activeTag(fixture.result));
    try std.testing.expectEqual(@as(u64, 1), metrics.count(.listThreads, .success));
    try std.testing.expectEqual(@as(u64, 1), metrics.count(.listThreads, .failure));
}
