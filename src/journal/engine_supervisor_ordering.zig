//! Terminal-ordering grace and durable timeout evidence for a scoped observer.
const std = @import("std");
const bridge = @import("engine_projection.zig");
const crypto = @import("../crypto.zig");
const evidence = @import("engine_supervisor_evidence.zig");
const fields = @import("action_fact_wire.zig");
const graph = @import("engine_supervisor_graph.zig");
const journal = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = graph.Error || Io.ConcurrentError;
pub const default_grace: Io.Duration = .fromSeconds(30);
pub const phase = "terminal-ordering";
pub const testing = @import("engine_supervisor_ordering_conformance.zig");

/// An already registered root. Both operations use retained in-process state.
/// A wait supplied here must cooperate with cancellation, including port calls.
pub const Readiness = struct {
    context: ?*const anyopaque,
    wait: *const fn (?*const anyopaque, Io) graph.Error!graph.Wait,
    generation: *const fn (?*const anyopaque, Io) Io.Cancelable!?u53,
};

pub const Gap = union(enum) {
    recorded: journal.Seq,
    write_timed_out,
    write_failed: bridge.Error,
};

pub const Result = union(enum) {
    observed: graph.Wait,
    timeout: Gap,
};

pub const Timer = struct {
    context: ?*anyopaque = null,
    sleep: *const fn (?*anyopaque, Io, Phase, Io.Timeout) Io.Cancelable!void = sleepUntil,

    pub const Phase = enum { observation, gap_write };

    fn wait(timer: Timer, io: Io, stage: Phase, deadline: Io.Timeout) Io.Cancelable!void {
        return timer.sleep(timer.context, io, stage, deadline);
    }

    fn sleepUntil(_: ?*anyopaque, io: Io, _: Phase, deadline: Io.Timeout) Io.Cancelable!void {
        return deadline.sleep(io);
    }
};

pub const Ordering = struct {
    custody: bridge.RootAuthority,
    destination: bridge.Destination,
    digest: crypto.Digest,
    grace: Io.Duration = default_grace,
    timer: Timer = .{},

    /// The observation and timeout use one deadline across generation changes.
    /// A gap write has its own bounded grace and can lose to normal readiness.
    pub fn wait(
        ordering: Ordering,
        allocator: Allocator,
        io: Io,
        run_id: []const u8,
        context: graph.CallScope,
        readiness: Readiness,
    ) Error!Result {
        if (context != .outside) return .{ .observed = .bypassed };
        _ = try journal.identifierLength(run_id);
        try validateGrace(ordering.grace);
        const Outcome = union(enum) { observed: graph.Error!graph.Wait, expired: Error!Gap };
        const deadline: Io.Timeout = .{ .deadline = .fromNow(io, .{ .raw = ordering.grace, .clock = .awake }) };
        var buffer: [2]Outcome = undefined;
        var tasks: Io.Select(Outcome) = .init(io, &buffer);
        defer tasks.cancelDiscard();
        try tasks.concurrent(.observed, waitReady, .{ readiness, io });
        try tasks.concurrent(.expired, expire, .{ ordering, allocator, io, run_id, readiness, deadline });
        return switch (try tasks.await()) {
            .observed => |outcome| .{ .observed = try outcome },
            .expired => |outcome| .{ .timeout = try outcome },
        };
    }

    fn waitReady(readiness: Readiness, io: Io) graph.Error!graph.Wait {
        return readiness.wait(readiness.context, io);
    }

    fn expire(ordering: Ordering, allocator: Allocator, io: Io, run_id: []const u8, readiness: Readiness, deadline: Io.Timeout) Error!Gap {
        try ordering.timer.wait(io, .observation, deadline);
        const Outcome = union(enum) { write: bridge.Error!journal.Seq, timeout: Io.Cancelable!void };
        const second: Io.Timeout = .{ .deadline = .fromNow(io, .{ .raw = ordering.grace, .clock = .awake }) };
        var buffer: [2]Outcome = undefined;
        var tasks: Io.Select(Outcome) = .init(io, &buffer);
        defer tasks.cancelDiscard();
        try tasks.concurrent(.write, record, .{ ordering, allocator, io, run_id, readiness });
        try tasks.concurrent(.timeout, Timer.wait, .{ ordering.timer, io, .gap_write, second });
        return switch (try tasks.await()) {
            .write => |outcome| if (outcome) |seq| .{ .recorded = seq } else |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => .{ .write_failed = err },
            },
            .timeout => |outcome| block: {
                try outcome;
                break :block .write_timed_out;
            },
        };
    }

    fn record(ordering: Ordering, allocator: Allocator, io: Io, run_id: []const u8, readiness: Readiness) bridge.Error!journal.Seq {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const generation = try readiness.generation(readiness.context, io);
        const binding: bridge.Binding = .{ .control_run_id = run_id, .execution_id = run_id };
        if (!try ordering.custody.verify(ordering.custody.context, scratch, io, binding)) return error.FenceLost;
        const request = try input(scratch, ordering.digest, run_id, generation, ordering.grace);
        const receipt = try ordering.destination.append(ordering.destination.context, allocator, io, request);
        const accepted: journal.Accepted = switch (receipt) {
            .accepted => |written| written,
            .duplicate => |prior| if (prior.status == .committed)
                .{ .seq = prior.seq, .source_seq = prior.source_seq }
            else
                return error.ProjectionFailed,
        };
        if (accepted.seq > journal.max_sequence or accepted.source_seq != 0) return error.ProjectionFailed;
        return accepted.seq;
    }
};

/// The key order in this tuple is the pinned JS producer identity.
pub fn input(arena: Allocator, digest: crypto.Digest, run_id: []const u8, generation: ?u53, grace: Io.Duration) bridge.Error!journal.Input {
    _ = try journal.identifierLength(run_id);
    try validateGrace(grace);
    var duration: [128]u8 = undefined;
    const detail = try std.fmt.allocPrint(arena, "No {s} within {s}", .{ evidence.settled_event, formatDuration(grace, &duration) });
    const payload = .{
        .executionId = run_id,
        .generation = generation,
        .phase = phase,
        .reason = "observation-failed",
        .detail = detail,
    };
    const tuple = try std.json.Stringify.valueAlloc(arena, .{ "gap", payload }, .{});
    defer arena.free(tuple);
    const hash = digest.digest(tuple) catch return error.SinkFailed;
    return .{
        .run_id = run_id,
        .source_id = try std.fmt.allocPrint(arena, "engine-observation:{s}", .{&hash}),
        .source_seq = 0,
        .event_type = bridge.gap_event,
        .payload = try fields.record(arena, &.{
            .{ "executionId", fields.text(run_id) },
            .{ "generation", if (generation) |value| fields.natural(value) else .null },
            .{ "phase", fields.text(phase) },
            .{ "reason", fields.text(payload.reason) },
            .{ "detail", fields.text(detail) },
        }),
    };
}

fn validateGrace(grace: Io.Duration) bridge.Error!void {
    if (grace.nanoseconds < 0 or grace.nanoseconds > std.math.maxInt(u64)) return error.InvalidEvent;
}

fn formatDuration(grace: Io.Duration, buffer: *[128]u8) []const u8 {
    var nanos: u64 = @intCast(grace.nanoseconds);
    if (nanos == 0) return "0";
    const parts = .{
        .{ std.time.ns_per_day, "d" },
        .{ std.time.ns_per_hour, "h" },
        .{ std.time.ns_per_min, "m" },
        .{ std.time.ns_per_s, "s" },
        .{ std.time.ns_per_ms, "ms" },
        .{ 1, "ns" },
    };
    var writer: Io.Writer = .fixed(buffer);
    inline for (parts) |part| {
        const divisor = part[0];
        if (nanos >= divisor) {
            if (writer.end != 0) writer.writeByte(' ') catch unreachable;
            writer.print("{d}{s}", .{ nanos / divisor, part[1] }) catch unreachable;
            nanos %= divisor;
        }
    }
    return writer.buffered();
}
