//! Versioned committed engine observations in a Control journal.
const std = @import("std");
const journal = @import("model.zig");
const crypto = @import("../crypto.zig");
const json = @import("../rpc/json.zig");
const wire = @import("action_fact_wire.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Error = journal.JournalError;

pub const bound_event = "control.engine.bound";
pub const copied_event = "control.engine.event";
pub const gap_event = "control.engine.projection-gap";
const prefix = "engine-projection:";

pub const Binding = struct { control_run_id: []const u8, execution_id: []const u8 };
pub const Generation = struct {
    value: u53 = 0,
    after_seq: i64 = -1,

    pub fn eql(left: Generation, right: Generation) bool {
        return left.value == right.value and left.after_seq == right.after_seq;
    }

    pub fn validate(generation: Generation) Error!void {
        if (generation.after_seq < -1 or generation.after_seq > std.math.maxInt(u53) or
            (generation.value == 0 and generation.after_seq != -1)) return error.DecodeFailed;
    }
};

pub const Gap = union(enum) {
    generation_read: struct { code: journal.JournalErrorCode, last: ?u53, after: i64 },
    rewound: i64,
    compacted: journal.Seq,
    invalid_event: journal.Seq,
    page_read: struct { code: journal.JournalErrorCode, after: i64 },
};

pub fn binding(arena: Allocator, digest: crypto.Digest, scope: Binding) Error!journal.Input {
    return .{
        .run_id = scope.control_run_id,
        .source_id = try producer(arena, digest, .{ "binding", scope.control_run_id, scope.execution_id }),
        .source_seq = 0,
        .event_type = bound_event,
        .payload = try wire.record(arena, &.{
            .{ "version", wire.natural(1) },
            .{ "controlRunId", wire.text(scope.control_run_id) },
            .{ "executionId", wire.text(scope.execution_id) },
        }),
    };
}

pub fn copiedSource(arena: Allocator, digest: crypto.Digest, scope: Binding, generation: Generation) Error![]const u8 {
    return producer(arena, digest, .{ "event", scope.execution_id, generation.value });
}

pub fn copied(
    arena: Allocator,
    scope: Binding,
    generation: Generation,
    source: []const u8,
    entry: journal.Entry,
) Error!journal.Input {
    const payload = try parse(arena, entry.payload_json);
    const meta = try parse(arena, entry.meta_json);
    return .{
        .run_id = scope.control_run_id,
        .source_id = source,
        .source_seq = entry.seq,
        .event_type = copied_event,
        .payload = try wire.record(arena, &.{
            .{ "version", wire.natural(1) },
            .{ "executionId", wire.text(entry.run_id) },
            .{ "generation", wire.natural(generation.value) },
            .{ "sequence", wire.natural(@intCast(entry.seq)) },
            .{ "eventId", wire.text(entry.event_id) },
            .{ "sourceId", wire.text(entry.source_id) },
            .{ "sourceSequence", wire.natural(@intCast(entry.source_seq)) },
            .{ "emittedAtMs", wire.natural(@intCast(entry.emitted_at_ms)) },
            .{ "eventType", wire.text(entry.event_type) },
            .{ "payload", payload },
            .{ "meta", meta },
        }),
    };
}

pub fn gap(arena: Allocator, digest: crypto.Digest, target: Binding, generation: ?u53, detail: Gap) Error!journal.Input {
    // Key order in each detail is part of the upstream JSON.stringify tuple.
    return switch (detail) {
        .generation_read => |error_info| createGap(arena, digest, target, generation, .{
            .reason = error_info.code,
            .phase = "source-generation",
            .lastObservedGeneration = error_info.last,
            .afterSequence = error_info.after,
        }),
        .rewound => |after| createGap(arena, digest, target, generation, .{ .reason = "rewound", .afterSequence = after }),
        .compacted => |through| createGap(arena, digest, target, generation, .{ .reason = "compacted", .throughSequence = through }),
        .invalid_event => |seq| createGap(arena, digest, target, generation, .{
            .reason = "invalid_event",
            .fromSequence = seq,
            .throughSequence = seq,
        }),
        .page_read => |error_info| createGap(arena, digest, target, generation, .{
            .reason = error_info.code,
            .afterSequence = error_info.after,
        }),
    };
}

fn createGap(arena: Allocator, digest: crypto.Digest, target: Binding, generation: ?u53, fields: anytype) Error!journal.Input {
    const bytes = try std.json.Stringify.valueAlloc(arena, fields, .{});
    defer arena.free(bytes);
    const detail = try parse(arena, bytes);
    const observation = try wire.record(arena, &.{
        .{ "version", wire.natural(1) },
        .{ "executionId", wire.text(target.execution_id) },
        .{ "generation", optional(generation) },
    });
    var payload = try wire.record(arena, &.{
        .{ "executionId", wire.text(target.execution_id) },
        .{ "generation", optional(generation) },
    });
    for (detail.object.keys(), detail.object.values()) |key, value| try payload.object.put(arena, key, value);
    return .{
        .run_id = target.control_run_id,
        .source_id = try producer(arena, digest, .{ "gap", target.execution_id, generation, fields }),
        .source_seq = 0,
        .event_type = gap_event,
        .payload = payload,
        .meta = try wire.record(arena, &.{.{ "engineProjection", observation }}),
    };
}

fn producer(arena: Allocator, digest: crypto.Digest, identity: anytype) Error![]const u8 {
    const bytes = try std.json.Stringify.valueAlloc(arena, identity, .{});
    defer arena.free(bytes);
    const hash = digest.digest(bytes) catch return error.SinkFailed;
    return std.fmt.allocPrint(arena, "{s}{s}", .{ prefix, &hash });
}

fn optional(value: ?u53) Json {
    return if (value) |integer| wire.natural(integer) else .null;
}

fn parse(arena: Allocator, bytes: []const u8) Error!Json {
    json.preflight(arena, bytes, .{ .max_frame = bytes.len, .max_depth = 257, .max_tokens = bytes.len }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    return wire.parse(arena, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidActionFact => return error.DecodeFailed,
    };
}
