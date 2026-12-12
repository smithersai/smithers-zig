//! Physical journal adapter using the existing SQLite/PostgreSQL migration.
const std = @import("std");
const projection = @import("chain_journal_projection.zig");
const events = @import("chain_events.zig");
const journal = @import("../journal/model.zig");
const redaction = @import("../journal/redaction.zig");
const upstream = @import("../journal_upstream_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = projection.Error;

pub const Store = struct {
    journal_store: upstream.Store,
    services: upstream.AppendServices,

    /// The host preauthorizes the projection and selects its journal store.
    /// The append uses the existing strict physical content dedupe.
    pub fn destination(store: *const Store) projection.Destination {
        return .{ .context = store, .append = append };
    }

    fn append(context: ?*const anyopaque, allocator: Allocator, io: Io, input: journal.Input) Error!journal.DurableReceipt {
        const store: *const Store = @ptrCast(@alignCast(context orelse return error.SinkFailed));
        try io.checkCancel();
        if (!std.mem.eql(u8, input.event_type, projection.event_type) or input.dedupe != .content or input.source_seq == null)
            return error.InvalidEvent;
        var services = store.services;
        if (input.payload != .object) return error.InvalidEvent;
        var scope: TypedRedaction = .{ .base = services.redactor, .payload = input.payload.object.keys().ptr };
        services.redactor = .{ .context = &scope, .apply_fn = TypedRedaction.apply };
        return store.journal_store.append(allocator, input, .unfenced, services);
    }
};

const TypedRedaction = struct {
    base: redaction.Redactor,
    payload: [*]const []const u8,

    fn apply(context: ?*anyopaque, arena: Allocator, input: std.json.Value, limit: usize) journal.JournalError!std.json.Value {
        const scoped: *const TypedRedaction = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
        // Only a verified, typed replay coordinate at the top of CallSettled
        // is structural. All arbitrary data continues through the policy.
        var output = try scoped.base.apply(arena, input, limit);
        if (input != .object or input.object.keys().ptr != scoped.payload) return output;
        const original = events.fromValue(arena, input) catch |err| return eventError(err);
        if (original.data == .CallSettled) {
            const key = original.data.CallSettled.key;
            projection.validateCallKey(key) catch return error.InvalidEvent;
            const original_key = input.object.get("key") orelse return error.InvalidEvent;
            if (original_key != .object or original_key.object.count() != 4) return error.InvalidEvent;
            const safe_key = try scoped.base.apply(arena, original_key, limit);
            if (output != .object) return error.InvalidEvent;
            if (output.object.keys().ptr == input.object.keys().ptr) output.object = try output.object.clone(arena);
            try output.object.put(arena, "key", safe_key);
        }
        const sanitized = events.fromValue(arena, output) catch |err| return eventError(err);
        if (!sameCoordinates(original, sanitized)) return error.InvalidEvent;
        return output;
    }
};

fn sameCoordinates(left: events.Event, right: events.Event) bool {
    if (!std.mem.eql(u8, left.chain orelse "", right.chain orelse "") or (left.chain == null) != (right.chain == null) or
        std.meta.activeTag(left.data) != std.meta.activeTag(right.data)) return false;
    return switch (left.data) {
        .ChainStarted => true,
        .LinkAuthored => |value| value.link == right.data.LinkAuthored.link and std.mem.eql(u8, value.script.digest, right.data.LinkAuthored.script.digest),
        .CallSettled => |value| value.link == right.data.CallSettled.link and sameKey(value.key, right.data.CallSettled.key) and
            std.mem.eql(u8, value.name, right.data.CallSettled.name),
        .GateRejected => |value| value.link == right.data.GateRejected.link and value.ordinal == right.data.GateRejected.ordinal and
            value.observation.kind == right.data.GateRejected.observation.kind,
        .LinkEnded => |value| value.link == right.data.LinkEnded.link and sameOutcome(value.outcome, right.data.LinkEnded.outcome),
        .SteeringDrained => |value| value.link == right.data.SteeringDrained.link and value.ordinal == right.data.SteeringDrained.ordinal,
    };
}

fn sameOutcome(left: events.Outcome, right: events.Outcome) bool {
    if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
    return switch (left) {
        .Done => true,
        .To => |script| std.mem.eql(u8, script.digest, right.To.digest),
        .Park => |reason| reason.code == right.Park.code,
    };
}

fn sameKey(left: events.CallKey, right: events.CallKey) bool {
    return left.link == right.link and left.ordinal == right.ordinal and
        std.mem.eql(u8, left.scriptDigest, right.scriptDigest) and std.mem.eql(u8, left.entryDigest, right.entryDigest);
}

fn eventError(err: events.Error) journal.JournalError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidEvent,
    };
}
